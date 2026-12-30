/*
 * EMBER2024 On-Device Static Malware Detection Engine (Pure C11, zero deps).
 *
 * Implements:
 *   1. Exact EMBER Feature Version 3 non-PE feature extraction matching
 *      FutureComputing4AI/EMBER2024 (thrember/features.py):
 *        - GeneralFileInfo       (  7 dims: indices   0..  6)
 *        - ByteHistogram         (256 dims: indices   7..262)
 *        - ByteEntropyHistogram  (256 dims: indices 263..518)
 *        - StringExtractor       (178 dims: indices 519..696; 5 + 96 + 77 regexes)
 *        - PE feature slots      (zero-padded: indices 697..2567)
 *      Note: upstream EMBER2024's StringExtractor defines 77 regex entries
 *      (including the original email_addr/onlick/registry_key/.click quirks)
 *      so we mirror all 77 verbatim for exact parity with the pretrained models.
 *
 *   2. Direct LightGBM version=v4 binary sigmoid text model evaluator (.model),
 *      supporting both numerical splits (decision_type == 2) and categorical
 *      bitset splits (decision_type & 1).
 *
 * Reference:
 *   Robert J. Joyce et al., "EMBER2024 - A Benchmark Dataset for Holistic
 *   Evaluation of Malware Classifiers", KDD '25 (arXiv:2506.05074).
 */

#include "ember_engine.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * Timing helper
 * ==========================================================================*/
static int32_t now_ms(void) {
    struct timespec ts;
#if defined(CLOCK_MONOTONIC)
    clock_gettime(CLOCK_MONOTONIC, &ts);
#else
    timespec_get(&ts, TIME_UTC);
#endif
    return (int32_t)((int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL);
}

/* ============================================================================
 * Exact ASCII Regex Matchers for all 77 EMBER v3 StringExtractor entries
 * Order MUST match `sorted(self._regexes)` from thrember_features.py!
 * ==========================================================================*/

static inline bool is_word_ch(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

static inline bool is_hex_ch(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static inline bool is_base58_ch(unsigned char c) {
    if (c >= '1' && c <= '9') return true;
    if (c >= 'a' && c <= 'z') return (c != 'l');
    if (c >= 'A' && c <= 'Z') return (c != 'I' && c != 'O');
    return false;
}

static inline bool is_url_ch(unsigned char c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    switch (c) {
        case '-': case '.': case '_': case '~': case ':': case '?': case '#':
        case '[': case ']': case '@': case '!': case '$': case '&': case '\'':
        case '(': case ')': case '*': case '+': case ',': case ';': case '=':
        case '/':
            return true;
        default:
            return false;
    }
}

static inline bool contains_cs(const char* s, size_t n, const char* pat, size_t pn) {
    if (pn > n) return false;
    size_t limit = n - pn;
    unsigned char first = (unsigned char)pat[0];
    for (size_t i = 0; i <= limit; i++) {
        if ((unsigned char)s[i] == first && memcmp(s + i, pat, pn) == 0)
            return true;
    }
    return false;
}

static inline bool contains_ci(const char* s, size_t n, const char* pat_lower, size_t pn) {
    if (pn > n) return false;
    size_t limit = n - pn;
    unsigned char first = (unsigned char)pat_lower[0];
    for (size_t i = 0; i <= limit; i++) {
        if ((unsigned char)tolower((unsigned char)s[i]) == first) {
            bool match = true;
            for (size_t j = 1; j < pn; j++) {
                if ((unsigned char)tolower((unsigned char)s[i + j]) != (unsigned char)pat_lower[j]) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

/* Regex 0: `.click` (case-insensitive; `.` matches any non-newline char) */
static bool rx_dot_click(const char* s, size_t n) {
    if (n < 6) return false;
    for (size_t i = 1; i + 5 <= n; i++) {
        if (s[i - 1] != '\n' &&
            tolower((unsigned char)s[i]) == 'c' &&
            tolower((unsigned char)s[i + 1]) == 'l' &&
            tolower((unsigned char)s[i + 2]) == 'i' &&
            tolower((unsigned char)s[i + 3]) == 'c' &&
            tolower((unsigned char)s[i + 4]) == 'k') {
            return true;
        }
    }
    return false;
}

/* Regex 15: `[13][a-km-zA-HJ-NP-Z1-9]{25,34}` */
static bool rx_btc_wallet(const char* s, size_t n) {
    for (size_t i = 0; i + 26 <= n; i++) {
        if (s[i] == '1' || s[i] == '3') {
            size_t run = 0;
            while (i + 1 + run < n && is_base58_ch((unsigned char)s[i + 1 + run])) {
                run++;
                if (run >= 25) return true;
            }
        }
    }
    return false;
}

/* Regex 32 & 53: `\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b` */
static bool rx_mac_addr(const char* s, size_t n) {
    if (n < 17) return false;
    for (size_t i = 0; i + 17 <= n; i++) {
        if (i > 0 && is_word_ch((unsigned char)s[i - 1])) continue;
        if (i + 17 < n && is_word_ch((unsigned char)s[i + 17])) continue;
        bool ok = true;
        for (int g = 0; g < 6; g++) {
            size_t p = i + (size_t)g * 3;
            if (!is_hex_ch((unsigned char)s[p]) || !is_hex_ch((unsigned char)s[p + 1])) {
                ok = false;
                break;
            }
            if (g < 5 && s[p + 2] != ':' && s[p + 2] != '-') {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

/* Regex 38: `\bC:/` */
static bool rx_file_path(const char* s, size_t n) {
    if (n < 3) return false;
    for (size_t i = 0; i + 3 <= n; i++) {
        if (i > 0 && is_word_ch((unsigned char)s[i - 1])) continue;
        if (s[i] == 'C' && s[i + 1] == ':' && s[i + 2] == '/') return true;
    }
    return false;
}

/* Helper for IPv4 octet at s[pos..], returns length consumed or 0 */
static size_t match_ipv4_octet(const char* s, size_t n, size_t pos) {
    if (pos >= n || !isdigit((unsigned char)s[pos])) return 0;
    /* Try 25[0-5], 2[0-4][0-9], [01]?[0-9][0-9]? (greedy matching Python regex) */
    if (pos + 2 < n && s[pos] == '2' && s[pos + 1] == '5' && s[pos + 2] >= '0' && s[pos + 2] <= '5') return 3;
    if (pos + 2 < n && s[pos] == '2' && s[pos + 1] >= '0' && s[pos + 1] <= '4' && isdigit((unsigned char)s[pos + 2])) return 3;
    if (pos + 2 < n && (s[pos] == '0' || s[pos] == '1') && isdigit((unsigned char)s[pos + 1]) && isdigit((unsigned char)s[pos + 2])) return 3;
    if (pos + 1 < n && isdigit((unsigned char)s[pos + 1])) return 2;
    return 1;
}

static bool match_ipv4_from(const char* s, size_t n, size_t pos, int octet_idx) {
    if (octet_idx == 4) {
        return (pos == n || !is_word_ch((unsigned char)s[pos]));
    }
    /* Try lengths 3, 2, 1 so backtracking handles e.g. 123.45.67.89 cleanly */
    size_t max_len = match_ipv4_octet(s, n, pos);
    for (size_t l = max_len; l >= 1; l--) {
        /* Validate exact length `l` is a valid 0..255 octet */
        if (l == 3) {
            int val = (s[pos] - '0') * 100 + (s[pos + 1] - '0') * 10 + (s[pos + 2] - '0');
            if (val > 255) continue;
        }
        size_t next = pos + l;
        if (octet_idx < 3) {
            if (next < n && s[next] == '.' && match_ipv4_from(s, n, next + 1, octet_idx + 1))
                return true;
        } else {
            if (match_ipv4_from(s, n, next, 4))
                return true;
        }
    }
    return false;
}

/* Regex 49: `\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b` */
static bool rx_ipv4_addr(const char* s, size_t n) {
    if (n < 7) return false;
    for (size_t i = 0; i + 7 <= n; i++) {
        if (!isdigit((unsigned char)s[i])) continue;
        if (i > 0 && is_word_ch((unsigned char)s[i - 1])) continue;
        if (match_ipv4_from(s, n, i, 0)) return true;
    }
    return false;
}

/* Helper: count consecutive hex chars starting at pos */
static size_t hex_run(const char* s, size_t n, size_t pos) {
    size_t k = 0;
    while (pos + k < n && k < 4 && is_hex_ch((unsigned char)s[pos + k])) k++;
    return k;
}

/* Regex 50: `\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b` */
static bool rx_ipv6_addr(const char* s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        /* Alternative 3: `\b:[hex]{1,4}(?::[hex]{1,4}){1,6}\b` */
        if (s[i] == ':') {
            bool wb_left = (i > 0 && is_word_ch((unsigned char)s[i - 1]));
            if (wb_left) {
                size_t p = i;
                int groups = 0;
                while (groups < 6 && p < n && s[p] == ':') {
                    size_t hr = hex_run(s, n, p + 1);
                    if (hr == 0) break;
                    p += 1 + hr;
                    groups++;
                    if (groups >= 2 && (p == n || !is_word_ch((unsigned char)s[p])))
                        return true;
                }
            }
            continue;
        }
        /* Alternatives 1 & 2 start with `\b` and a hex digit */
        if (!is_hex_ch((unsigned char)s[i])) continue;
        if (i > 0 && is_word_ch((unsigned char)s[i - 1])) continue;

        size_t p = i;
        int groups = 0;
        while (groups < 7) {
            size_t hr = hex_run(s, n, p);
            if (hr == 0 || p + hr >= n || s[p + hr] != ':') break;
            p += hr + 1;
            groups++;
            /* Alternative 2: `\b(?:[hex]{1,4}:){1,7}:\b`
               Note: `\b` after `:` requires next char to be a word char! */
            if (p < n && s[p] == ':' && p + 1 < n && is_word_ch((unsigned char)s[p + 1]))
                return true;
        }
        if (groups == 7) {
            size_t hr = hex_run(s, n, p);
            if (hr > 0 && (p + hr == n || !is_word_ch((unsigned char)s[p + hr])))
                return true;
        }
    }
    return false;
}

/* Regex 63: `\b(?:KHEY_|KHLM|HKCU)` */
static bool rx_registry_key(const char* s, size_t n) {
    if (n < 4) return false;
    for (size_t i = 0; i + 4 <= n; i++) {
        if (i > 0 && is_word_ch((unsigned char)s[i - 1])) continue;
        if (i + 5 <= n && memcmp(s + i, "KHEY_", 5) == 0) return true;
        if (memcmp(s + i, "KHLM", 4) == 0) return true;
        if (memcmp(s + i, "HKCU", 4) == 0) return true;
    }
    return false;
}

/* Regex 73: `\b(?:http|https|ftp):\/\/[a-zA-Z0-9-._~:?#[\]@!$&'()*+,;=]+` */
static bool rx_url(const char* s, size_t n) {
    if (n < 7) return false;
    for (size_t i = 0; i + 7 <= n; i++) {
        if (i > 0 && is_word_ch((unsigned char)s[i - 1])) continue;
        size_t p = 0;
        if (i + 8 <= n && memcmp(s + i, "https://", 8) == 0) p = i + 8;
        else if (memcmp(s + i, "http://", 7) == 0) p = i + 7;
        else if (memcmp(s + i, "ftp://", 6) == 0) p = i + 6;
        if (p > 0 && p < n && is_url_ch((unsigned char)s[p])) return true;
    }
    return false;
}

/* Regex 14: `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/`
   Note: upstream `+` is an unescaped regex quantifier matching one or more '9' before '/'. */
static bool rx_base64string(const char* s, size_t n) {
    static const char prefix[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const size_t plen = 62;
    if (n < plen + 1) return false;
    for (size_t i = 0; i + plen + 1 <= n; i++) {
        if (s[i] == 'A' && memcmp(s + i, prefix, plen) == 0) {
            size_t p = i + plen;
            while (p < n && s[p] == '9') p++;
            if (p < n && s[p] == '/') return true;
        }
    }
    return false;
}

static void score_string_regexes(const char* s, size_t n, uint32_t counts[EMBER_NUM_REGEXES]) {
    if (rx_dot_click(s, n)) counts[0]++;
    if (contains_cs(s, n, "/EmbeddedFile", 13)) counts[1]++;
    if (contains_cs(s, n, "/FlateDecode", 12)) counts[2]++;
    if (contains_cs(s, n, "/URI", 4)) counts[3]++;
    if (contains_cs(s, n, "/bin/", 5)) counts[4]++;
    if (contains_cs(s, n, "/dev/", 5)) counts[5]++;
    if (contains_cs(s, n, "/proc/", 6)) counts[6]++;
    if (contains_cs(s, n, "/tmp/", 5)) counts[7]++;
    if (contains_cs(s, n, "/usr/", 5)) counts[8]++;
    if (contains_ci(s, n, "<script", 7)) counts[9]++;
    if (contains_cs(s, n, "Invoke-Command", 14)) counts[10]++;
    if (contains_cs(s, n, "Invoke-Expression", 17)) counts[11]++;
    if (contains_cs(s, n, "Start-process", 13)) counts[12]++;
    if (contains_ci(s, n, "base64", 6)) counts[13]++;
    if (rx_base64string(s, n)) counts[14]++;
    if (rx_btc_wallet(s, n)) counts[15]++;
    if (contains_ci(s, n, "cache", 5)) counts[16]++;
    if (contains_ci(s, n, "certificate", 11)) counts[17]++;
    if (contains_ci(s, n, "clipboard", 9)) counts[18]++;
    if (contains_ci(s, n, "command", 7)) counts[19]++;
    if (contains_ci(s, n, "connect", 7)) counts[20]++;
    if (contains_ci(s, n, "cookie", 6)) counts[21]++;
    if (contains_ci(s, n, "create", 6)) counts[22]++;
    if (contains_cs(s, n, "crypt", 5)) counts[23]++;
    if (contains_ci(s, n, "debug", 5)) counts[24]++;
    if (contains_ci(s, n, "decode", 6)) counts[25]++;
    if (contains_ci(s, n, "delete", 6)) counts[26]++;
    if (contains_ci(s, n, "desktop", 7)) counts[27]++;
    if (contains_ci(s, n, "directory", 9)) counts[28]++;
    if (contains_ci(s, n, "disk", 4)) counts[29]++;
    if (contains_cs(s, n, "!This program ", 14)) counts[30]++;
    if (contains_ci(s, n, "download", 8)) counts[31]++;
    bool mac = rx_mac_addr(s, n);
    if (mac) counts[32]++; /* upstream email_addr quirk = MAC regex */
    if (contains_ci(s, n, "encode", 6)) counts[33]++;
    if (contains_ci(s, n, "enum", 4)) counts[34]++;
    if (contains_ci(s, n, "environment", 11)) counts[35]++;
    if (contains_ci(s, n, "exit", 4)) counts[36]++;
    if (contains_ci(s, n, "file", 4)) counts[37]++;
    if (rx_file_path(s, n)) counts[38]++;
    if (contains_ci(s, n, "ftp:", 4)) counts[39]++;
    if (contains_ci(s, n, "get /", 5)) counts[40]++;
    if (contains_ci(s, n, "hidden", 6)) counts[41]++;
    if (contains_ci(s, n, "hostname", 8)) counts[42]++;
    if (contains_ci(s, n, "html", 4)) counts[43]++;
    if (contains_ci(s, n, "http/", 5)) counts[44]++;
    if (contains_ci(s, n, "http://", 7)) counts[45]++;
    if (contains_ci(s, n, "https://", 8)) counts[46]++;
    if (contains_ci(s, n, "install", 7)) counts[47]++;
    if (contains_ci(s, n, "internet", 8)) counts[48]++;
    if (rx_ipv4_addr(s, n)) counts[49]++;
    if (rx_ipv6_addr(s, n)) counts[50]++;
    if (contains_ci(s, n, "javascript", 10)) counts[51]++;
    if (contains_ci(s, n, "keyboard", 8)) counts[52]++;
    if (mac) counts[53]++; /* mac_addr */
    if (contains_ci(s, n, "memory", 6)) counts[54]++;
    if (contains_ci(s, n, "module", 6)) counts[55]++;
    if (contains_ci(s, n, "mutex", 5)) counts[56]++;
    if (contains_ci(s, n, "onclick", 7)) counts[57]++; /* upstream key: onlick */
    if (contains_ci(s, n, "password", 8)) counts[58]++;
    if (contains_ci(s, n, "post /", 6)) counts[59]++;
    if (contains_ci(s, n, "powershell", 10)) counts[60]++;
    if (contains_ci(s, n, "privilege", 9)) counts[61]++;
    if (contains_ci(s, n, "process", 7)) counts[62]++;
    if (rx_registry_key(s, n)) counts[63]++;
    if (contains_ci(s, n, "remote", 6)) counts[64]++;
    if (contains_ci(s, n, "resource", 8)) counts[65]++;
    if (contains_ci(s, n, "security", 8)) counts[66]++;
    if (contains_ci(s, n, "service", 7)) counts[67]++;
    if (contains_ci(s, n, "shell", 5)) counts[68]++;
    if (contains_ci(s, n, "snapshot", 8)) counts[69]++;
    if (contains_ci(s, n, "system", 6)) counts[70]++;
    if (contains_ci(s, n, "thread", 6)) counts[71]++;
    if (contains_ci(s, n, "token", 5)) counts[72]++;
    if (rx_url(s, n)) counts[73]++;
    if (contains_ci(s, n, "user-agent", 10)) counts[74]++;
    if (contains_ci(s, n, "wallet", 6)) counts[75]++;
    if (contains_ci(s, n, "window", 6)) counts[76]++;
}

/* ============================================================================
 * Feature Extraction (Exact EMBER v3 non-PE: 697 active dims + zero padding)
 * ==========================================================================*/

static void entropy_bin_counts(const uint8_t* block, size_t block_len, int32_t out_row[16], int32_t* out_hbin) {
    int32_t c[16] = {0};
    for (size_t i = 0; i < block_len; i++) {
        c[block[i] >> 4]++;
    }
    /* Match thrember_features.py: divisor is ALWAYS self.window (2048), float32! */
    float H = 0.0f;
    for (int i = 0; i < 16; i++) {
        if (c[i] > 0) {
            float p = (float)c[i] / 2048.0f;
            H += -p * log2f(p);
        }
    }
    H *= 2.0f;
    int32_t hbin = (int32_t)(H * 2.0f);
    if (hbin < 0) hbin = 0;
    if (hbin >= 16) hbin = 15;
    *out_hbin = hbin;
    for (int i = 0; i < 16; i++) out_row[i] += c[i];
}

EMBER_API int32_t ember_extract_nonpe_features(
    const uint8_t* data,
    size_t len,
    float* out_features,
    double* out_entropy,
    int32_t* out_num_strings,
    uint8_t* out_string_hits
) {
    if (!out_features || (len > 0 && !data)) return -1;

    memset(out_features, 0, sizeof(float) * EMBER_FULL_DIM);

    /* 1. ByteHistogram (indices 7..262) + GeneralFileInfo (indices 0..6) */
    uint64_t byte_counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        byte_counts[data[i]]++;
    }

    double entropy = 0.0;
    if (len > 0) {
        double dlen = (double)len;
        for (int i = 0; i < 256; i++) {
            if (byte_counts[i] > 0) {
                double p = (double)byte_counts[i] / dlen;
                entropy -= p * log2(p);
            }
        }
    }

    out_features[0] = (float)len;
    out_features[1] = (float)entropy;
    out_features[2] = 0.0f; /* is_pe = 0 */
    out_features[3] = (len >= 1) ? (float)data[0] : 0.0f;
    out_features[4] = (len >= 2) ? (float)data[1] : 0.0f;
    out_features[5] = (len >= 3) ? (float)data[2] : 0.0f;
    out_features[6] = (len >= 4) ? (float)data[3] : 0.0f;

    float byte_sum = (float)len;
    if (byte_sum > 0.0f) {
        for (int i = 0; i < 256; i++) {
            out_features[7 + i] = (float)byte_counts[i] / byte_sum;
        }
    }

    /* 2. ByteEntropyHistogram (indices 263..518), step=1024, window=2048 */
    int32_t be_hist[16][16];
    memset(be_hist, 0, sizeof(be_hist));
    if (len < 2048) {
        if (len > 0) {
            int32_t hbin = 0;
            entropy_bin_counts(data, len, be_hist[0], &hbin);
            /* Move counts from row 0 into actual row hbin */
            if (hbin != 0) {
                memcpy(be_hist[hbin], be_hist[0], sizeof(be_hist[0]));
                memset(be_hist[0], 0, sizeof(be_hist[0]));
            }
        }
    } else {
        for (size_t offset = 0; offset + 2048 <= len; offset += 1024) {
            int32_t row_tmp[16] = {0};
            int32_t hbin = 0;
            entropy_bin_counts(data + offset, 2048, row_tmp, &hbin);
            for (int j = 0; j < 16; j++) be_hist[hbin][j] += row_tmp[j];
        }
    }
    int64_t be_sum = 0;
    for (int r = 0; r < 16; r++)
        for (int c = 0; c < 16; c++)
            be_sum += be_hist[r][c];
    if (be_sum > 0) {
        float inv = 1.0f / (float)be_sum;
        for (int r = 0; r < 16; r++)
            for (int c = 0; c < 16; c++)
                out_features[263 + r * 16 + c] = (float)be_hist[r][c] * inv;
    }

    /* 3. StringExtractor (indices 519..696): numstrings, avlength, printables,
          printabledist[96], entropy, regex_counts[77] */
    uint64_t printable_hist[96] = {0};
    uint64_t num_strings = 0;
    uint64_t total_printables = 0;
    uint32_t regex_counts[EMBER_NUM_REGEXES] = {0};

    size_t i = 0;
    while (i < len) {
        if (data[i] >= 0x20 && data[i] <= 0x7f) {
            size_t start = i;
            while (i < len && data[i] >= 0x20 && data[i] <= 0x7f) i++;
            size_t slen = i - start;
            if (slen >= 5) {
                num_strings++;
                total_printables += slen;
                for (size_t k = start; k < i; k++) {
                    printable_hist[data[k] - 0x20]++;
                }
                score_string_regexes((const char*)(data + start), slen, regex_counts);
            }
        } else {
            i++;
        }
    }

    float avlength = (num_strings > 0) ? (float)((double)total_printables / (double)num_strings) : 0.0f;
    float str_entropy = 0.0f;
    if (total_printables > 0) {
        float fsum = (float)total_printables;
        for (int k = 0; k < 96; k++) {
            if (printable_hist[k] > 0) {
                float p = (float)printable_hist[k] / fsum;
                str_entropy += -p * log2f(p);
            }
        }
    }
    float hist_div = (total_printables > 0) ? (float)total_printables : 1.0f;

    out_features[519] = (float)num_strings;
    out_features[520] = avlength;
    out_features[521] = (float)total_printables;
    for (int k = 0; k < 96; k++) {
        out_features[522 + k] = (float)printable_hist[k] / hist_div;
    }
    out_features[618] = str_entropy;
    for (int k = 0; k < EMBER_NUM_REGEXES; k++) {
        out_features[619 + k] = (float)regex_counts[k];
    }

    if (out_entropy) *out_entropy = entropy;
    if (out_num_strings) *out_num_strings = (int32_t)(num_strings > 0x7fffffff ? 0x7fffffff : num_strings);
    if (out_string_hits) {
        for (int k = 0; k < EMBER_NUM_REGEXES; k++) {
            out_string_hits[k] = (regex_counts[k] > 255) ? 255 : (uint8_t)regex_counts[k];
        }
    }

    return 0;
}

/* ============================================================================
 * LightGBM version=v4 Text Model Parser & Fast Evaluator
 * ==========================================================================*/

typedef struct EmberTree {
    int32_t num_leaves;
    int32_t num_cat;
    int32_t* split_feature;
    double* threshold;
    uint8_t* decision_type;
    int32_t* left_child;
    int32_t* right_child;
    double* leaf_value;
    int32_t* cat_boundaries;
    uint32_t* cat_threshold;
} EmberTree;

struct EmberModel {
    int32_t num_features;
    int32_t num_trees;
    int32_t cap_trees;
    double sigmoid;
    EmberTree* trees;
};

static char* read_entire_file(const char* path, size_t* out_len) {
    FILE* f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(f);
        return NULL;
    }
    size_t nread = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (nread != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[sz] = '\0';
    *out_len = (size_t)sz;
    return buf;
}

static int32_t* parse_i32_list(const char* val, int32_t expected, int32_t* out_count) {
    int32_t cap = (expected > 0) ? expected : 16;
    int32_t* arr = (int32_t*)malloc(sizeof(int32_t) * (size_t)cap);
    if (!arr) return NULL;
    int32_t count = 0;
    const char* p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (!*p) break;
        if (count >= cap) {
            cap *= 2;
            int32_t* tmp = (int32_t*)realloc(arr, sizeof(int32_t) * (size_t)cap);
            if (!tmp) { free(arr); return NULL; }
            arr = tmp;
        }
        char* end = NULL;
        arr[count++] = (int32_t)strtol(p, &end, 10);
        if (end == p) break;
        p = end;
    }
    if (out_count) *out_count = count;
    return arr;
}

static uint32_t* parse_u32_list(const char* val, int32_t* out_count) {
    int32_t cap = 16;
    uint32_t* arr = (uint32_t*)malloc(sizeof(uint32_t) * (size_t)cap);
    if (!arr) return NULL;
    int32_t count = 0;
    const char* p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (!*p) break;
        if (count >= cap) {
            cap *= 2;
            uint32_t* tmp = (uint32_t*)realloc(arr, sizeof(uint32_t) * (size_t)cap);
            if (!tmp) { free(arr); return NULL; }
            arr = tmp;
        }
        char* end = NULL;
        arr[count++] = (uint32_t)strtoul(p, &end, 10);
        if (end == p) break;
        p = end;
    }
    if (out_count) *out_count = count;
    return arr;
}

static uint8_t* parse_u8_list(const char* val, int32_t expected, int32_t* out_count) {
    int32_t cap = (expected > 0) ? expected : 16;
    uint8_t* arr = (uint8_t*)malloc(sizeof(uint8_t) * (size_t)cap);
    if (!arr) return NULL;
    int32_t count = 0;
    const char* p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (!*p) break;
        if (count >= cap) {
            cap *= 2;
            uint8_t* tmp = (uint8_t*)realloc(arr, sizeof(uint8_t) * (size_t)cap);
            if (!tmp) { free(arr); return NULL; }
            arr = tmp;
        }
        char* end = NULL;
        arr[count++] = (uint8_t)strtoul(p, &end, 10);
        if (end == p) break;
        p = end;
    }
    if (out_count) *out_count = count;
    return arr;
}

static double* parse_f64_list(const char* val, int32_t expected, int32_t* out_count) {
    int32_t cap = (expected > 0) ? expected : 16;
    double* arr = (double*)malloc(sizeof(double) * (size_t)cap);
    if (!arr) return NULL;
    int32_t count = 0;
    const char* p = val;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (!*p) break;
        if (count >= cap) {
            cap *= 2;
            double* tmp = (double*)realloc(arr, sizeof(double) * (size_t)cap);
            if (!tmp) { free(arr); return NULL; }
            arr = tmp;
        }
        char* end = NULL;
        arr[count++] = strtod(p, &end);
        if (end == p) break;
        p = end;
    }
    if (out_count) *out_count = count;
    return arr;
}

static void free_tree(EmberTree* t) {
    free(t->split_feature);
    free(t->threshold);
    free(t->decision_type);
    free(t->left_child);
    free(t->right_child);
    free(t->leaf_value);
    free(t->cat_boundaries);
    free(t->cat_threshold);
    memset(t, 0, sizeof(*t));
}

EMBER_API EmberModel* ember_model_load(const char* model_path) {
    if (!model_path) return NULL;
    size_t text_len = 0;
    char* text = read_entire_file(model_path, &text_len);
    if (!text) return NULL;

    EmberModel* model = (EmberModel*)calloc(1, sizeof(EmberModel));
    if (!model) {
        free(text);
        return NULL;
    }
    model->sigmoid = 1.0;
    model->cap_trees = 512;
    model->trees = (EmberTree*)calloc((size_t)model->cap_trees, sizeof(EmberTree));
    if (!model->trees) {
        free(model);
        free(text);
        return NULL;
    }

    EmberTree* cur = NULL;
    char* line = text;
    while (line && *line) {
        char* nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        size_t ll = strlen(line);
        if (ll > 0 && line[ll - 1] == '\r') line[ll - 1] = '\0';

        if (strncmp(line, "Tree=", 5) == 0) {
            if (model->num_trees >= model->cap_trees) {
                int32_t new_cap = model->cap_trees * 2;
                EmberTree* tmp = (EmberTree*)realloc(model->trees, sizeof(EmberTree) * (size_t)new_cap);
                if (!tmp) {
                    ember_model_free(model);
                    free(text);
                    return NULL;
                }
                memset(tmp + model->cap_trees, 0, sizeof(EmberTree) * (size_t)(new_cap - model->cap_trees));
                model->trees = tmp;
                model->cap_trees = new_cap;
            }
            cur = &model->trees[model->num_trees++];
        } else if (cur == NULL) {
            if (strncmp(line, "max_feature_idx=", 16) == 0) {
                model->num_features = (int32_t)strtol(line + 16, NULL, 10) + 1;
            } else if (strncmp(line, "objective=", 10) == 0) {
                const char* sig = strstr(line + 10, "sigmoid:");
                if (sig) {
                    double s = strtod(sig + 8, NULL);
                    if (s > 0.0) model->sigmoid = s;
                }
            } else if (strcmp(line, "end of trees") == 0) {
                break;
            }
        } else {
            if (strcmp(line, "end of trees") == 0 || line[0] == '\0') {
                if (strcmp(line, "end of trees") == 0) break;
                cur = NULL;
            } else if (strncmp(line, "num_leaves=", 11) == 0) {
                cur->num_leaves = (int32_t)strtol(line + 11, NULL, 10);
            } else if (strncmp(line, "num_cat=", 8) == 0) {
                cur->num_cat = (int32_t)strtol(line + 8, NULL, 10);
            } else if (strncmp(line, "split_feature=", 14) == 0) {
                cur->split_feature = parse_i32_list(line + 14, cur->num_leaves, NULL);
            } else if (strncmp(line, "threshold=", 10) == 0) {
                cur->threshold = parse_f64_list(line + 10, cur->num_leaves, NULL);
            } else if (strncmp(line, "decision_type=", 14) == 0) {
                cur->decision_type = parse_u8_list(line + 14, cur->num_leaves, NULL);
            } else if (strncmp(line, "left_child=", 11) == 0) {
                cur->left_child = parse_i32_list(line + 11, cur->num_leaves, NULL);
            } else if (strncmp(line, "right_child=", 12) == 0) {
                cur->right_child = parse_i32_list(line + 12, cur->num_leaves, NULL);
            } else if (strncmp(line, "leaf_value=", 11) == 0) {
                cur->leaf_value = parse_f64_list(line + 11, cur->num_leaves, NULL);
            } else if (strncmp(line, "cat_boundaries=", 15) == 0) {
                cur->cat_boundaries = parse_i32_list(line + 15, cur->num_cat + 1, NULL);
            } else if (strncmp(line, "cat_threshold=", 14) == 0) {
                cur->cat_threshold = parse_u32_list(line + 14, NULL);
            }
        }

        line = nl ? (nl + 1) : NULL;
    }

    free(text);

    if (model->num_trees == 0 || model->num_features <= 0) {
        ember_model_free(model);
        return NULL;
    }
    return model;
}

EMBER_API void ember_model_free(EmberModel* model) {
    if (!model) return;
    if (model->trees) {
        for (int32_t i = 0; i < model->num_trees; i++) {
            free_tree(&model->trees[i]);
        }
        free(model->trees);
    }
    free(model);
}

EMBER_API int32_t ember_model_num_features(const EmberModel* model) {
    return model ? model->num_features : 0;
}

EMBER_API int32_t ember_model_num_trees(const EmberModel* model) {
    return model ? model->num_trees : 0;
}

static double eval_tree(const EmberTree* t, const float* features, int32_t num_features) {
    if (t->num_leaves <= 1 || !t->split_feature || !t->leaf_value) {
        return t->leaf_value ? t->leaf_value[0] : 0.0;
    }
    int32_t node = 0;
    while (node >= 0) {
        int32_t feat = t->split_feature[node];
        double fval = (feat >= 0 && feat < num_features) ? (double)features[feat] : 0.0;
        uint8_t dt = t->decision_type[node];
        bool go_left;
        if (dt & 1) {
            /* Categorical bitset split */
            int32_t cat_idx = (int32_t)t->threshold[node];
            go_left = false;
            if (!isnan(fval) && isfinite(fval) && fval >= 0.0 &&
                t->cat_boundaries && t->cat_threshold &&
                cat_idx >= 0 && cat_idx < t->num_cat) {
                int32_t b_start = t->cat_boundaries[cat_idx];
                int32_t b_end = t->cat_boundaries[cat_idx + 1];
                int32_t ival = (int32_t)fval;
                int32_t word_idx = ival >> 5;
                int32_t bit_idx = ival & 31;
                if (word_idx >= 0 && (b_start + word_idx) < b_end) {
                    go_left = ((t->cat_threshold[b_start + word_idx] >> bit_idx) & 1U) != 0U;
                }
            }
        } else {
            /* Numerical split: LightGBM default handles NaN via bit 1 (default_left) */
            if (isnan(fval)) {
                go_left = (dt & 2) != 0;
            } else {
                go_left = (fval <= t->threshold[node]);
            }
        }
        node = go_left ? t->left_child[node] : t->right_child[node];
    }
    int32_t leaf_idx = ~node;
    if (leaf_idx < 0 || leaf_idx >= t->num_leaves) return 0.0;
    return t->leaf_value[leaf_idx];
}

EMBER_API double ember_model_predict_features(
    const EmberModel* model,
    const float* features,
    int32_t num_features
) {
    if (!model || !features || num_features != model->num_features) return -1.0;
    double raw = 0.0;
    for (int32_t i = 0; i < model->num_trees; i++) {
        raw += eval_tree(&model->trees[i], features, num_features);
    }
    double prob = 1.0 / (1.0 + exp(-model->sigmoid * raw));
    if (prob < 0.0) prob = 0.0;
    if (prob > 1.0) prob = 1.0;
    return prob;
}

EMBER_API EmberResult ember_scan_bytes(
    const EmberModel* model,
    const uint8_t* data,
    size_t len
) {
    EmberResult res;
    memset(&res, 0, sizeof(res));
    if (!model || (len > 0 && !data)) {
        res.error_code = -1;
        return res;
    }
    if (model->num_features != EMBER_FULL_DIM) {
        res.error_code = -3;
        return res;
    }

    int32_t t0 = now_ms();
    float features[EMBER_FULL_DIM];
    int32_t rc = ember_extract_nonpe_features(
        data, len, features, &res.entropy, &res.num_strings, res.string_hits
    );
    if (rc != 0) {
        res.error_code = rc;
        return res;
    }

    double prob = ember_model_predict_features(model, features, EMBER_FULL_DIM);
    int32_t t1 = now_ms();

    if (prob < 0.0) {
        res.error_code = -3;
        return res;
    }
    res.ok = 1;
    res.error_code = 0;
    res.malicious_prob = prob;
    res.file_size = (uint64_t)len;
    res.parse_time_ms = (t1 >= t0) ? (t1 - t0) : 0;
    return res;
}

EMBER_API EmberResult ember_scan_file(
    const EmberModel* model,
    const char* file_path
) {
    EmberResult res;
    memset(&res, 0, sizeof(res));
    if (!model || !file_path) {
        res.error_code = -1;
        return res;
    }

    FILE* f = fopen(file_path, "rb");
    if (!f) {
        res.error_code = -2;
        return res;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        res.error_code = -2;
        return res;
    }
    long sz = ftell(f);
    if (sz <= 0 || sz > 64L * 1024L * 1024L) {
        fclose(f);
        res.error_code = -2;
        return res;
    }
    rewind(f);

    uint8_t* buf = (uint8_t*)malloc((size_t)sz);
    if (!buf) {
        fclose(f);
        res.error_code = -2;
        return res;
    }
    size_t nread = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (nread != (size_t)sz) {
        free(buf);
        res.error_code = -2;
        return res;
    }

    res = ember_scan_bytes(model, buf, (size_t)sz);
    free(buf);
    return res;
}
