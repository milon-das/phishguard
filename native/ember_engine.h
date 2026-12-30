#ifndef EMBER_ENGINE_H
#define EMBER_ENGINE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
  #define EMBER_API __declspec(dllexport)
#else
  #define EMBER_API __attribute__((visibility("default")))
#endif

#define EMBER_FULL_DIM    2568
#define EMBER_NONPE_DIM    696
#define EMBER_NUM_REGEXES   77

typedef struct EmberModel EmberModel;

typedef struct EmberResult {
    int32_t ok;                  /* 1 on success, 0 on error */
    int32_t error_code;          /* 0 ok, -1 bad args, -2 io/parse, -3 dim mismatch */
    double  malicious_prob;      /* sigmoid probability in [0.0, 1.0] */
    double  entropy;             /* whole-file Shannon entropy [0.0, 8.0] */
    uint64_t file_size;
    int32_t num_strings;
    int32_t parse_time_ms;       /* feature extraction + inference duration */
    uint8_t string_hits[EMBER_NUM_REGEXES]; /* non-zero counts capped at 255 for UI explanation */
} EmberResult;

/**
 * Load a LightGBM version=v4 text model file (.model) into memory.
 * Returns NULL on failure. Thread-safe for concurrent read-only predict calls.
 */
EMBER_API EmberModel* ember_model_load(const char* model_path);

/**
 * Free a loaded model.
 */
EMBER_API void ember_model_free(EmberModel* model);

/**
 * Return the expected feature count (2568 for EMBER2024 benchmark models).
 */
EMBER_API int32_t ember_model_num_features(const EmberModel* model);

/**
 * Return the number of trees in the loaded model.
 */
EMBER_API int32_t ember_model_num_trees(const EmberModel* model);

/**
 * Extract the exact EMBER Feature Version 3 non-PE vector (696 active dims,
 * indices 696..2567 zero-padded) from raw bytes.
 * `out_features` must hold EMBER_FULL_DIM (2568) floats.
 * `out_entropy` and `out_num_strings` and `out_string_hits` may be NULL.
 * Returns 0 on success.
 */
EMBER_API int32_t ember_extract_nonpe_features(
    const uint8_t* data,
    size_t len,
    float* out_features,
    double* out_entropy,
    int32_t* out_num_strings,
    uint8_t* out_string_hits
);

/**
 * Run LightGBM binary sigmoid inference on a 2568-dim float32 feature vector.
 * Returns probability in [0.0, 1.0], or negative value on error.
 */
EMBER_API double ember_model_predict_features(
    const EmberModel* model,
    const float* features,
    int32_t num_features
);

/**
 * Convenience: read file from `file_path`, extract EMBER v3 non-PE features,
 * and run LightGBM prediction in a single native call (zero Dart heap copy).
 */
EMBER_API EmberResult ember_scan_file(
    const EmberModel* model,
    const char* file_path
);

/**
 * Convenience: scan raw in-memory bytes directly (useful for unit tests).
 */
EMBER_API EmberResult ember_scan_bytes(
    const EmberModel* model,
    const uint8_t* data,
    size_t len
);

#ifdef __cplusplus
}
#endif

#endif /* EMBER_ENGINE_H */
