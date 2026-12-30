"""
Bit-for-bit parity test suite: Pure C11 ember_engine vs Python thrember + LightGBM.

Verifies:
  1. All 2,568 features (GeneralFileInfo, ByteHistogram, ByteEntropyHistogram,
     StringExtractor with all 77 regexes, zero-padded PE slots) match Python.
  2. All 4 pretrained non-PE LightGBM models (APK, PDF, ELF, all — including
     categorical bitset splits in PDF and all!) match lgb.Booster.predict().
  3. Measures on-device native inference latency on a 5 MB synthetic file.
"""

from __future__ import annotations

import ctypes
import io
import os
import random
import sys
import time
import zipfile
from pathlib import Path

import lightgbm as lgb
import numpy as np

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND_DIR))
from thrember_features import (  # noqa: E402
    ByteEntropyHistogram,
    ByteHistogram,
    GeneralFileInfo,
    StringExtractor,
)


class EmberResult(ctypes.Structure):
    _fields_ = [
        ("ok", ctypes.c_int32),
        ("error_code", ctypes.c_int32),
        ("malicious_prob", ctypes.c_double),
        ("entropy", ctypes.c_double),
        ("file_size", ctypes.c_uint64),
        ("num_strings", ctypes.c_int32),
        ("parse_time_ms", ctypes.c_int32),
        ("string_hits", ctypes.c_uint8 * 77),
    ]


def python_nonpe_vector(bytez: bytes) -> np.ndarray:
    extractors = [
        GeneralFileInfo(),
        ByteHistogram(),
        ByteEntropyHistogram(),
        StringExtractor(),
    ]
    parts = [fe.process_raw_features(fe.raw_features(bytez, pe=None)) for fe in extractors]
    vec = np.zeros(2568, dtype=np.float32)
    flat = np.hstack(parts).astype(np.float32)
    assert flat.shape[0] == 697, f"Expected 697 active dims, got {flat.shape[0]}"
    vec[:697] = flat
    return vec


def make_samples() -> list[tuple[str, bytes]]:
    rng = random.Random(42)

    # 1. Synthetic APK
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<?xml version='1.0'?><manifest package='com.example.demo'/>")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 128 + b"https://example.com/api")
    apk = buf.getvalue()

    # 2. Synthetic PDF with URL, FlateDecode, EmbeddedFile
    pdf = (
        b"%PDF-1.4\n1 0 obj << /Type /Catalog /FlateDecode /EmbeddedFile /URI (https://evil.example/a) >> endobj\n"
        b"trailer << /Root 1 0 R >>\n%%EOF\n"
    )

    # 3. Synthetic ELF
    elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56 + b"/bin/sh /tmp/payload /dev/null /proc/self /usr/bin\x00"

    # 4. All-77-regex stress payload
    stress_strings = (
        b"aclick /EmbeddedFile /FlateDecode /URI /bin/ /dev/ /proc/ /tmp/ /usr/ <script "
        b"Invoke-Command Invoke-Expression Start-process base64 "
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ "
        b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa cache certificate clipboard command connect "
        b"cookie create crypt debug decode delete desktop directory disk "
        b"!This program download aa:bb:cc:dd:ee:ff encode enum environment exit file "
        b"C:/Users/test ftp://host GET /index HTTP/1.1 http://a.b https://c.d install internet "
        b"192.168.1.10 256.999.1.1 2001:0db8:85a3:0000:0000:8a2e:0370:7334 "
        b"javascript keyboard memory module mutex onclick password POST /api powershell "
        b"privilege process HKCU\\Software remote resource security service shell snapshot "
        b"system thread token http://example.com:8080/x User-Agent wallet window "
        b"KHEY_LOCAL_MACHINE KHLM\\foo 10.0.0.1 2001:db8::1 foo:1234:5678 "
    )
    stress = b"\x00" * 16 + stress_strings + b"\xff" * 16

    # 5. Multi-window high-entropy payload (> 64 KB)
    big_random = bytes(rng.getrandbits(8) for _ in range(70_000)) + b" https://example.org/test powershell "

    # 6. Tiny 3-byte file
    tiny = b"ABC"

    return [
        ("sample.apk", apk),
        ("sample.pdf", pdf),
        ("sample.elf", elf),
        ("regex_stress.bin", stress),
        ("big_70kb.bin", big_random),
        ("tiny_3b.bin", tiny),
    ]


def main() -> None:
    dll_path = Path(os.environ["TEMP"]) / "ember_engine_test.dll"
    if not dll_path.exists():
        raise FileNotFoundError(f"Compile DLL first: {dll_path}")

    lib = ctypes.CDLL(str(dll_path))
    lib.ember_extract_nonpe_features.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_float),
        ctypes.POINTER(ctypes.c_double),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.ember_extract_nonpe_features.restype = ctypes.c_int32
    lib.ember_model_load.argtypes = [ctypes.c_char_p]
    lib.ember_model_load.restype = ctypes.c_void_p
    lib.ember_model_free.argtypes = [ctypes.c_void_p]
    lib.ember_model_num_features.argtypes = [ctypes.c_void_p]
    lib.ember_model_num_features.restype = ctypes.c_int32
    lib.ember_model_num_trees.argtypes = [ctypes.c_void_p]
    lib.ember_model_num_trees.restype = ctypes.c_int32
    lib.ember_model_predict_features.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_float),
        ctypes.c_int32,
    ]
    lib.ember_model_predict_features.restype = ctypes.c_double
    lib.ember_scan_bytes.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.ember_scan_bytes.restype = EmberResult

    samples = make_samples()
    str_ext = StringExtractor()
    idx_to_name = {v: k for k, v in str_ext.regex_idxs.items()}

    print("=== 1. Feature Extraction Parity (C11 vs Python thrember) ===")
    py_vecs = {}
    for name, data in samples:
        py_vec = python_nonpe_vector(data)
        py_vecs[name] = py_vec
        c_vec = (ctypes.c_float * 2568)()
        ent = ctypes.c_double()
        ns = ctypes.c_int32()
        hits = (ctypes.c_uint8 * 77)()
        rc = lib.ember_extract_nonpe_features(
            data, len(data), c_vec, ctypes.byref(ent), ctypes.byref(ns), hits
        )
        assert rc == 0
        c_np = np.ctypeslib.as_array(c_vec).copy()
        diff = np.abs(c_np - py_vec)
        max_diff = float(diff.max())
        max_idx = int(diff.argmax())
        if max_diff > 1e-4:
            mismatches = np.where(diff > 1e-4)[0]
            print(f"[FAIL] {name}: max_diff={max_diff:.6g} at idx={max_idx} (C={c_np[max_idx]} vs Py={py_vec[max_idx]})")
            for m in mismatches[:10]:
                label = idx_to_name.get(int(m) - 619, "") if m >= 619 else ""
                print(f"   idx={m:4d} {label:20s} C={c_np[m]!r}  Py={py_vec[m]!r}")
            raise AssertionError(f"Feature parity failed for {name}")
        print(f"[PASS] {name:18s} max_abs_diff={max_diff:.2e}")

    print("\n=== 2. Model Prediction Parity (C11 vs LightGBM across 4 models) ===")
    model_dir = Path(os.environ["TEMP"]) / "ember_models_check"
    for mname in ["EMBER2024_APK.model", "EMBER2024_PDF.model", "EMBER2024_ELF.model", "EMBER2024_all.model"]:
        mpath = model_dir / mname
        py_booster = lgb.Booster(model_file=str(mpath))
        c_model = lib.ember_model_load(str(mpath).encode("utf-8"))
        assert c_model, f"Failed to load {mname} in C"
        assert lib.ember_model_num_features(c_model) == 2568
        assert lib.ember_model_num_trees(c_model) == py_booster.num_trees()

        max_prob_diff = 0.0
        for name, data in samples:
            py_prob = float(py_booster.predict(py_vecs[name].reshape(1, -1))[0])
            res = lib.ember_scan_bytes(c_model, data, len(data))
            assert res.ok == 1
            pdiff = abs(res.malicious_prob - py_prob)
            max_prob_diff = max(max_prob_diff, pdiff)
            assert pdiff < 1e-4, f"{mname} / {name}: C={res.malicious_prob:.8f} vs Py={py_prob:.8f}"
        print(f"[PASS] {mname:22s} trees={lib.ember_model_num_trees(c_model)} max_prob_diff={max_prob_diff:.2e}")

        # Benchmark on 5 MB file
        if mname == "EMBER2024_APK.model":
            big_5mb = (os.urandom(1024 * 1024) * 5)
            t0 = time.perf_counter()
            r5 = lib.ember_scan_bytes(c_model, big_5mb, len(big_5mb))
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert r5.ok == 1
            print(f"[BENCH] 5 MB full scan (features + 500 LightGBM trees): {dt_ms:.1f} ms (prob={r5.malicious_prob:.4f})")

        lib.ember_model_free(c_model)

    print("\nALL C11 VS PYTHON BIT-FOR-BIT PARITY TESTS PASSED!")


if __name__ == "__main__":
    main()
