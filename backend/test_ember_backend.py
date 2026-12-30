"""
End-to-end verification tests for the EMBER2024 Layer 2 backend.

Tests:
  1. Model loading (all 8 detection models from EMBER2024-benchmark-models)
  2. File-type detection routing (PDF, ELF, APK, PE/Win32, unknown)
  3. Full EMBER Feature v3 extraction (2,568 dims) + LightGBM scoring
  4. FastAPI endpoints: GET /health, GET /models, POST /check-file
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from download_models import download_detection_models
from ember_service import Ember2024Service, detect_file_type
import main as api_main


def make_synthetic_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<?xml version='1.0'?><manifest package='com.example.test'/>")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 128 + b"https://example.com")
    return buf.getvalue()


def make_synthetic_pdf() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [] /Count 0 >> endobj\n"
        b"trailer << /Root 1 0 R >>\n%%EOF\n"
    )


def make_synthetic_elf() -> bytes:
    return b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56 + b"/bin/sh\x00"


def main() -> None:
    model_dir = Path(__file__).resolve().parent / "models"
    # Reuse cached models if already downloaded via EMBER_MODEL_DIR
    import os
    if os.getenv("EMBER_MODEL_DIR"):
        model_dir = Path(os.environ["EMBER_MODEL_DIR"])
    else:
        download_detection_models(model_dir)

    svc = Ember2024Service(model_dir=model_dir)
    assert len(svc.loaded_models()) == 8, f"Expected 8 models, got {svc.loaded_models()}"
    print(f"[PASS] Loaded all 8 EMBER2024 models: {svc.loaded_models()}")

    samples = [
        ("sample.apk", make_synthetic_apk(), "APK"),
        ("sample.pdf", make_synthetic_pdf(), "PDF"),
        ("sample.elf", make_synthetic_elf(), "ELF"),
        ("sample.bin", b"hello world synthetic binary payload 12345", "Unknown"),
    ]
    for name, data, expected_type in samples:
        detected = detect_file_type(data, name)
        assert detected == expected_type, f"{name}: expected {expected_type}, got {detected}"
        res = svc.analyze_bytes(data, name)
        assert res["feature_version"] == 3
        assert res["feature_dim"] == 2568
        assert 0.0 <= res["malicious_probability"] <= 1.0
        assert res["verdict"] in ("Safe", "Suspicious", "Malicious")
        print(
            f"[PASS] {name:12s} -> type={res['file_type']:7s} "
            f"model={res['model_used']:24s} verdict={res['verdict']:10s} "
            f"prob={res['malicious_probability']:.4f}"
        )

    # Test FastAPI endpoints
    os.environ["EMBER_MODEL_DIR"] = str(model_dir)
    with TestClient(api_main.app) as client:
        r_health = client.get("/health")
        assert r_health.status_code == 200
        h = r_health.json()
        assert h["ember_ready"] is True and h["loaded_count"] == 8
        print(f"[PASS] GET /health -> {h['status']} ({h['loaded_count']}/8 models)")

        r_models = client.get("/models")
        assert r_models.status_code == 200
        assert r_models.json()["feature_dim"] == 2568
        print("[PASS] GET /models -> feature_dim=2568")

        r_scan = client.post(
            "/check-file",
            files={"file": ("test.apk", make_synthetic_apk(), "application/vnd.android.package-archive")},
        )
        assert r_scan.status_code == 200, r_scan.text
        body = r_scan.json()
        assert body["model_key"] == "APK"
        assert body["feature_version"] == 3
        print(f"[PASS] POST /check-file (test.apk) -> verdict={body['verdict']} prob={body['malicious_probability']:.4f}")

        r_empty = client.post("/check-file", files={"file": ("empty.bin", b"", "application/octet-stream")})
        assert r_empty.status_code == 400
        print("[PASS] POST /check-file (empty.bin) -> 400 rejected cleanly")

    print("\nALL EMBER2024 BACKEND TESTS PASSED!")


if __name__ == "__main__":
    main()
