"""
Cybersecurity Toolkit - EMBER2024 Layer 2 Malware Detection Backend.

VirusTotal lookups are executed directly on the Android client using the user's
own API key (Layer 1). This Render service performs EMBER2024 static file
classification (Layer 2) for APK, PDF, ELF, Win32, Win64, .NET, and general
binary files using EMBER Feature Version 3 + pretrained LightGBM classifiers.

Paper:
  Robert J. Joyce et al., "EMBER2024 - A Benchmark Dataset for Holistic
  Evaluation of Malware Classifiers", KDD '25 (arXiv:2506.05074).
"""

from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager
from typing import Any, Optional

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

try:
    from .ember_service import (
        DEFAULT_MALICIOUS_THRESHOLD,
        DEFAULT_SUSPICIOUS_THRESHOLD,
        MODEL_KEYS,
        PAPER_BENCHMARK_AUC,
        Ember2024Service,
    )
    from .share_signaling import router as share_signaling_router
except ImportError:
    from ember_service import (
        DEFAULT_MALICIOUS_THRESHOLD,
        DEFAULT_SUSPICIOUS_THRESHOLD,
        MODEL_KEYS,
        PAPER_BENCHMARK_AUC,
        Ember2024Service,
    )
    from share_signaling import router as share_signaling_router

MAX_FILE_SIZE_MB = int(os.getenv("MAX_FILE_SIZE_MB", "32"))
MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024
READ_CHUNK_BYTES = 1024 * 1024  # 1 MB chunks to enforce size limit safely
MAX_CONCURRENT_SCANS = int(os.getenv("MAX_CONCURRENT_SCANS", "4"))

ember_service: Optional[Ember2024Service] = None
_scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global ember_service
    print("=" * 72, flush=True)
    print("Initializing EMBER2024 Layer 2 Malware Detection Backend...", flush=True)
    ember_service = Ember2024Service()
    loaded = ember_service.loaded_models()
    print(f"Loaded models ({len(loaded)}/{len(MODEL_KEYS)}): {', '.join(loaded)}", flush=True)
    if ember_service.load_errors:
        print(f"Missing/failed models: {ember_service.load_errors}", flush=True)
    print(
        f"Max file size: {MAX_FILE_SIZE_MB} MB | "
        f"Max concurrent scans: {MAX_CONCURRENT_SCANS}",
        flush=True,
    )
    print("=" * 72, flush=True)
    yield


app = FastAPI(
    title="Cybersecurity Toolkit - EMBER2024 Layer 2 API",
    version="3.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "HEAD"],
    allow_headers=["Content-Type"],
)

app.include_router(share_signaling_router)


class FileScanResponse(BaseModel):
    filename: str
    sha256: str
    file_size: int
    file_type: str
    model_used: str
    model_key: str
    feature_version: int
    feature_dim: int
    active_feature_dim: int
    is_pe: bool
    entropy: float
    parse_warnings_count: int
    verdict: str
    confidence: float
    malicious_probability: float
    benign_probability: float
    prediction: str
    thresholds: dict[str, float]
    paper_benchmark: Optional[dict[str, float]] = None
    method_used: str
    details: str
    signals: list[dict[str, Any]]
    ember_result: dict[str, Any]


@app.get("/")
async def root():
    ready = ember_service is not None and ember_service.is_ready
    return {
        "service": "Cybersecurity Toolkit - EMBER2024 Layer 2 API",
        "version": "3.0.0",
        "status": "running" if ready else "degraded",
        "model_family": "EMBER2024 (LightGBM + EMBER Feature v3)",
        "paper": "arXiv:2506.05074 (KDD '25)",
        "loaded_models": ember_service.loaded_models() if ember_service else [],
        "endpoints": {
            "health": "GET /health",
            "models": "GET /models",
            "check_file": "POST /check-file",
            "share_ice_config": "GET /share/ice-config",
            "share_signaling": "WS /ws/share/{room_id}?role=sender|receiver",
        },
    }


@app.get("/health")
@app.head("/health")
async def health():
    loaded = ember_service.loaded_models() if ember_service else []
    ready = len(loaded) > 0
    return {
        "status": "healthy" if ready else "no_models_loaded",
        "ember_ready": ready,
        "loaded_models": loaded,
        "loaded_count": len(loaded),
        "expected_count": len(MODEL_KEYS),
        "max_file_size_mb": MAX_FILE_SIZE_MB,
        "mode": "ember2024_layer2_file_scan",
        "virus_total_handled_by": "flutter_client",
    }


@app.get("/models")
async def list_models():
    loaded = set(ember_service.loaded_models()) if ember_service else set()
    return {
        "feature_version": 3,
        "feature_dim": 2568,
        "non_pe_active_dim": 696,
        "thresholds": {
            "suspicious": DEFAULT_SUSPICIOUS_THRESHOLD,
            "malicious": DEFAULT_MALICIOUS_THRESHOLD,
        },
        "models": [
            {
                "key": key,
                "filename": filename,
                "loaded": key in loaded,
                "paper_benchmark": PAPER_BENCHMARK_AUC.get(key),
            }
            for key, filename in MODEL_KEYS.items()
        ],
        "errors": ember_service.load_errors if ember_service else {},
    }


@app.post("/check-file", response_model=FileScanResponse)
async def check_file(file: UploadFile = File(...)):
    """Run EMBER2024 Feature v3 extraction and LightGBM malware scoring on a file."""
    if ember_service is None or not ember_service.is_ready:
        raise HTTPException(
            status_code=503,
            detail="EMBER2024 models are not loaded on the server.",
        )

    if _scan_semaphore.locked():
        raise HTTPException(
            status_code=503,
            detail="Server is busy scanning other files. Please retry shortly.",
            headers={"Retry-After": "10"},
        )

    async with _scan_semaphore:
        chunks = bytearray()
        total = 0
        while True:
            chunk = await file.read(READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_SIZE_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"File exceeds maximum allowed size of {MAX_FILE_SIZE_MB} MB.",
                )
            chunks.extend(chunk)

        if total == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        filename = os.path.basename(file.filename or "unknown")
        file_bytes = bytes(chunks)
        del chunks

        try:
            result = await asyncio.to_thread(
                ember_service.analyze_bytes,
                file_bytes,
                filename,
            )
            print(
                f"[EMBER2024] file={filename} type={result['file_type']} "
                f"model={result['model_key']} verdict={result['verdict']} "
                f"prob={result['malicious_probability']:.4f}",
                flush=True,
            )
            return FileScanResponse(**result)
        except HTTPException:
            raise
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            print(
                f"[EMBER2024] Scan error for {filename}: {type(exc).__name__}: {exc}",
                flush=True,
            )
            raise HTTPException(
                status_code=500,
                detail=f"EMBER2024 analysis failed: {type(exc).__name__}",
            ) from exc


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8000")))
