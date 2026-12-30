#!/usr/bin/env python3
"""
Download the 8 pretrained EMBER2024 LightGBM malware detection models
from Hugging Face (joyce8/EMBER2024-benchmark-models).

Reference:
  Robert J. Joyce et al., "EMBER2024 - A Benchmark Dataset for Holistic
  Evaluation of Malware Classifiers", KDD '25 (arXiv:2506.05074).
  Repository: https://github.com/FutureComputing4AI/EMBER2024

Note:
  EMBER2024_family.model (458 MB) and auxiliary multi-label tag models are
  intentionally excluded so the service fits cleanly within Render's 512 MB RAM.
  The 8 detection models total ~29.7 MB (~3.7 MB each).
"""

import os
import sys
from pathlib import Path

from huggingface_hub import hf_hub_download

REPO_ID = "joyce8/EMBER2024-benchmark-models"

DETECTION_MODELS = (
    "EMBER2024_all.model",
    "EMBER2024_PE.model",
    "EMBER2024_Win32.model",
    "EMBER2024_Win64.model",
    "EMBER2024_Dot_Net.model",
    "EMBER2024_APK.model",
    "EMBER2024_ELF.model",
    "EMBER2024_PDF.model",
)

MIN_MODEL_SIZE_BYTES = 1_000_000  # Sanity check: each model is ~3.7 MB


def get_model_dir() -> Path:
    env_dir = os.getenv("EMBER_MODEL_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return Path(__file__).resolve().parent / "models"


def download_detection_models(model_dir: Path | None = None) -> list[Path]:
    target_dir = model_dir or get_model_dir()
    target_dir.mkdir(parents=True, exist_ok=True)

    downloaded: list[Path] = []
    for filename in DETECTION_MODELS:
        dest = target_dir / filename
        if dest.exists() and dest.stat().st_size >= MIN_MODEL_SIZE_BYTES:
            print(f"[OK] Already present: {filename} ({dest.stat().st_size / 1e6:.2f} MB)")
            downloaded.append(dest)
            continue

        print(f"[DL] Downloading {filename} from {REPO_ID}...")
        local_path = Path(
            hf_hub_download(
                repo_id=REPO_ID,
                filename=filename,
                local_dir=str(target_dir),
            )
        )
        size = local_path.stat().st_size
        if size < MIN_MODEL_SIZE_BYTES:
            raise RuntimeError(f"Downloaded model {filename} looks corrupt ({size} bytes)")
        print(f"[OK] Saved {filename} ({size / 1e6:.2f} MB)")
        downloaded.append(local_path)

    return downloaded


def main() -> int:
    print("=" * 68)
    print("EMBER2024 Pretrained Detection Model Setup")
    print("=" * 68)
    try:
        paths = download_detection_models()
        total_mb = sum(p.stat().st_size for p in paths) / 1e6
        print("=" * 68)
        print(f"Ready: {len(paths)}/{len(DETECTION_MODELS)} models ({total_mb:.2f} MB total)")
        print("=" * 68)
        return 0
    except Exception as exc:
        print(f"[ERROR] Failed to download EMBER2024 models: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
