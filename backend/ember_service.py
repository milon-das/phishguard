"""
EMBER2024 Static Malware Detection Service (Layer 2).

Implements the exact EMBER Feature Version 3 pipeline and LightGBM benchmark
classifiers described in:
  Robert J. Joyce et al., "EMBER2024 - A Benchmark Dataset for Holistic
  Evaluation of Malware Classifiers", KDD '25 (arXiv:2506.05074).
  https://github.com/FutureComputing4AI/EMBER2024

Model routing (matching Table 2 & Section 4.2 of EMBER2024):
  - Win32 PE    -> EMBER2024_Win32.model   (fallback: PE -> all)
  - Win64 PE    -> EMBER2024_Win64.model   (fallback: PE -> all)
  - .NET PE     -> EMBER2024_Dot_Net.model (fallback: PE -> all)
  - Other PE    -> EMBER2024_PE.model      (fallback: all)
  - APK         -> EMBER2024_APK.model     (fallback: all)
  - ELF         -> EMBER2024_ELF.model     (fallback: all)
  - PDF         -> EMBER2024_PDF.model     (fallback: all)
  - Other/Unk   -> EMBER2024_all.model

All 8 benchmark LightGBM boosters expect the full 2,568-dim EMBER v3 vector
(non-PE feature slots beyond index 696 are zero-padded by PEFeatureExtractor).
"""

from __future__ import annotations

import hashlib
import io
import os
import zipfile
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import pefile

try:
    from .download_models import DETECTION_MODELS, get_model_dir
    from .thrember_features import PEFeatureExtractor
except ImportError:
    from download_models import DETECTION_MODELS, get_model_dir
    from thrember_features import PEFeatureExtractor

MODEL_KEYS: dict[str, str] = {
    "all": "EMBER2024_all.model",
    "PE": "EMBER2024_PE.model",
    "Win32": "EMBER2024_Win32.model",
    "Win64": "EMBER2024_Win64.model",
    "Dot_Net": "EMBER2024_Dot_Net.model",
    "APK": "EMBER2024_APK.model",
    "ELF": "EMBER2024_ELF.model",
    "PDF": "EMBER2024_PDF.model",
}

FALLBACK_CHAIN: dict[str, tuple[str, ...]] = {
    "Win32": ("Win32", "PE", "all"),
    "Win64": ("Win64", "PE", "all"),
    "Dot_Net": ("Dot_Net", "PE", "all"),
    "PE": ("PE", "all"),
    "APK": ("APK", "all"),
    "ELF": ("ELF", "all"),
    "PDF": ("PDF", "all"),
    "Unknown": ("all",),
}

# Paper benchmark metrics (Table 5, KDD '25) for transparency in API output
PAPER_BENCHMARK_AUC: dict[str, dict[str, float]] = {
    "all": {"roc_auc": 0.9969, "pr_auc": 0.9971},
    "PE": {"roc_auc": 0.9982, "pr_auc": 0.9983},
    "Win32": {"roc_auc": 0.9984, "pr_auc": 0.9986},
    "Win64": {"roc_auc": 0.9989, "pr_auc": 0.9990},
    "Dot_Net": {"roc_auc": 0.9980, "pr_auc": 0.9981},
    "APK": {"roc_auc": 0.9868, "pr_auc": 0.9877},
    "ELF": {"roc_auc": 0.9933, "pr_auc": 0.9933},
    "PDF": {"roc_auc": 0.9912, "pr_auc": 0.9933},
}

DEFAULT_MALICIOUS_THRESHOLD = float(os.getenv("EMBER_MALICIOUS_THRESHOLD", "0.70"))
DEFAULT_SUSPICIOUS_THRESHOLD = float(os.getenv("EMBER_SUSPICIOUS_THRESHOLD", "0.40"))

_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14
_PE32_MAGIC = 0x10B
_PE32_PLUS_MAGIC = 0x20B
_MACHINE_I386 = 0x014C
_MACHINE_AMD64 = 0x8664
_MACHINE_ARM64 = 0xAA64


def detect_file_type(file_bytes: bytes, filename: str = "") -> str:
    """Identify the EMBER2024 file category from magic bytes and structure."""
    ext = Path(filename or "").suffix.lower()

    if len(file_bytes) >= 4 and file_bytes[:4] == b"\x7fELF":
        return "ELF"

    if len(file_bytes) >= 4 and file_bytes[:4] == b"%PDF":
        return "PDF"

    # ZIP-based container: inspect safely to distinguish Android APKs
    if len(file_bytes) >= 4 and file_bytes[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        if ext in (".apk", ".xapk", ".apks"):
            return "APK"
        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
                names = set(zf.namelist())
                if "AndroidManifest.xml" in names or "classes.dex" in names:
                    return "APK"
        except (zipfile.BadZipFile, OSError, ValueError):
            pass

    # Windows Portable Executable (Win32 / Win64 / .NET / generic PE)
    if len(file_bytes) >= 2 and file_bytes[:2] == b"MZ":
        pe = None
        try:
            pe = pefile.PE(data=file_bytes, fast_load=True)
            data_dirs = getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", [])
            if len(data_dirs) > _IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR:
                com_dir = data_dirs[_IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR]
                if getattr(com_dir, "VirtualAddress", 0) != 0 and getattr(com_dir, "Size", 0) != 0:
                    return "Dot_Net"

            magic = getattr(pe.OPTIONAL_HEADER, "Magic", 0)
            machine = getattr(pe.FILE_HEADER, "Machine", 0)
            if magic == _PE32_PLUS_MAGIC or machine in (_MACHINE_AMD64, _MACHINE_ARM64):
                return "Win64"
            if magic == _PE32_MAGIC or machine == _MACHINE_I386:
                return "Win32"
            return "PE"
        except Exception:
            return "PE"
        finally:
            if pe is not None:
                pe.close()

    # Extension fallback only when magic header is ambiguous
    if ext == ".pdf":
        return "PDF"
    if ext in (".elf", ".so"):
        return "ELF"
    if ext in (".apk",):
        return "APK"
    return "Unknown"


def _build_signals(raw_features: dict[str, Any], file_type: str, prob: float) -> list[dict[str, Any]]:
    """Derive human-readable indicator signals from EMBER v3 raw features."""
    signals: list[dict[str, Any]] = []
    general = raw_features.get("general", {}) or {}
    entropy = float(general.get("entropy", 0.0) or 0.0)
    is_pe = bool(general.get("is_pe", 0))

    if entropy >= 7.2:
        signals.append({
            "name": "High Byte Entropy",
            "severity": "high" if entropy >= 7.6 else "medium",
            "detail": (
                f"File entropy is {entropy:.2f}/8.00 — high entropy can indicate "
                "packed, encrypted, or compressed payloads."
            ),
        })

    warnings = raw_features.get("pefilewarnings", []) or []
    if warnings:
        signals.append({
            "name": "PE Parse Warnings",
            "severity": "medium" if len(warnings) < 5 else "high",
            "detail": f"Detected {len(warnings)} structural warning(s) while parsing PE headers.",
        })

    if is_pe:
        auth = raw_features.get("authenticode", {}) or {}
        num_certs = int(auth.get("num_certs", 0) or 0)
        self_signed = bool(auth.get("self_signed", 0))
        parse_err = bool(auth.get("parse_error", 0))
        if num_certs == 0:
            signals.append({
                "name": "Unsigned Executable",
                "severity": "low",
                "detail": "No Authenticode digital signature was found.",
            })
        elif self_signed:
            signals.append({
                "name": "Self-Signed Certificate",
                "severity": "medium",
                "detail": "PE Authenticode signature appears to be self-signed.",
            })
        if parse_err:
            signals.append({
                "name": "Signature Parse Error",
                "severity": "medium",
                "detail": "Authenticode signature could not be cleanly parsed.",
            })

        section_info = raw_features.get("section", {}) or {}
        overlay = section_info.get("overlay", {}) or {}
        overlay_ratio = float(overlay.get("size_ratio", 0.0) or 0.0)
        if overlay_ratio >= 0.5:
            signals.append({
                "name": "Large PE Overlay",
                "severity": "medium",
                "detail": f"Overlay accounts for {overlay_ratio:.0%} of the executable size.",
            })

    strings_info = raw_features.get("strings", {}) or {}
    str_counts = strings_info.get("string_counts", {}) or {}
    suspicious_hits = sorted(
        (k, v) for k, v in str_counts.items()
        if v and k in {
            "powershell", "cmd.exe", "registry", "inject", "keylog",
            "screenshot", "clipboard", "wallet", "btc_wallet", "ransom",
            "virtualalloc", "writeprocessmemory", "createremotethread",
            "shellcode", "base64", "eval", "exec", "su", "chmod",
        }
    )
    if suspicious_hits:
        top = ", ".join(f"{k} ({v})" for k, v in suspicious_hits[:6])
        signals.append({
            "name": "Suspicious String Patterns",
            "severity": "medium",
            "detail": f"EMBER v3 matched notable strings: {top}.",
        })

    if prob >= DEFAULT_MALICIOUS_THRESHOLD:
        signals.insert(0, {
            "name": "EMBER2024 Classifier",
            "severity": "critical",
            "detail": (
                f"LightGBM ({file_type}) scored this file at {prob:.1%} malicious probability."
            ),
        })
    elif prob >= DEFAULT_SUSPICIOUS_THRESHOLD:
        signals.insert(0, {
            "name": "EMBER2024 Classifier",
            "severity": "high",
            "detail": (
                f"LightGBM ({file_type}) flagged elevated risk ({prob:.1%} malicious probability)."
            ),
        })
    else:
        signals.insert(0, {
            "name": "EMBER2024 Classifier",
            "severity": "info",
            "detail": (
                f"LightGBM ({file_type}) scored low static risk ({prob:.1%} malicious probability)."
            ),
        })

    return signals


def classify_probability(prob: float) -> tuple[str, float, str]:
    """Map malicious probability to (verdict, confidence, summary)."""
    if prob >= DEFAULT_MALICIOUS_THRESHOLD:
        return (
            "Malicious",
            prob,
            f"EMBER2024 detected high-risk static malware patterns ({prob:.1%} malicious probability).",
        )
    if prob >= DEFAULT_SUSPICIOUS_THRESHOLD:
        return (
            "Suspicious",
            prob,
            f"EMBER2024 detected suspicious static file characteristics ({prob:.1%} malicious probability).",
        )
    return (
        "Safe",
        1.0 - prob,
        f"EMBER2024 found low static malware probability ({prob:.1%}).",
    )


class Ember2024Service:
    """Thread-safe container for EMBER2024 feature extractor and 8 LightGBM boosters."""

    def __init__(self, model_dir: Path | None = None):
        self.model_dir = model_dir or get_model_dir()
        self.extractor = PEFeatureExtractor()
        self.models: dict[str, lgb.Booster] = {}
        self.load_errors: dict[str, str] = {}
        self._load_models()

    def _load_models(self) -> None:
        for key, filename in MODEL_KEYS.items():
            path = self.model_dir / filename
            if not path.exists():
                self.load_errors[key] = f"Missing model file: {path}"
                continue
            try:
                self.models[key] = lgb.Booster(model_file=str(path))
            except Exception as exc:
                self.load_errors[key] = f"{type(exc).__name__}: {exc}"

    @property
    def is_ready(self) -> bool:
        return len(self.models) > 0

    def loaded_models(self) -> list[str]:
        return sorted(self.models.keys())

    def select_model(self, file_type: str) -> tuple[str, lgb.Booster]:
        chain = FALLBACK_CHAIN.get(file_type, ("all",))
        for key in chain:
            if key in self.models:
                return key, self.models[key]
        if self.models:
            first_key = next(iter(self.models))
            return first_key, self.models[first_key]
        raise RuntimeError(
            "No EMBER2024 models are loaded. Run 'python backend/download_models.py'."
        )

    def analyze_bytes(self, file_bytes: bytes, filename: str = "") -> dict[str, Any]:
        if not file_bytes:
            raise ValueError("Uploaded file is empty.")

        sha256_hash = hashlib.sha256(file_bytes).hexdigest()
        file_type = detect_file_type(file_bytes, filename)
        model_key, booster = self.select_model(file_type)

        raw_features = self.extractor.raw_features(file_bytes)
        feature_vector = self.extractor.process_raw_features(raw_features)

        expected_dim = booster.num_feature()
        if feature_vector.shape[0] != expected_dim:
            raise RuntimeError(
                f"Feature dimension mismatch for {model_key}: "
                f"got {feature_vector.shape[0]}, expected {expected_dim}."
            )

        prediction = booster.predict(feature_vector.reshape(1, -1))
        malicious_prob = float(np.clip(prediction[0], 0.0, 1.0))
        benign_prob = 1.0 - malicious_prob
        is_supported_format = file_type != "Unknown"
        if is_supported_format:
            verdict, confidence, details = classify_probability(malicious_prob)
        else:
            verdict = "Unsupported"
            confidence = 0.0
            details = (
                "File format is outside EMBER2024's trained categories (APK, PDF, PE, ELF). "
                f"Raw heuristic score ({malicious_prob:.1%}) is experimental."
            )

        general = raw_features.get("general", {}) or {}
        entropy = round(float(general.get("entropy", 0.0) or 0.0), 4)
        is_pe = bool(general.get("is_pe", 0))
        warnings_count = len(raw_features.get("pefilewarnings", []) or [])
        signals = _build_signals(raw_features, model_key, malicious_prob)
        if not is_supported_format:
            signals.insert(0, {
                "name": "Unsupported Format (Experimental)",
                "severity": "info",
                "detail": (
                    "Trained for APKs, PDFs, Windows PE (.exe/.dll), and ELF binaries. "
                    f"Raw heuristic score: {malicious_prob:.1%}."
                ),
            })

        return {
            "filename": filename or "unknown",
            "sha256": sha256_hash,
            "file_size": len(file_bytes),
            "file_type": file_type,
            "model_used": MODEL_KEYS[model_key],
            "model_key": model_key,
            "feature_version": 3,
            "feature_dim": int(feature_vector.shape[0]),
            "active_feature_dim": 2568 if is_pe else 696,
            "is_pe": is_pe,
            "entropy": entropy,
            "parse_warnings_count": warnings_count,
            "verdict": verdict,
            "confidence": round(confidence, 6),
            "malicious_probability": round(malicious_prob, 6),
            "benign_probability": round(benign_prob, 6),
            "prediction": "Malicious" if malicious_prob >= DEFAULT_SUSPICIOUS_THRESHOLD else "Benign",
            "thresholds": {
                "suspicious": DEFAULT_SUSPICIOUS_THRESHOLD,
                "malicious": DEFAULT_MALICIOUS_THRESHOLD,
            },
            "paper_benchmark": PAPER_BENCHMARK_AUC.get(model_key),
            "method_used": "EMBER2024 LightGBM",
            "details": details,
            "signals": signals,
            "ember_result": {
                "model_used": MODEL_KEYS[model_key],
                "model_key": model_key,
                "file_type": file_type,
                "feature_version": 3,
                "feature_dim": int(feature_vector.shape[0]),
                "prediction": "Malicious" if malicious_prob >= DEFAULT_SUSPICIOUS_THRESHOLD else "Benign",
                "malicious_probability": round(malicious_prob, 6),
                "benign_probability": round(benign_prob, 6),
                "confidence": round(confidence, 6),
                "entropy": entropy,
                "is_pe": is_pe,
                "parse_warnings_count": warnings_count,
            },
        }
