"""Shannon entropy calculation and magic-byte header verification."""
import math
import os
from collections import Counter

MAGIC_HEADERS = {
    ".pdf": b"%PDF",
    ".png": b"\x89PNG\r\n\x1a\n",
    ".jpg": b"\xff\xd8\xff",
    ".jpeg": b"\xff\xd8\xff",
    ".zip": b"PK\x03\x04",
    ".docx": b"PK\x03\x04",
    ".xlsx": b"PK\x03\x04",
}

SUSPICIOUS_EXTENSIONS = {
    ".locked", ".encrypted", ".enc", ".crypt", ".wncry", ".ryuk", ".lockbit",
}


def calculate_shannon_entropy(file_path: str, sample_bytes: int = 65536) -> float:
    """Return Shannon entropy H(X) in [0.0, 8.0] bits/byte."""
    if not os.path.isfile(file_path):
        return 0.0
    with open(file_path, "rb") as f:
        data = f.read(sample_bytes)
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def check_magic_header(file_path: str) -> bool:
    """Return True if header matches expected magic bytes (or unknown ext)."""
    ext = os.path.splitext(file_path)[1].lower()
    expected = MAGIC_HEADERS.get(ext)
    if expected is None or not os.path.isfile(file_path):
        return True
    try:
        with open(file_path, "rb") as f:
            header = f.read(len(expected))
        return header.startswith(expected)
    except OSError:
        return False


def has_suspicious_extension(file_path: str) -> bool:
    """Detect appended double extensions or known ransomware extensions."""
    lower = os.path.basename(file_path).lower()
    _, ext = os.path.splitext(lower)
    if ext in SUSPICIOUS_EXTENSIONS:
        return True
    # Double extension like report.pdf.xyz123
    parts = lower.split(".")
    if len(parts) >= 3 and f".{parts[-2]}" in MAGIC_HEADERS and ext not in MAGIC_HEADERS:
        return True
    return False
