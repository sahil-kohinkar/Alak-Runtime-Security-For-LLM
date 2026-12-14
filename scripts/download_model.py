"""One-time download script for the Threat DNA ONNX model.

The 704 MB model is not committed to this repository — it exceeds GitHub's 100 MB
file limit and ships as a release asset instead.

Usage:
    python scripts/download_model.py

Override the source if you host it elsewhere:
    export DNA_MODEL_URL="https://example.com/dna_model.onnx"
    export DNA_MODEL_SHA256="<hex-digest>"

Optional:
    DNA_MODEL_SIZE     expected size in bytes; a mismatch aborts the download

The default URL points at a GitHub release asset, which serves the file directly.
Google Drive and Mega do not: they return an HTML page for large downloads, so a
raw share link will not work here.
"""

import hashlib
import os
import sys
import urllib.request
from pathlib import Path

MODELS_DIR = Path(__file__).resolve().parent.parent / "app" / "fabrics" / "threat" / "dna" / "models"
DEST = MODELS_DIR / "dna_model.onnx"
CHUNK = 1024 * 1024

# Published release asset. Override with DNA_MODEL_URL to host it elsewhere.
DEFAULT_URL = "https://github.com/sahil-kohinkar/alak/releases/download/v0.1.0/dna_model.onnx"
DEFAULT_SHA256 = "EBD30EFD4B490A86CEB02862CFCF4DA21C1CA6031B443BB08A329DE03A35C60F"


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")

    req = urllib.request.Request(url, headers={"User-Agent": "alak-model-download/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        total = int(resp.headers.get("Content-Length") or 0)
        expected = os.environ.get("DNA_MODEL_SIZE")
        if expected and total and int(expected) != total:
            raise SystemExit(
                f"Content-Length {total} does not match DNA_MODEL_SIZE {expected}"
            )

        digest = hashlib.sha256()
        written = 0
        print(f"  Downloading to {dest.name} ({_human(total) if total else 'size unknown'})")

        with open(tmp, "wb") as fh:
            while True:
                chunk = resp.read(CHUNK)
                if not chunk:
                    break
                fh.write(chunk)
                digest.update(chunk)
                written += len(chunk)
                if total:
                    pct = written * 100 // total
                    sys.stdout.write(f"\r  {pct:3d}%  {_human(written)} / {_human(total)}")
                    sys.stdout.flush()

    print()
    tmp.replace(dest)

    want = os.environ.get("DNA_MODEL_SHA256", "").strip() or DEFAULT_SHA256
    if want:
        got = digest.hexdigest()
        if got.lower() != want.lower():
            dest.unlink(missing_ok=True)
            raise SystemExit(f"SHA256 mismatch\n  expected {want}\n  got      {got}")
        print(f"  SHA256 verified: {got}")

    print(f"  Wrote {dest} ({_human(dest.stat().st_size)})")


def main() -> None:
    if DEST.exists():
        print(f"  SKIP: {DEST.name} already exists ({_human(DEST.stat().st_size)})")
        print("  Delete it first if you want to re-download.")
        return

    url = os.environ.get("DNA_MODEL_URL", "").strip() or DEFAULT_URL

    print(f"  Source: {url}")
    download(url, DEST)
    print("\nDone. The detector will pick the model up on next start.")


if __name__ == "__main__":
    main()
