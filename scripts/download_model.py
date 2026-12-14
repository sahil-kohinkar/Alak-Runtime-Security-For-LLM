"""One-time download script for the Threat DNA ONNX model.

The 704 MB model is not committed to this repository. Host it yourself (Hugging
Face Hub, Google Drive, Mega, S3, a release asset) and point DNA_MODEL_URL at a
direct download link.

Usage:
    export DNA_MODEL_URL="https://example.com/dna_model.onnx"
    python scripts/download_model.py

Optional:
    DNA_MODEL_SHA256   verify the download against this hex digest
    DNA_MODEL_SIZE     expected size in bytes; a mismatch aborts the download

Google Drive and Mega serve an HTML interstitial rather than the file itself for
large downloads. Use a direct link (Drive: "uc?export=download&id=...", Mega: use
megatools or the MEGA SDK) or host on Hugging Face Hub, which serves plain files.
"""

import hashlib
import os
import sys
import urllib.request
from pathlib import Path

MODELS_DIR = Path(__file__).resolve().parent.parent / "app" / "fabrics" / "threat" / "dna" / "models"
DEST = MODELS_DIR / "dna_model.onnx"
CHUNK = 1024 * 1024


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

    want = os.environ.get("DNA_MODEL_SHA256")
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

    url = os.environ.get("DNA_MODEL_URL", "").strip()
    if not url:
        raise SystemExit(
            "DNA_MODEL_URL is not set.\n\n"
            "The Threat DNA model is not distributed with this repository.\n"
            "Set DNA_MODEL_URL to a direct download link and run again:\n\n"
            '    export DNA_MODEL_URL="https://example.com/dna_model.onnx"\n'
            "    python scripts/download_model.py\n"
        )

    print(f"  Source: {url}")
    download(url, DEST)
    print("\nDone. The detector will pick the model up on next start.")


if __name__ == "__main__":
    main()
