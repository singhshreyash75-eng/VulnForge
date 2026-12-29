"""Read-only inventory of locally stored research datasets."""

import hashlib
import json

from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

RAW_DIR = ROOT / "benchmarks/external/raw"
REPORT_DIR = ROOT / "benchmarks/external/reports"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for chunk in iter(
            lambda: handle.read(1024 * 1024), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def build_inventory() -> dict:
    records = []
    extensions = Counter()
    hashes = Counter()

    for path in sorted(RAW_DIR.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue

        digest = sha256_file(path)
        extension = path.suffix.lower() or "none"

        records.append({
            "path": path.relative_to(RAW_DIR).as_posix(),
            "size_bytes": path.stat().st_size,
            "extension": extension,
            "sha256": digest,
        })

        extensions[extension] += 1
        hashes[digest] += 1

    return {
        "schema_version": "1.0",
        "total_files": len(records),
        "total_bytes": sum(
            record["size_bytes"] for record in records
        ),
        "unique_content_hashes": len(hashes),
        "duplicate_files": sum(
            count - 1 for count in hashes.values()
        ),
        "extension_distribution": dict(extensions),
        "files": records,
    }


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    inventory = build_inventory()

    report_path = REPORT_DIR / "inventory.json"

    report_path.write_text(
        json.dumps(inventory, indent=2) + "\n",
        encoding="utf-8",
    )

    print("EXTERNAL DATASET INVENTORY")
    print("-" * 45)
    print("Total files:", inventory["total_files"])
    print("Total bytes:", inventory["total_bytes"])
    print("Unique hashes:", inventory["unique_content_hashes"])
    print("Duplicate files:", inventory["duplicate_files"])
    print("Report:", report_path)


if __name__ == "__main__":
    main()