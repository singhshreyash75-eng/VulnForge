"""Read-only integrity and safety audit of research archives."""

import argparse
import hashlib
import json
import stat
import zipfile

from collections import Counter
from pathlib import Path, PurePosixPath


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


def unsafe_member_path(name: str) -> bool:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)

    return (
        path.is_absolute()
        or ".." in path.parts
        or ":" in normalized
        or "\x00" in normalized
    )


def audit_archive(path: Path) -> dict:
    extensions = Counter()
    names = Counter()

    unsafe_paths = []
    symbolic_links = []
    encrypted_entries = []
    documentation = []

    total_files = 0
    compressed_bytes = 0
    uncompressed_bytes = 0

    with zipfile.ZipFile(path, "r") as archive:
        for member in archive.infolist():
            names[member.filename] += 1

            if unsafe_member_path(member.filename):
                unsafe_paths.append(member.filename)

            mode = member.external_attr >> 16

            if stat.S_ISLNK(mode):
                symbolic_links.append(member.filename)

            if member.flag_bits & 0x1:
                encrypted_entries.append(member.filename)

            if member.is_dir():
                continue

            total_files += 1
            compressed_bytes += member.compress_size
            uncompressed_bytes += member.file_size

            suffix = Path(member.filename).suffix.lower()
            extensions[suffix or "none"] += 1

            filename = Path(member.filename).name.lower()

            if (
                "license" in filename
                or "readme" in filename
                or "copyright" in filename
                or "changelog" in filename
                or suffix == ".pdf"
            ):
                documentation.append(member.filename)

    duplicate_entries = sum(
        count - 1
        for count in names.values()
        if count > 1
    )

    ratio = (
        uncompressed_bytes / compressed_bytes
        if compressed_bytes
        else None
    )

    return {
        "archive": path.name,
        "sha256": sha256_file(path),
        "archive_size_bytes": path.stat().st_size,
        "total_files": total_files,
        "compressed_bytes": compressed_bytes,
        "uncompressed_bytes": uncompressed_bytes,
        "compression_ratio": ratio,
        "extension_distribution": dict(
            sorted(extensions.items())
        ),
        "duplicate_entries": duplicate_entries,
        "unsafe_paths": unsafe_paths,
        "symbolic_links": symbolic_links,
        "encrypted_entries": encrypted_entries,
        "documentation_files": documentation,
        "metadata_audit_passed": (
            not unsafe_paths
            and not symbolic_links
            and not encrypted_entries
            and duplicate_entries == 0
        ),
        "contents_extracted": False,
        "contents_executed": False,
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit local research ZIP archives"
    )

    parser.add_argument(
        "--directory",
        type=Path,
        default=RAW_DIR,
    )

    args = parser.parse_args()

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    reports = []
    failures = []

    for path in sorted(args.directory.glob("*.zip")):
        if path.is_symlink() or not path.is_file():
            continue

        try:
            reports.append(audit_archive(path))
        except (OSError, zipfile.BadZipFile) as exc:
            failures.append({
                "archive": path.name,
                "error": type(exc).__name__,
            })

    report = {
        "schema_version": "1.0",
        "archives_audited": len(reports),
        "archives_failed": len(failures),
        "archives": reports,
        "failures": failures,
    }

    destination = REPORT_DIR / "archive_audit.json"

    destination.write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )

    print("EXTERNAL ARCHIVE AUDIT")
    print("=" * 50)

    for item in reports:
        print("\nArchive:", item["archive"])
        print("Files:", item["total_files"])
        print("Duplicate entries:", item["duplicate_entries"])
        print("Unsafe paths:", len(item["unsafe_paths"]))
        print("Symbolic links:", len(item["symbolic_links"]))
        print("Encrypted entries:", len(item["encrypted_entries"]))
        print("Metadata audit:", item["metadata_audit_passed"])

    print("\nArchives audited:", len(reports))
    print("Archives failed:", len(failures))
    print("Report:", destination)


if __name__ == "__main__":
    main()