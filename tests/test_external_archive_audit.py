import zipfile

import pytest

from scripts.audit_external_archives import (
    audit_archive,
    unsafe_member_path,
)


@pytest.mark.parametrize(
    "name",
    [
        "../outside.txt",
        "/absolute.txt",
        "folder/../../outside.txt",
        "C:/outside.txt",
        "..\\outside.txt",
    ],
)
def test_unsafe_archive_paths(name):
    assert unsafe_member_path(name)


@pytest.mark.parametrize(
    "name",
    [
        "docs/readme.txt",
        "dataset/sample.json",
        "metadata/manifest.xml",
    ],
)
def test_safe_archive_paths(name):
    assert not unsafe_member_path(name)


def test_valid_archive(tmp_path):
    path = tmp_path / "sample.zip"

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "docs/README.txt",
            "Research documentation",
        )

        archive.writestr(
            "data/sample.json",
            '{"sample": true}',
        )

    result = audit_archive(path)

    assert result["total_files"] == 2
    assert result["duplicate_entries"] == 0
    assert result["metadata_audit_passed"] is True
    assert len(result["sha256"]) == 64
    assert result["contents_executed"] is False
    assert result["contents_extracted"] is False


def test_archive_with_unsafe_path(tmp_path):
    path = tmp_path / "unsafe.zip"

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "../outside.txt",
            "Synthetic test fixture",
        )

    result = audit_archive(path)

    assert result["metadata_audit_passed"] is False
    assert result["unsafe_paths"] == ["../outside.txt"]


def test_duplicate_entries(tmp_path):
    path = tmp_path / "duplicates.zip"

    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("sample.txt", "first")

        with pytest.warns(UserWarning):
            archive.writestr("sample.txt", "second")

    result = audit_archive(path)

    assert result["duplicate_entries"] == 1
    assert result["metadata_audit_passed"] is False


def test_invalid_zip(tmp_path):
    path = tmp_path / "invalid.zip"
    path.write_text("Not a ZIP archive")

    with pytest.raises(zipfile.BadZipFile):
        audit_archive(path)