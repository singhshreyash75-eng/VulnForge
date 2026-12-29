import pytest

from pydantic import ValidationError

from vulnforge.corpus.artifact_schema import ArtifactManifest


def valid_manifest():
    return {
        "artifact_id": "synthetic-sample-001",
        "title": "Synthetic evaluation sample",
        "description": "Offline classification fixture",
        "artifact_type": "configuration",
        "source_type": "synthetic",
        "license": "CC0-1.0",
        "content_sha256": "a" * 64,
    }


def test_valid_artifact():
    artifact = ArtifactManifest(**valid_manifest())

    assert artifact.schema_version == "1.0"
    assert artifact.source_type == "synthetic"


def test_invalid_artifact_id():
    data = valid_manifest()
    data["artifact_id"] = "../invalid"

    with pytest.raises(ValidationError):
        ArtifactManifest(**data)


def test_invalid_hash():
    data = valid_manifest()
    data["content_sha256"] = "invalid"

    with pytest.raises(ValidationError):
        ArtifactManifest(**data)


def test_unknown_fields_rejected():
    data = valid_manifest()
    data["ground_truth"] = True

    with pytest.raises(ValidationError):
        ArtifactManifest(**data)


def test_invalid_artifact_type():
    data = valid_manifest()
    data["artifact_type"] = "unknown"

    with pytest.raises(ValidationError):
        ArtifactManifest(**data)


def test_manifest_is_frozen():
    artifact = ArtifactManifest(**valid_manifest())

    with pytest.raises(ValidationError):
        artifact.title = "Modified"