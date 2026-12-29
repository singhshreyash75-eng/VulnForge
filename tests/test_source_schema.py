import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from vulnforge.corpus.source_schema import (
    DatasetSource,
    SourceCatalog,
)


def sample_source():
    return {
        "source_id": "example-dataset",
        "name": "Example Research Dataset",
        "url": "https://example.org/dataset",
        "track": "offline_static_assessment",
        "status": "candidate",
    }


def test_candidate_source():
    source = DatasetSource(**sample_source())
    assert source.status == "candidate"


def test_approved_source_requires_metadata():
    data = sample_source()
    data["status"] = "approved"

    with pytest.raises(ValidationError):
        DatasetSource(**data)


def test_approved_source():
    data = sample_source()
    data.update(
        status="approved",
        version="1.0",
        license="CC0-1.0",
        license_verified=True,
    )

    source = DatasetSource(**data)
    assert source.license_verified is True


def test_unverified_license_rejected():
    data = sample_source()
    data.update(
        status="approved",
        version="1.0",
        license="CC0-1.0",
        license_verified=False,
    )

    with pytest.raises(ValidationError):
        DatasetSource(**data)


def test_duplicate_source_rejected():
    with pytest.raises(ValidationError):
        SourceCatalog(
            schema_version="1.0",
            sources=[
                sample_source(),
                sample_source(),
            ],
        )


def test_existing_source_catalog():
    root = Path(__file__).resolve().parents[1]

    path = (
        root / "benchmarks"
        / "external" / "sources.json"
    )

    catalog = SourceCatalog.model_validate(
        json.loads(path.read_text(encoding="utf-8"))
    )

    assert len(catalog.sources) >= 5