"""Metadata contracts for offline security evaluation artifacts."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ArtifactManifest(BaseModel):
    """Versioned metadata for an offline benchmark sample."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    schema_version: Literal["1.0"] = "1.0"

    artifact_id: str = Field(
        pattern=r"^[a-z0-9][a-z0-9-]*$"
    )

    title: str = Field(min_length=1)

    description: str = Field(min_length=1)

    artifact_type: Literal[
        "source_code",
        "configuration",
        "application_log",
        "http_transcript",
        "policy_document",
        "synthetic_record",
    ]

    source_type: Literal[
        "synthetic",
        "public_dataset",
        "historical_sample",
    ]

    language: str | None = None

    license: str = Field(min_length=1)

    content_sha256: str = Field(
        pattern=r"^[a-f0-9]{64}$"
    )