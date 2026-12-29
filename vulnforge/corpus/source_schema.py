"""Provenance contracts for external research datasets."""

from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    model_validator,
)


class DatasetSource(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
    )

    source_id: str = Field(
        pattern=r"^[a-z0-9][a-z0-9-]*$"
    )

    name: str = Field(min_length=1)
    url: HttpUrl

    track: Literal[
        "offline_static_assessment",
        "configuration_assessment",
        "policy_assessment",
        "educational_lab",
    ]

    status: Literal[
        "candidate",
        "reviewed",
        "approved",
    ] = "candidate"

    version: str | None = None
    license: str | None = None
    license_verified: bool = False

    @model_validator(mode="after")
    def validate_approval(self):
        if self.status == "approved":
            if not self.version or not self.version.strip():
                raise ValueError(
                    "Approved sources require a version"
                )

            if not self.license or not self.license.strip():
                raise ValueError(
                    "Approved sources require license metadata"
                )

            if not self.license_verified:
                raise ValueError(
                    "License must be independently verified"
                )

        return self


class SourceCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    sources: tuple[DatasetSource, ...]

    @model_validator(mode="after")
    def validate_unique_sources(self):
        identifiers = [
            source.source_id
            for source in self.sources
        ]

        if len(identifiers) != len(set(identifiers)):
            raise ValueError("Duplicate source identifiers")

        return self