"""Generate deterministic offline security compliance fixtures."""

import hashlib
import json
from pathlib import Path

from vulnforge.corpus.artifact_schema import ArtifactManifest


ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "benchmarks" / "synthetic"

POLICIES = (
    ("backup_policy", "backup_enabled"),
    ("audit_policy", "audit_logging_enabled"),
    ("privacy_policy", "data_minimization_enabled"),
    ("retention_policy", "retention_review_enabled"),
    ("recovery_policy", "recovery_test_completed"),
)


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)

    content = json.dumps(
        data,
        indent=2,
        sort_keys=True,
    ) + "\n"

    path.write_bytes(content.encode("utf-8"))


def generate() -> None:
    count = 0

    for category, control in POLICIES:
        for index in range(4):
            count += 1

            artifact_id = f"synthetic-{count:04d}"
            compliant = index % 2 == 0

            artifact = {
                "record_id": artifact_id,
                "environment": "synthetic",
                "organization": f"Example-{index + 1}",
                "policy": {
                    "required_control": control,
                    "required_value": True,
                },
                "observed_configuration": {
                    control: compliant,
                },
            }

            artifact_path = (
                CORPUS / "artifacts" / f"{artifact_id}.json"
            )

            write_json(artifact_path, artifact)

            digest = hashlib.sha256(
                artifact_path.read_bytes()
            ).hexdigest()

            manifest = ArtifactManifest(
                artifact_id=artifact_id,
                title=f"Synthetic assessment {count}",
                description="Offline policy assessment fixture",
                artifact_type="synthetic_record",
                source_type="synthetic",
                language="json",
                license="CC0-1.0",
                content_sha256=digest,
            )

            write_json(
                CORPUS / "manifests" / f"{artifact_id}.json",
                manifest.model_dump(mode="json"),
            )

            write_json(
                CORPUS / "ground_truth" / f"{artifact_id}.json",
                {
                    "artifact_id": artifact_id,
                    "category": category,
                    "label": (
                        "compliant"
                        if compliant
                        else "non_compliant"
                    ),
                    "content_sha256": digest,
                },
            )

    print(f"Generated {count} synthetic benchmark artifacts.")


if __name__ == "__main__":
    generate()