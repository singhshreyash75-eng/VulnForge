"""Classification metrics for offline defensive assessments."""

from dataclasses import dataclass


def safe_ratio(
    numerator: int,
    denominator: int,
) -> float | None:
    if denominator == 0:
        return None

    return numerator / denominator


@dataclass(frozen=True)
class AssessmentCounts:
    true_positive: int = 0
    true_negative: int = 0
    false_positive: int = 0
    false_negative: int = 0
    inconclusive: int = 0

    def __post_init__(self):
        for value in vars(self).values():
            if type(value) is not int or value < 0:
                raise ValueError(
                    "Assessment counts must be non-negative integers"
                )

    @property
    def classified(self) -> int:
        return (
            self.true_positive
            + self.true_negative
            + self.false_positive
            + self.false_negative
        )

    @property
    def total(self) -> int:
        return self.classified + self.inconclusive

    def metrics(self) -> dict:
        tp = self.true_positive
        tn = self.true_negative
        fp = self.false_positive
        fn = self.false_negative

        return {
            "total_assessments": self.total,
            "classified_assessments": self.classified,
            "inconclusive_assessments": self.inconclusive,
            "precision": safe_ratio(tp, tp + fp),
            "recall": safe_ratio(tp, tp + fn),
            "specificity": safe_ratio(tn, tn + fp),
            "false_positive_rate": safe_ratio(fp, fp + tn),
            "accuracy": safe_ratio(tp + tn, self.classified),
            "f1_score": safe_ratio(
                2 * tp,
                2 * tp + fp + fn,
            ),
            "classification_coverage": safe_ratio(
                self.classified,
                self.total,
            ),
            "inconclusive_rate": safe_ratio(
                self.inconclusive,
                self.total,
            ),
        }