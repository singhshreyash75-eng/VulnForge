import pytest

from vulnforge.corpus.assessment_metrics import (
    AssessmentCounts,
    safe_ratio,
)


def test_safe_ratio():
    assert safe_ratio(1, 2) == 0.5
    assert safe_ratio(0, 0) is None


def test_perfect_assessment():
    result = AssessmentCounts(
        true_positive=10,
        true_negative=10,
    ).metrics()

    assert result["accuracy"] == 1.0
    assert result["precision"] == 1.0
    assert result["recall"] == 1.0
    assert result["f1_score"] == 1.0
    assert result["false_positive_rate"] == 0.0


def test_mixed_assessment():
    result = AssessmentCounts(
        true_positive=8,
        true_negative=9,
        false_positive=1,
        false_negative=2,
    ).metrics()

    assert result["accuracy"] == pytest.approx(0.85)
    assert result["recall"] == pytest.approx(0.8)
    assert result["precision"] == pytest.approx(8 / 9)
    assert result["false_positive_rate"] == pytest.approx(0.1)


def test_inconclusive_assessments():
    result = AssessmentCounts(
        true_positive=4,
        true_negative=4,
        inconclusive=2,
    ).metrics()

    assert result["total_assessments"] == 10
    assert result["classified_assessments"] == 8
    assert result["classification_coverage"] == 0.8
    assert result["inconclusive_rate"] == 0.2


def test_empty_assessment():
    result = AssessmentCounts().metrics()

    assert result["accuracy"] is None
    assert result["precision"] is None
    assert result["recall"] is None


def test_negative_count_rejected():
    with pytest.raises(ValueError):
        AssessmentCounts(false_positive=-1)


def test_invalid_count_type_rejected():
    with pytest.raises(ValueError):
        AssessmentCounts(true_positive=1.5)