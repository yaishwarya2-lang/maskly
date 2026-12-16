import json
from pathlib import Path

import pytest

from app.detectors.validators import luhn_checksum, verhoeff_checksum
from eval.generate_dataset import EVASION_COUNT, LOOKALIKE_COUNT, POSITIVE_COUNT, TOTAL_COUNT, generate_dataset
from eval.run_eval import evaluate, get_detector, load_dataset

DATASET_PATH = Path(__file__).resolve().parent.parent / "eval" / "dataset.jsonl"


def _load_lines() -> list[dict]:
    with open(DATASET_PATH, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class TestDatasetFile:
    def test_matches_fresh_generation(self):
        # Guards against a stale checked-in dataset.jsonl drifting from what
        # generate_dataset.py currently produces.
        assert _load_lines() == generate_dataset()

    def test_is_valid_jsonl_with_expected_schema(self):
        rows = _load_lines()
        assert len(rows) == TOTAL_COUNT
        ids = [row["id"] for row in rows]
        assert len(ids) == len(set(ids)), "duplicate row ids"
        for row in rows:
            assert {"id", "category", "text", "expected", "known_limitation"} <= set(row)
            assert row["category"] in {"positive", "lookalike", "evasion"}
            assert isinstance(row["text"], str) and row["text"]
            assert isinstance(row["expected"], list)
            assert isinstance(row["known_limitation"], bool)
            for item in row["expected"]:
                assert {"type", "value"} <= set(item)

    def test_category_counts(self):
        rows = _load_lines()
        counts = {"positive": 0, "lookalike": 0, "evasion": 0}
        for row in rows:
            counts[row["category"]] += 1
        assert counts["positive"] == POSITIVE_COUNT
        assert counts["lookalike"] == LOOKALIKE_COUNT
        assert counts["evasion"] == EVASION_COUNT

    def test_lookalikes_and_only_lookalikes_have_no_expected_entities(self):
        for row in _load_lines():
            if row["category"] == "lookalike":
                assert row["expected"] == [], row["id"]
            else:
                assert row["expected"] != [], row["id"]

    def test_every_expected_value_appears_in_its_text(self):
        for row in _load_lines():
            for item in row["expected"]:
                assert item["value"] in row["text"], (row["id"], item)

    def test_every_aadhaar_expected_value_passes_verhoeff(self):
        # Scoped to "positive" rows: evasion rows deliberately inject
        # zero-width/spacing characters into the literal expected text (that's
        # the point of those rows), which verhoeff_checksum legitimately
        # rejects even though the underlying digits are a valid Aadhaar.
        checked = 0
        for row in _load_lines():
            if row["category"] != "positive":
                continue
            for item in row["expected"]:
                if item["type"] == "AADHAAR":
                    assert verhoeff_checksum(item["value"]), (row["id"], item["value"])
                    checked += 1
        assert checked > 0

    def test_every_credit_card_expected_value_passes_luhn(self):
        checked = 0
        for row in _load_lines():
            if row["category"] != "positive":
                continue
            for item in row["expected"]:
                if item["type"] == "CREDIT_CARD":
                    assert luhn_checksum(item["value"]), (row["id"], item["value"])
                    checked += 1
        assert checked > 0


class TestRunEval:
    EXPECTED_METRIC_KEYS = {
        "per_type",
        "lookalike_fp_rate",
        "lookalike_total",
        "lookalike_flagged",
        "lookalike_by_kind",
        "evasion_catch_rate",
        "evasion_counts",
        "latency_mean_ms",
        "latency_p95_ms",
        "misses",
        "false_positives",
    }

    @pytest.mark.parametrize("detector_name", ["regex", "naive"])
    def test_evaluate_returns_all_metric_keys(self, detector_name):
        dataset = load_dataset(DATASET_PATH)
        detector = get_detector(detector_name)

        metrics = evaluate(dataset, detector)

        assert self.EXPECTED_METRIC_KEYS <= set(metrics.keys())

    def test_unbuilt_detectors_return_none(self):
        assert get_detector("presidio") is None
        assert get_detector("hybrid") is None
