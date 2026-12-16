"""Phase 5 eval harness: scores a detector against eval/dataset.jsonl.

Usage:
    python -m eval.run_eval --detector regex
    python -m eval.run_eval --detector naive

Only imports from app.detectors — never modifies it.
"""

import argparse
import json
import statistics
import time
from pathlib import Path

from app.detectors.base import Finding
from app.detectors.regex_detector import RegexDetector, _PATTERNS, _PRIORITY, merge_findings

DATASET_PATH = Path(__file__).resolve().parent / "dataset.jsonl"

# PERSON has no exact-span ground truth from the generator's point of view
# (names can be found with slightly different boundaries by an NER model),
# so a PERSON finding counts as a match if it covers at least this fraction
# of the expected span's characters, rather than requiring exact text equality.
PERSON_OVERLAP_THRESHOLD = 0.5


class NaiveDetector:
    """Same regex patterns, priority order and overlap-merge logic as
    RegexDetector, but skips the checksum/format validation step entirely —
    every raw regex match is kept as-is. Used as the harness's baseline for
    "how much do the validators actually buy us on look-alikes"."""

    def detect(self, text: str) -> list[Finding]:
        findings: list[Finding] = []
        for entity_type in _PRIORITY:
            pattern = _PATTERNS[entity_type]
            for match in pattern.finditer(text):
                findings.append(
                    Finding(
                        type=entity_type,
                        start=match.start(),
                        end=match.end(),
                        score=1.0,
                        text=match.group(0),
                    )
                )
        return merge_findings(findings)


def get_detector(name: str):
    if name == "regex":
        return RegexDetector()
    if name == "naive":
        return NaiveDetector()
    if name in ("presidio", "hybrid"):
        print(f"{name}: not built yet")
        return None
    raise ValueError(f"unknown detector: {name!r}")


def load_dataset(path: Path = DATASET_PATH) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def _char_overlap_fraction(a_start: int, a_end: int, b_start: int, b_end: int) -> float:
    overlap = max(0, min(a_end, b_end) - max(a_start, b_start))
    span = a_end - a_start
    return overlap / span if span else 0.0


def _find_span(text: str, value: str) -> tuple[int, int] | None:
    idx = text.find(value)
    if idx == -1:
        return None
    return idx, idx + len(value)


def _match_row(row: dict, findings: list[Finding]) -> dict:
    """Greedily pair findings to the row's expected entities.

    Matching rule: exact type + exact text match for every entity type
    except PERSON, which instead requires the finding's span to overlap the
    expected span by at least PERSON_OVERLAP_THRESHOLD of the expected
    span's length. Each finding/expected pair is consumed at most once.
    """
    expected = row["expected"]
    consumed_expected = [False] * len(expected)
    consumed_finding = [False] * len(findings)
    tp = []

    for fi, finding in enumerate(findings):
        for ei, exp in enumerate(expected):
            if consumed_expected[ei] or finding.type != exp["type"]:
                continue
            if exp["type"] == "PERSON":
                span = _find_span(row["text"], exp["value"])
                is_match = span is not None and _char_overlap_fraction(
                    finding.start, finding.end, span[0], span[1]
                ) >= PERSON_OVERLAP_THRESHOLD
            else:
                is_match = finding.text == exp["value"]
            if is_match:
                consumed_expected[ei] = True
                consumed_finding[fi] = True
                tp.append((exp, finding))
                break

    fn = [expected[ei] for ei in range(len(expected)) if not consumed_expected[ei]]
    fp = [findings[fi] for fi in range(len(findings)) if not consumed_finding[fi]]
    return {"tp": tp, "fn": fn, "fp": fp}


def evaluate(dataset: list[dict], detector) -> dict:
    per_type: dict[str, dict[str, int]] = {}
    lookalike_total = 0
    lookalike_flagged = 0
    lookalike_by_kind: dict[str, dict[str, int]] = {}
    evasion_caught = {True: 0, False: 0}
    evasion_total = {True: 0, False: 0}
    latencies: list[float] = []
    misses: list[dict] = []
    false_positives: list[dict] = []

    def ensure_type(t: str) -> dict:
        return per_type.setdefault(t, {"tp": 0, "fp": 0, "fn": 0})

    for row in dataset:
        start = time.perf_counter()
        findings = detector.detect(row["text"])
        latencies.append((time.perf_counter() - start) * 1000)

        result = _match_row(row, findings)

        for exp, _finding in result["tp"]:
            ensure_type(exp["type"])["tp"] += 1

        for exp in result["fn"]:
            ensure_type(exp["type"])["fn"] += 1
            misses.append(
                {"id": row["id"], "text": row["text"], "type": exp["type"], "value": exp["value"]}
            )

        for finding in result["fp"]:
            ensure_type(finding.type)["fp"] += 1
            false_positives.append(
                {
                    "id": row["id"],
                    "text": row["text"],
                    "type": finding.type,
                    "finding_text": finding.text,
                }
            )

        if row["category"] == "lookalike":
            lookalike_total += 1
            flagged = len(findings) > 0
            lookalike_flagged += int(flagged)
            kind = row.get("kind", "other")
            bucket = lookalike_by_kind.setdefault(kind, {"total": 0, "flagged": 0})
            bucket["total"] += 1
            bucket["flagged"] += int(flagged)

        if row["category"] == "evasion":
            caught = len(result["fn"]) == 0
            kl = row["known_limitation"]
            evasion_total[kl] += 1
            evasion_caught[kl] += int(caught)

    per_type_metrics = {}
    for t, counts in sorted(per_type.items()):
        tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        per_type_metrics[t] = {
            "tp": tp, "fp": fp, "fn": fn,
            "precision": precision, "recall": recall, "f1": f1,
        }

    lookalike_fp_rate = lookalike_flagged / lookalike_total if lookalike_total else 0.0
    lookalike_by_kind_rate = {
        k: {"flagged": v["flagged"], "total": v["total"],
            "rate": v["flagged"] / v["total"] if v["total"] else 0.0}
        for k, v in sorted(lookalike_by_kind.items())
    }

    def catch_rate(kl: bool) -> float | None:
        total = evasion_total[kl]
        return (evasion_caught[kl] / total) if total else None

    latencies_sorted = sorted(latencies)
    p95_index = min(len(latencies_sorted) - 1, round(0.95 * (len(latencies_sorted) - 1)))

    return {
        "per_type": per_type_metrics,
        "lookalike_fp_rate": lookalike_fp_rate,
        "lookalike_total": lookalike_total,
        "lookalike_flagged": lookalike_flagged,
        "lookalike_by_kind": lookalike_by_kind_rate,
        "evasion_catch_rate": {
            "known_limitation_true": catch_rate(True),
            "known_limitation_false": catch_rate(False),
        },
        "evasion_counts": {
            "known_limitation_true": evasion_total[True],
            "known_limitation_false": evasion_total[False],
        },
        "latency_mean_ms": statistics.mean(latencies) if latencies else 0.0,
        "latency_p95_ms": latencies_sorted[p95_index] if latencies_sorted else 0.0,
        "misses": misses,
        "false_positives": false_positives,
    }


def _md_cell(s: str, limit: int = 100) -> str:
    s = s.replace("\n", "\\n").replace("|", "\\|")
    if len(s) > limit:
        s = s[:limit] + "..."
    return s


def render_markdown(detector_name: str, metrics: dict) -> str:
    lines = [f"# Eval results: {detector_name}", ""]
    lines.append(
        "**Matching rule:** exact type + exact text match for every entity type "
        f"except PERSON, where a finding counts as a match if it overlaps the "
        f"expected span by at least {int(PERSON_OVERLAP_THRESHOLD * 100)}% of the "
        "expected span's length (PERSON has no regex pattern in this detector — "
        "included for a future Presidio/NER comparison)."
    )
    lines.append("")

    lines.append("## Per-entity-type metrics")
    lines.append("")
    lines.append("| Type | TP | FP | FN | Precision | Recall | F1 |")
    lines.append("|---|---|---|---|---|---|---|")
    for t, m in metrics["per_type"].items():
        lines.append(
            f"| {t} | {m['tp']} | {m['fp']} | {m['fn']} | {m['precision']:.2f} | "
            f"{m['recall']:.2f} | {m['f1']:.2f} |"
        )
    lines.append("")

    lines.append("## Look-alike false-positive rate")
    lines.append("")
    lines.append(
        f"Overall: {metrics['lookalike_flagged']}/{metrics['lookalike_total']} "
        f"({metrics['lookalike_fp_rate'] * 100:.1f}%) look-alike prompts produced "
        "at least one finding."
    )
    lines.append("")
    lines.append("| Kind | Flagged | Total | Rate |")
    lines.append("|---|---|---|---|")
    for kind, v in metrics["lookalike_by_kind"].items():
        lines.append(f"| {kind} | {v['flagged']} | {v['total']} | {v['rate'] * 100:.1f}% |")
    lines.append("")

    lines.append("## Evasion catch rate")
    lines.append("")

    def fmt_rate(x: float | None) -> str:
        return "N/A" if x is None else f"{x * 100:.1f}%"

    lines.append(
        f"- `known_limitation=true`: "
        f"{fmt_rate(metrics['evasion_catch_rate']['known_limitation_true'])} "
        f"({metrics['evasion_counts']['known_limitation_true']} rows)"
    )
    lines.append(
        f"- `known_limitation=false`: "
        f"{fmt_rate(metrics['evasion_catch_rate']['known_limitation_false'])} "
        f"({metrics['evasion_counts']['known_limitation_false']} rows)"
    )
    lines.append("")

    lines.append("## Latency")
    lines.append("")
    lines.append(f"- Mean: {metrics['latency_mean_ms']:.3f} ms")
    lines.append(f"- P95: {metrics['latency_p95_ms']:.3f} ms")
    lines.append("")

    lines.append("## Misses (false negatives)")
    lines.append("")
    if metrics["misses"]:
        lines.append("| id | type | expected value | text |")
        lines.append("|---|---|---|---|")
        for m in metrics["misses"]:
            lines.append(
                f"| {m['id']} | {m['type']} | `{_md_cell(m['value'])}` | {_md_cell(m['text'])} |"
            )
    else:
        lines.append("None.")
    lines.append("")

    lines.append("## False positives")
    lines.append("")
    if metrics["false_positives"]:
        lines.append("| id | type | finding text | text |")
        lines.append("|---|---|---|---|")
        for fp in metrics["false_positives"]:
            lines.append(
                f"| {fp['id']} | {fp['type']} | `{_md_cell(fp['finding_text'])}` | "
                f"{_md_cell(fp['text'])} |"
            )
    else:
        lines.append("None.")
    lines.append("")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Score a detector against eval/dataset.jsonl")
    parser.add_argument("--detector", choices=["regex", "naive", "presidio", "hybrid"], required=True)
    args = parser.parse_args()

    detector = get_detector(args.detector)
    if detector is None:
        return

    dataset = load_dataset()
    metrics = evaluate(dataset, detector)
    markdown = render_markdown(args.detector, metrics)

    out_path = Path(__file__).resolve().parent / f"results_{args.detector}.md"
    out_path.write_text(markdown, encoding="utf-8")
    print(markdown)


if __name__ == "__main__":
    main()
