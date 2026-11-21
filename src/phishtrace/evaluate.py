"""Evaluation harness: run the sample set and report honest accuracy metrics."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .analyzer import analyze_email
from .config import load_config

CLASSES = ["legitimate", "suspicious", "phishing"]


def _load_labels(path: str | Path) -> dict[str, str]:
    """Load a filename-to-label mapping from JSON."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("labels"), dict):
        data = data["labels"]
    if not isinstance(data, dict):
        raise ValueError("labels JSON must be an object mapping filenames to labels")
    return {str(key): str(value) for key, value in data.items()}


def _label_for(name: str, labels: dict[str, str]) -> str | None:
    """Return the label for a sample filename or stem."""
    if name in labels:
        return labels[name]
    stem = Path(name).stem
    if stem in labels:
        return labels[stem]
    if f"{stem}.eml" in labels:
        return labels[f"{stem}.eml"]
    return None


def _metrics(pairs: list[tuple[str, str]]) -> dict[str, Any]:
    """Compute accuracy, a confusion matrix and per-class precision/recall."""
    total = len(pairs)
    correct = sum(1 for actual, predicted in pairs if actual == predicted)
    matrix = {actual: {predicted: 0 for predicted in CLASSES} for actual in CLASSES}
    for actual, predicted in pairs:
        if actual in matrix and predicted in matrix[actual]:
            matrix[actual][predicted] += 1
        elif actual in matrix:
            matrix[actual][predicted] = matrix[actual].get(predicted, 0) + 1

    per_class: dict[str, dict[str, float | int]] = {}
    for label in CLASSES:
        true_positive = sum(
            1 for actual, predicted in pairs if actual == label and predicted == label
        )
        false_positive = sum(
            1 for actual, predicted in pairs if actual != label and predicted == label
        )
        false_negative = sum(
            1 for actual, predicted in pairs if actual == label and predicted != label
        )
        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive
            else 0.0
        )
        recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative
            else 0.0
        )
        per_class[label] = {
            "support": sum(1 for actual, _ in pairs if actual == label),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
        }
    return {
        "total": total,
        "correct": correct,
        "accuracy": round(correct / total, 4) if total else 0.0,
        "confusion_matrix": matrix,
        "per_class": per_class,
    }


def _render_markdown(metrics: dict[str, Any], misses: list[dict[str, Any]]) -> str:
    """Render the evaluation results as Markdown."""
    lines = [
        "# Evaluation results",
        "",
        f"- Samples: **{metrics['total']}**",
        f"- Correct: **{metrics['correct']}**",
        f"- Accuracy: **{metrics['accuracy'] * 100:.1f}%**",
        "",
        "## Confusion matrix",
        "",
        "Rows are the human label; columns are the PhishTrace verdict.",
        "",
        "| Actual \\ Predicted | legitimate | suspicious | phishing |",
        "|---|---|---:|---:|",
    ]
    matrix = metrics["confusion_matrix"]
    for actual in CLASSES:
        row = matrix[actual]
        lines.append(
            f"| {actual} | {row.get('legitimate', 0)} | {row.get('suspicious', 0)} | "
            f"{row.get('phishing', 0)} |"
        )
    lines.extend(
        [
            "",
            "## Per-class metrics",
            "",
            "| Class | Support | Precision | Recall |",
            "|---|---:|---:|---:|",
        ]
    )
    for label in CLASSES:
        row = metrics["per_class"][label]
        lines.append(
            f"| {label} | {row['support']} | {row['precision']:.2f} | {row['recall']:.2f} |"
        )
    lines.extend(["", "## Misclassified samples", ""])
    if misses:
        lines.append("| Sample | Label | Predicted | Score | Findings |")
        lines.append("|---|---|---|---:|---|")
        for miss in misses:
            lines.append(
                f"| {miss['sample']} | {miss['label']} | {miss['predicted']} | "
                f"{miss['score']} | {', '.join(miss['findings'])} |"
            )
    else:
        lines.append("No samples were misclassified.")
    lines.extend(
        [
            "",
            "## Method",
            "",
            "Samples are generated deterministically by `samples/generate_samples.py`.",
            "Labels are fixed before scoring and were not edited to hide a miss.",
            "A miss is fixed by improving a rule, or documented here as a known limitation.",
            "",
        ]
    )
    return "\n".join(lines)


def run_evaluation(
    samples_dir: str | Path = "samples/eml",
    labels_path: str | Path = "samples/labels.json",
    output_dir: str | Path | None = "docs",
    config=None,
) -> dict[str, Any]:
    """Analyse every sample, compare with labels and optionally write docs/evaluation.md."""
    config = config or load_config()
    labels = _load_labels(labels_path)
    samples = sorted(Path(samples_dir).glob("*.eml"))
    pairs: list[tuple[str, str]] = []
    misses: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    for sample in samples:
        label = _label_for(sample.name, labels)
        if label is None:
            continue
        result = analyze_email(sample.read_bytes(), sample.name, config)
        pairs.append((label, result.verdict))
        results.append(
            {
                "sample": sample.name,
                "label": label,
                "predicted": result.verdict,
                "score": result.score,
                "findings": [finding.rule_id for finding in result.findings],
            }
        )
        if label != result.verdict:
            misses.append(results[-1])

    metrics = _metrics(pairs)
    metrics["misses"] = misses
    metrics["results"] = results
    if output_dir is not None:
        destination = Path(output_dir) / "evaluation.md"
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(_render_markdown(metrics, misses), encoding="utf-8")
        metrics["output_path"] = str(destination)
    return metrics
