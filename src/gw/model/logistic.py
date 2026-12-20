"""Logistic regression in pure Python: train, predict, a time-based holdout report (ADR-0015 п. 3)."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from gw.model import features as feat

MIN_LABELS = 20  # fewer: no model, only the raw numbers


def _sigmoid(z: float) -> float:
    if z < -30:
        return 0.0
    if z > 30:
        return 1.0
    return 1.0 / (1.0 + math.exp(-z))


def predict(weights: dict[str, float], f: dict[str, float]) -> float:
    return _sigmoid(sum(weights.get(k, 0.0) * v for k, v in f.items()))


def train(rows: list[tuple[dict[str, float], int]], epochs: int = 60, rate: float = 0.1,
          l2: float = 0.001) -> dict[str, float]:
    """Plain SGD in a fixed order (deterministic: the same labels give the same model)."""
    w: dict[str, float] = {}
    for _ in range(epochs):
        for f, y in rows:
            err = predict(w, f) - y
            for k, v in f.items():
                w[k] = w.get(k, 0.0) - rate * (err * v + l2 * w.get(k, 0.0))
    return {k: round(v, 6) for k, v in w.items() if abs(v) > 1e-9}


@dataclass(frozen=True)
class Report:
    labels: int
    train: int
    holdout: int
    tp: int
    fp: int
    tn: int
    fn: int
    threshold: float

    @property
    def false_positive_rate(self) -> float | None:
        ham = self.fp + self.tn
        return self.fp / ham if ham else None

    def lines(self) -> list[str]:
        fpr = self.false_positive_rate
        return [f"labels {self.labels}: train {self.train}, holdout {self.holdout} (latest by time)",
                f"holdout at threshold {self.threshold}: spam caught {self.tp}, spam missed {self.fn}, "
                f"ham flagged as spam (false positives) {self.fp}, ham passed {self.tn}",
                "false positive rate: "
                + ("-" if fpr is None else f"{self.fp}/{self.fp + self.tn} = {fpr:.3f}")]


def evaluate(weights: dict[str, float], rows: list[tuple[dict[str, float], int]], threshold: float) -> tuple:
    tp = fp = tn = fn = 0
    for f, y in rows:
        spam = predict(weights, f) >= threshold
        tp += spam and y == 1
        fp += spam and y == 0
        tn += (not spam) and y == 0
        fn += (not spam) and y == 1
    return tp, fp, tn, fn


def fit(rows_by_time: list[tuple[dict[str, float], int]], threshold: float = 0.5,
        holdout_share: float = 0.2) -> tuple[dict | None, Report]:
    """Train on the older 80 %, report on the latest 20 %.

    No model below MIN_LABELS or without both classes in the training part."""
    n = len(rows_by_time)
    cut = n - max(1, round(n * holdout_share)) if n else 0
    train_rows, hold = rows_by_time[:cut], rows_by_time[cut:]
    if n < MIN_LABELS or len({y for _f, y in train_rows}) < 2:
        return None, Report(n, len(train_rows), len(hold), 0, 0, 0, 0, threshold)
    w = train(train_rows)
    tp, fp, tn, fn = evaluate(w, hold, threshold)
    report = Report(n, len(train_rows), len(hold), tp, fp, tn, fn, threshold)
    model = {"kind": "logistic", "features_version": feat.VERSION, "threshold": threshold,
             "trained_at": datetime.now(UTC).isoformat(timespec="seconds"), "weights": w,
             "report": {"labels": n, "train": len(train_rows), "holdout": len(hold),
                        "tp": tp, "fp": fp, "tn": tn, "fn": fn}}
    return model, report


def save(model: dict, path: Path) -> None:
    tmp = path.with_suffix(path.suffix + ".new")
    tmp.write_text(json.dumps(model, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(path)


def load(path: Path) -> dict:
    model = json.loads(path.read_text(encoding="utf-8"))
    if model.get("kind") != "logistic" or model.get("features_version") != feat.VERSION:
        raise ValueError("unknown model file or feature version")
    weights = model.get("weights")
    def finite(w) -> bool:
        return isinstance(w, (int, float)) and not isinstance(w, bool) and math.isfinite(w)

    if not isinstance(weights, dict) or not all(finite(w) for w in weights.values()):
        raise ValueError("model file without finite weights")
    t = model.get("threshold", 0.5)
    if not isinstance(t, (int, float)) or not 0 < t < 1:
        raise ValueError("model threshold outside (0, 1)")
    return model
