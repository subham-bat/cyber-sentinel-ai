"""Isolation Forest per device, trained on that device's own past behaviour."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .anomaly_logic import FEATURES, build_baseline


@dataclass
class Bundle:
    model: object
    reference_score: float   # 1st percentile of the model's scores on its own training data
    baseline: dict           # typical value and normal peak per measure
    trained_at: datetime
    n_samples: int
    interval: int


def vectorize(sample: dict) -> list[float]:
    # log1p tames heavy tails: a 5 MB/s burst and a 50 MB/s burst are both "huge" without one dwarfing the rest
    import math
    return [math.log1p(max(float(sample[f]), 0.0)) for f in FEATURES]


def train(rows: list[dict], interval: int, now: datetime) -> Bundle:
    """Fit on ordinary samples (callers exclude flagged and simulated ones, so attacks cannot teach the model)."""
    import numpy as np
    from sklearn.ensemble import IsolationForest

    matrix = np.array([vectorize(r) for r in rows])
    model = IsolationForest(n_estimators=200, max_samples=min(256, len(rows)), contamination="auto", random_state=42)
    model.fit(matrix)
    reference = float(np.percentile(model.score_samples(matrix), 1))
    return Bundle(model, reference, build_baseline(rows), now, len(rows), interval)


def score(bundle: Bundle, sample: dict) -> tuple[bool, float]:
    """(model finds the sample unusual, raw score; lower means more unusual)."""
    import numpy as np
    value = float(bundle.model.score_samples(np.array([vectorize(sample)]))[0])
    return value < bundle.reference_score, value
