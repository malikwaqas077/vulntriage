"""Rank findings by how likely they are to hurt this customer, and say why.

Three orderings are compared on held-out customers: CVSS only (what a scanner's Risk column
gives you), EPSS only, and a model that combines intel with host context. The model is a
logistic regression so every score splits into per-feature contributions; a gradient-boosted
model is trained alongside it as a check on how much the transparency costs.
"""
from __future__ import annotations

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.preprocessing import StandardScaler

FEATURES = (
    ("in_kev", "listed in CISA KEV (known exploited)"),
    ("kev_ransomware", "used in ransomware campaigns (KEV)"),
    ("epss", "EPSS exploitation probability"),
    ("epss_top5", "EPSS in the top 5% of all CVEs"),
    ("cvss", "CVSS base score"),
    ("network_vector", "exploitable over the network"),
    ("no_user_action", "needs no user interaction"),
    ("internet_facing", "host is internet-facing"),
    ("criticality", "host business criticality"),
)


def matrix(findings: list[dict]) -> np.ndarray:
    rows = []
    for f in findings:
        cvss = f["cvss"] if f["cvss"] is not None else 6.0  # NVD has no v3 score for some CVEs
        rows.append([float(f["in_kev"]), float(f["kev_ransomware"]), f["epss"], float(f["epss_percentile"] > 0.95),
                     cvss, float(f["network_vector"]), float(f["no_user_action"]), float(f["internet_facing"]),
                     float(f["criticality"])])
    return np.array(rows, dtype=float)


class Ranker:
    def __init__(self) -> None:
        self.scaler = StandardScaler()
        self.lr = LogisticRegression(max_iter=2000, C=1.0)
        self.gb = GradientBoostingClassifier(random_state=752, n_estimators=150, max_depth=3)

    def fit(self, findings: list[dict], labels: list[int]) -> "Ranker":
        X = matrix(findings)
        y = np.array(labels)
        self.lr.fit(self.scaler.fit_transform(X), y)
        self.gb.fit(X, y)
        return self

    def score(self, findings: list[dict], which: str = "model") -> np.ndarray:
        X = matrix(findings)
        if which == "model":
            return self.lr.predict_proba(self.scaler.transform(X))[:, 1]
        if which == "boosted":
            return self.gb.predict_proba(X)[:, 1]
        if which == "cvss":
            return X[:, 4] + 0.001 * X[:, 8]  # tie-break on criticality
        if which == "epss":
            return X[:, 2]
        raise ValueError(which)

    def explain(self, finding: dict, top: int = 3) -> list[dict]:
        """Per-feature contributions to the log-odds, largest first, in words."""
        x = self.scaler.transform(matrix([finding]))[0]
        contrib = self.lr.coef_[0] * x
        order = np.argsort(-np.abs(contrib))[:top]
        return [{"feature": FEATURES[i][0], "label": FEATURES[i][1], "contribution": round(float(contrib[i]), 2),
                 "direction": "raises" if contrib[i] > 0 else "lowers"} for i in order]

    def weights(self) -> list[dict]:
        return [{"feature": f, "label": l, "weight": round(float(w), 3)}
                for (f, l), w in sorted(zip(FEATURES, self.lr.coef_[0]), key=lambda t: -abs(t[1]))]


def priority(p: float, finding: dict) -> str:
    if finding["in_kev"] and finding["internet_facing"]:
        return "P1"
    return "P1" if p >= 0.5 else "P2" if p >= 0.2 else "P3" if p >= 0.05 else "P4"


def capacity_metrics(scores: np.ndarray, labels: np.ndarray, capacity: float = 0.1) -> dict:
    """What a team that can only fix the top `capacity` share this cycle actually catches."""
    n = len(scores)
    order = np.argsort(-scores, kind="stable")
    k = max(1, int(round(capacity * n)))
    caught = labels[order[:k]].sum()
    total = labels.sum()
    cum = np.cumsum(labels[order])
    need = int(np.searchsorted(cum, 0.8 * total) + 1) if total else 0
    return {
        "auc": round(float(roc_auc_score(labels, scores)), 3) if 0 < total < n else None,
        "caught_in_top_pct": round(100 * caught / total, 1) if total else None,
        "precision_top_pct": round(100 * caught / k, 1),
        "fix_to_cover_80_pct": need,
        "fix_to_cover_80_share_pct": round(100 * need / n, 1),
        "n": n,
        "exploited": int(total),
        "capacity_k": k,
    }


def to_json(r: Ranker) -> dict:
    """Serialise the transparent model as plain numbers (no pickle on the API's load path)."""
    return {"features": [f for f, _ in FEATURES], "mean": r.scaler.mean_.tolist(), "scale": r.scaler.scale_.tolist(),
            "coef": r.lr.coef_[0].tolist(), "intercept": float(r.lr.intercept_[0])}


def from_json(blob: dict) -> Ranker:
    if blob["features"] != [f for f, _ in FEATURES]:
        raise ValueError("model was trained on a different feature set")
    r = Ranker()
    r.scaler.mean_ = np.array(blob["mean"])
    r.scaler.scale_ = np.array(blob["scale"])
    r.scaler.var_ = r.scaler.scale_ ** 2
    r.scaler.n_features_in_ = len(blob["mean"])
    r.lr.coef_ = np.array([blob["coef"]])
    r.lr.intercept_ = np.array([blob["intercept"]])
    r.lr.classes_ = np.array([0, 1])
    r.lr.n_features_in_ = len(blob["coef"])
    return r
