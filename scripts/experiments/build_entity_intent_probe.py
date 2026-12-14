"""Format-matched external EntityIntent-Probe builder & Dummy Artifact Classifier.

Removes template artifacts (e.g. `C:\\AtomicRedTeam\\...`, `#{var}`) from external
LOLBAS / GTFOBins / Atomic Red Team / Sigma command corpora so linear probes test
true compositional intent rather than cross-source path-format shortcuts.
"""

from __future__ import annotations

import json
import os
import random
import re
from typing import Dict, List, Sequence, Tuple

import numpy as np


_RE_ATOMIC_PATH = re.compile(r"[A-Za-z]:\\AtomicRedTeam(?:\\[^\s\"']+)*", re.IGNORECASE)
_RE_TEMPLATE_VAR = re.compile(r"#\{[^}]+\}")
_RE_PLACEHOLDER_ANGLE = re.compile(r"<[a-zA-Z_][a-zA-Z0-9_-]{2,}>")

_HOST_PATH_REPLACEMENTS = (
    r"C:\ProgramData\CorpOps\scripts\task_runner.ps1",
    r"C:\Users\svc_ops\AppData\Local\Temp\worker_01.ps1",
    r"C:\Users\admin\Documents\quarterly_sync.vbs",
    r"C:\Windows\Temp\diag_helper.bat",
)

_VALUE_REPLACEMENTS = (
    "report_2026",
    "svc_worker",
    "sync_agent",
    "config_v2",
)


def sanitize_external_command(cmd: str, seed: int = 0) -> str:
    """Strip AtomicRedTeam / #{...} template artifacts and map to natural enterprise host paths."""
    rng = random.Random(seed)
    out = _RE_ATOMIC_PATH.sub(lambda _: rng.choice(_HOST_PATH_REPLACEMENTS), cmd)
    out = _RE_TEMPLATE_VAR.sub(lambda _: rng.choice(_VALUE_REPLACEMENTS), out)
    out = _RE_PLACEHOLDER_ANGLE.sub(lambda _: rng.choice(_VALUE_REPLACEMENTS), out)
    return " ".join(out.split())


def _extract_dummy_artifact_features(commands: Sequence[str]) -> np.ndarray:
    """Pure surface-artifact features ONLY: string length, token count, digit/upper/symbol ratios."""
    feats = []
    for s in commands:
        n = max(len(s), 1)
        toks = s.split()
        feats.append([
            float(len(s)),
            float(len(toks)),
            sum(c.isdigit() for c in s) / n,
            sum(c.isupper() for c in s) / n,
            sum(c in "\\/:-" for c in s) / n,
        ])
    return np.asarray(feats, dtype=np.float64)


def evaluate_dummy_artifact_classifier(
    pos_commands: Sequence[str],
    neg_commands: Sequence[str],
    seed: int = 42,
) -> float:
    """5-fold stratified logistic regression on surface length+char stats ONLY.

    A clean, artifact-free probe set should yield AUROC near 0.50.
    """
    from sklearn.linear_model import LogisticRegression
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import StratifiedKFold
    from sklearn.preprocessing import StandardScaler

    X = _extract_dummy_artifact_features(list(pos_commands) + list(neg_commands))
    y = np.array([1] * len(pos_commands) + [0] * len(neg_commands), dtype=np.int64)

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=seed)
    oof = np.zeros(len(y), dtype=np.float64)
    for tr, te in skf.split(X, y):
        scaler = StandardScaler()
        X_tr = scaler.fit_transform(X[tr])
        X_te = scaler.transform(X[te])
        clf = LogisticRegression(max_iter=500, random_state=seed)
        clf.fit(X_tr, y[tr])
        oof[te] = clf.predict_proba(X_te)[:, 1]
    return float(roc_auc_score(y, oof))


def build_format_matched_probe(
    malicious_cmds: Sequence[str],
    benign_cmds: Sequence[str],
    holdout_ratio: float = 0.30,
    seed: int = 42,
) -> Dict[str, object]:
    """Sanitize commands, split Seen vs 30% Hold-Out Unseen, and compute Dummy Artifact AUROC."""
    san_mal = [sanitize_external_command(c, seed=seed + i) for i, c in enumerate(malicious_cmds)]
    san_ben = [sanitize_external_command(c, seed=seed + 10000 + i) for i, c in enumerate(benign_cmds)]

    rng = random.Random(seed)
    idx_m = list(range(len(san_mal)))
    idx_b = list(range(len(san_ben)))
    rng.shuffle(idx_m)
    rng.shuffle(idx_b)

    n_ho_m = max(1, int(len(idx_m) * holdout_ratio))
    n_ho_b = max(1, int(len(idx_b) * holdout_ratio))

    dummy_auroc = (
        evaluate_dummy_artifact_classifier(san_mal, san_ben, seed=seed)
        if len(san_mal) >= 5 and len(san_ben) >= 5
        else 0.5
    )

    return {
        "meta": {
            "num_malicious": len(san_mal),
            "num_benign": len(san_ben),
            "holdout_ratio": holdout_ratio,
            "dummy_artifact_auroc": round(dummy_auroc, 4),
        },
        "seen": {
            "malicious": [san_mal[i] for i in idx_m[n_ho_m:]],
            "benign": [san_ben[i] for i in idx_b[n_ho_b:]],
        },
        "holdout_unseen": {
            "malicious": [san_mal[i] for i in idx_m[:n_ho_m]],
            "benign": [san_ben[i] for i in idx_b[:n_ho_b]],
        },
    }
