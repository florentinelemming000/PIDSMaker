"""ProvFrame-Symbolic ablation baseline (Table 5 Ablation 4: zero T5 distillation).

Maps ProvFrame closed-class slots & pairwise interactions into deterministic,
L2-normalized fixed-dimension vectors via hashed TF-IDF projection so downstream
PIDS detectors (VELOX / ORTHRUS / FLASH / MAGIC) can isolate the marginal gain
of neural distillation over pure symbolic ProvFrame slots.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple

import numpy as np

from .prov_frame import ProvFrameParser


class ProvFrameSymbolicFeaturizer:
    """Deterministic zero-neural symbolic featurizer built strictly on ProvFrame closed slots."""

    def __init__(self, out_dim: int = 256, parser: Optional[ProvFrameParser] = None) -> None:
        self.out_dim = int(out_dim)
        self.parser = parser if parser is not None else ProvFrameParser()
        self.idf: Dict[str, float] = {}
        self.n_docs: int = 0

    @staticmethod
    def _signed_hash(token: str, dim: int) -> Tuple[int, float]:
        digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "little")
        idx = val % dim
        sign = 1.0 if ((val >> 63) & 1) == 0 else -1.0
        return idx, sign

    def fit(self, entity_pairs: Iterable[Tuple[str, str]]) -> "ProvFrameSymbolicFeaturizer":
        df: Counter = Counter()
        n = 0
        for ntype, nlabel in entity_pairs:
            rec = self.parser.parse(ntype, nlabel)
            toks = set(self.parser.to_symbolic_feature_tokens(rec))
            for t in toks:
                df[t] += 1
            n += 1
        self.n_docs = max(n, 1)
        self.idf = {
            tok: math.log((1.0 + self.n_docs) / (1.0 + cnt)) + 1.0
            for tok, cnt in df.items()
        }
        return self

    def transform_one(self, node_type: str, label_str: str) -> np.ndarray:
        rec = self.parser.parse(node_type, label_str)
        toks = self.parser.to_symbolic_feature_tokens(rec)
        counts = Counter(toks)
        vec = np.zeros(self.out_dim, dtype=np.float32)
        default_idf = math.log(1.0 + self.n_docs) + 1.0 if self.n_docs > 0 else 1.0
        for tok, cnt in counts.items():
            tf = 1.0 + math.log(float(cnt))
            w = tf * self.idf.get(tok, default_idf)
            idx, sign = self._signed_hash(tok, self.out_dim)
            vec[idx] += sign * w
        norm = float(np.linalg.norm(vec))
        if norm > 1e-12:
            vec /= norm
        return vec

    def transform_indexid2msg(self, indexid2msg: Dict[str, Tuple[str, str]]) -> Dict[int, np.ndarray]:
        cache: Dict[Tuple[str, str], np.ndarray] = {}
        out: Dict[int, np.ndarray] = {}
        for nid, (nt, lbl) in indexid2msg.items():
            key = (nt, lbl)
            if key not in cache:
                cache[key] = self.transform_one(nt, lbl)
            out[int(nid)] = cache[key].copy()
        return out
