"""Unbiased slot-edit (T_edit) and out-of-rule paraphrase (T_syn^OOR) operators for COMPASS."""

from __future__ import annotations

import random
from dataclasses import replace
from typing import Dict, List, Tuple

from .prov_frame import ProvFrameRecord


_TRUST_BOUNDARY_POOLS: Dict[str, Tuple[str, ...]] = {
    "subject": (
        "OS_IMMUTABLE_SYS",
        "APP_INSTALL_DIR",
        "USER_WRITABLE_TMP",
        "USER_PERSIST_ZONE",
        "WEB_ROOT",
        "PROGDATA_ZONE",
        "USER_HOME_DATA",
        "NO_PATH",
    ),
    "file": (
        "OS_IMMUTABLE_SYS",
        "APP_INSTALL_DIR",
        "USER_WRITABLE_TMP",
        "USER_PERSIST_ZONE",
        "WEB_ROOT",
        "CRED_SYS_STORE",
        "PROGDATA_ZONE",
        "USER_HOME_DATA",
    ),
    "netflow": (
        "LOOPBACK",
        "RFC1918_LAN",
        "LINK_LOCAL_MCAST",
        "PUBLIC_WAN",
        "LAN_TO_WAN_EGRESS",
        "WAN_TO_LAN_INGRESS",
    ),
}

_OP_MODIFIER_POOLS: Dict[str, Tuple[Tuple[str, ...], ...]] = {
    "subject": (
        ("[BARE_PROC]",),
        ("INLINE_EVAL",),
        ("ENCODED_INPUT",),
        ("STEALTH_BG",),
        ("NET_TRANSFER_ARG",),
        ("EXEC_POLICY_BYPASS",),
        ("SENSITIVE_ARG",),
        ("PIPE_CHAIN",),
    ),
    "file": (
        ("[BARE_FILE]",),
        ("DOUBLE_EXTENSION",),
        ("HIDDEN_DOTFILE",),
        ("EXEC_IN_DATA_ZONE",),
        ("SYSTEM_BINARY_IMPERSONATION",),
    ),
    "netflow": (
        ("[BARE_SOCK]",),
        ("EPH_TO_PRIVILEGED",),
        ("PRIVILEGED_TO_EPH",),
        ("EPH_TO_EPH_P2P",),
        ("NONSTD_HIGH_PORT",),
        ("CROSS_SUBNET",),
    ),
}

_ENTROPY_POOLS: Dict[str, Tuple[Tuple[str, ...], ...]] = {
    "subject": (
        ("ENT_LOW",),
        ("ENT_MED",),
        ("ENT_HIGH", "RAND_NAME"),
        ("ENT_EXTREME", "ENC_MED"),
    ),
    "file": (
        ("ENT_LOW",),
        ("ENT_MED",),
        ("ENT_HIGH", "RAND_FILENAME"),
    ),
    "netflow": (
        ("ENT_LOW",),
        ("ENT_LOW", "PORT_RARE"),
    ),
}

# Out-of-rule flag alias pairs NOT collapsed by ProvFrame's deterministic R3 rules
_OOR_FLAG_ALIASES: Dict[str, str] = {
    "--verbose": "-v",
    "-v": "--verbose",
    "--quiet": "-q",
    "-q": "--quiet",
    "--output": "-o",
    "-o": "--output",
    "--config": "-f",
    "-f": "--config",
    "--mode": "-m",
    "-m": "--mode",
    "--retry": "-r",
    "-r": "--retry",
    "--timeout": "-t",
    "-t": "--timeout",
}


def sample_unbiased_slot_edit(
    record: ProvFrameRecord,
    rng: random.Random,
) -> ProvFrameRecord:
    """Uniformly perturb one functional slot k in {2, 3, 5} on a benign record.

    Zero attack-blacklist bias: draws uniformly from standard closed-slot pools
    of the same entity type, guaranteeing a strict change to the selected slot.
    """
    nt = record.entity_type if record.entity_type in _TRUST_BOUNDARY_POOLS else "subject"
    slot_k = rng.choice((2, 3, 5))

    if slot_k == 2:
        candidates = [v for v in _TRUST_BOUNDARY_POOLS[nt] if v != record.r2_trust_boundary]
        new_val = rng.choice(candidates)
        return replace(record, r2_trust_boundary=new_val)
    if slot_k == 3:
        candidates = [v for v in _OP_MODIFIER_POOLS[nt] if v != record.r3_op_modifiers]
        new_val = rng.choice(candidates)
        return replace(record, r3_op_modifiers=new_val)

    candidates = [v for v in _ENTROPY_POOLS[nt] if v != record.r5_surface_entropy]
    new_val = rng.choice(candidates)
    return replace(record, r5_surface_entropy=new_val)


def sample_out_of_rule_paraphrase(
    record: ProvFrameRecord,
    rng: random.Random,
) -> Tuple[ProvFrameRecord, bool]:
    """Generate a surface-equivalent view NOT collapsed by ProvFrame deterministic rules.

    Transformations operate strictly on R4 (`REF_ARGUMENT`):
      1) Local permutation of multi-token R4 argument subsequence (when >= 2 distinct tokens)
      2) Relative <-> equivalent absolute prefix toggle on R4 path stems
      3) Unmapped long/short flag alias swap (e.g., --mode <-> -m)

    Returns ``(paraphrased_record, changed)`` where ``changed=True`` guarantees
    strictly distinct R4 token tuples so ``L_Equiv`` yields real non-zero gradients.
    """
    r4 = list(record.r4_ref_tokens)
    if not r4:
        return record, False

    # Try Strategy 1: out-of-rule alias swap on unmapped flags
    alias_indices = [i for i, tok in enumerate(r4) if tok in _OOR_FLAG_ALIASES]
    if alias_indices and rng.random() < 0.4:
        idx = rng.choice(alias_indices)
        new_r4 = list(r4)
        new_r4[idx] = _OOR_FLAG_ALIASES[r4[idx]]
        if tuple(new_r4) != record.r4_ref_tokens:
            return replace(record, r4_ref_tokens=tuple(new_r4)), True

    # Try Strategy 2: permute distinct R4 tokens (keeping index 0 head stem intact when >= 3 tokens)
    if len(r4) >= 2 and len(set(r4)) >= 2:
        new_r4 = list(r4)
        start = 1 if len(r4) >= 3 and len(set(r4[1:])) >= 2 else 0
        sub = new_r4[start:]
        for _ in range(8):
            rng.shuffle(sub)
            if sub != new_r4[start:]:
                new_r4[start:] = sub
                return replace(record, r4_ref_tokens=tuple(new_r4)), True
        # Deterministic adjacent swap of first differing pair
        for i in range(start, len(new_r4) - 1):
            if new_r4[i] != new_r4[i + 1]:
                new_r4[i], new_r4[i + 1] = new_r4[i + 1], new_r4[i]
                return replace(record, r4_ref_tokens=tuple(new_r4)), True

    # Try Strategy 3: relative/absolute stem equivalence on single non-placeholder token
    if len(r4) == 1 and not (r4[0].startswith("[") and r4[0].endswith("]")):
        tok = r4[0]
        if tok.startswith("./"):
            alt = tok[2:]
        else:
            alt = "./" + tok
        if alt != tok:
            return replace(record, r4_ref_tokens=(alt,)), True

    return record, False
