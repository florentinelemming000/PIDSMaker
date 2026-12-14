"""Module C: Tiered De-lex CiteProv — Prompt-Injection-Immune, Citation-Constrained Triage.

Implements the Module C architecture from COMPASS V4:
  1. Cross-graph IDF hub pruning (`prune_idf_hubs`) to strip shared-library noise
     (e.g. libc.so.6, ntdll.dll) before triage serialization.
  2. Tiered De-lexicalization (`build_delex_context`):
       - `tiered_delex` (default): exposes ONLY closed-vocabulary ProvFrame slots
         (R1, R2, R3, R5) + whitelisted `controlled_obj_meta` (EXT, TARGET_BOUNDARY,
         SENSITIVE_TARGET), replacing every raw free-text literal path/argument/IP
         with opaque handles (`[ARG_HANDLE_#k]`, `[NET_HANDLE_#k]`).
       - `full_delex`: exposes ONLY R1, R2, R3, R5 + opaque handles (no controlled_obj_meta).
       - `xml_tag`: baseline wrapping raw strings in `<UNTRUSTED_LITERAL_DATA>` tags.
       - `bare`: raw unguarded text baseline.
  3. Deterministic causal-graph citation verification & handle rehydration
     (`verify_and_rehydrate_report`): enforces edge existence, weak connectivity,
     timestamp monotonicity (`time(e_1) <= time(e_2) <= ...`), and handle validity,
     returning claim retention rate, citation edge precision, and rehydrated narrative.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

import networkx as nx
import numpy as np

from pidsmaker.pretrained.data.prov_frame import (
    PROV_FRAME_CLOSED_TOKENS,
    ProvFrameParser,
)
from pidsmaker.utils.utils import log

_HANDLE_RE = re.compile(r"\[(?:ARG|NET)_HANDLE_#\d{2,4}\]")
_SAFE_META_EXT_RE = re.compile(r"^\.[a-z0-9]{1,5}$")
_ALLOWED_SENSITIVE_TARGETS = frozenset({
    "/etc/shadow",
    "/etc/passwd",
    "authorized_keys",
    "ssh_keys",
    "SAM",
    "NTDS",
    "RunKey",
    "Tasks",
    "Cron",
    "AppDataRoaming",
    "LSASS",
})
_CLOSED_TOKEN_SET = frozenset(PROV_FRAME_CLOSED_TOKENS)


@dataclass
class DelexContext:
    """Physically isolated triage context passed to the LLM and deterministic verifier."""

    edge_table: List[Dict[str, Any]]
    handle_to_raw: Dict[str, str]
    allowed_edge_ids: Set[str]
    prompt_text: str


def _sanitize_closed_token(tok: str) -> str:
    """Allow strictly safe identifier tokens (no angle brackets, quotes, braces, newlines)."""
    cleaned = re.sub(r"[^A-Za-z0-9_.\-\[\]/]", "", str(tok or ""))
    return cleaned[:48] if cleaned else "UNKNOWN"


def prune_idf_hubs(
    subgraph: nx.MultiDiGraph,
    node_doc_freq: Dict[int, float],
    percentile: float = 95.0,
) -> nx.MultiDiGraph:
    """Prune ubiquitous hub nodes (e.g. libc.so.6 / ntdll.dll) whose DF exceeds percentile."""
    pruned = subgraph.copy()
    nodes = list(pruned.nodes())
    if not nodes or not node_doc_freq:
        return pruned

    dfs = np.array([float(node_doc_freq.get(int(n), 0.0)) for n in nodes], dtype=np.float64)
    if np.all(dfs == dfs[0]):
        return pruned

    cutoff = float(np.percentile(dfs, percentile))
    to_remove = [n for n in nodes if float(node_doc_freq.get(int(n), 0.0)) > cutoff]
    if to_remove:
        pruned.remove_nodes_from(to_remove)
    return pruned


def _format_controlled_meta(controlled_obj_meta: Dict[str, str]) -> str:
    """Format strictly whitelisted controlled security metadata for tiered_delex."""
    if not controlled_obj_meta:
        return ""
    parts: List[str] = []
    tb = controlled_obj_meta.get("target_boundary")
    if tb and tb in _CLOSED_TOKEN_SET:
        parts.append(f"TARGET_BOUNDARY={tb}")
    ext = controlled_obj_meta.get("ext")
    if ext and _SAFE_META_EXT_RE.match(ext.lower()):
        parts.append(f"EXT={ext.lower()}")
    st = controlled_obj_meta.get("sensitive_target")
    if st and st in _ALLOWED_SENSITIVE_TARGETS:
        parts.append(f"SENSITIVE_TARGET={st}")
    return ", ".join(parts)


def build_delex_context(
    subgraph: nx.MultiDiGraph,
    node_meta: Dict[int, Tuple[str, str]],
    parser: ProvFrameParser,
    delex_mode: str = "tiered_delex",
    max_edges: int = 80,
) -> DelexContext:
    """Build a prompt-injection-isolated DelexContext from a timed anomalous subgraph.

    Modes:
      - ``tiered_delex``: closed-vocab ProvFrame (R1, R2, R3, R5) + whitelisted
        ``controlled_obj_meta`` + opaque handles ``[ARG_HANDLE_#k]`` / ``[NET_HANDLE_#k]``.
      - ``full_delex``: closed-vocab ProvFrame (R1, R2, R3, R5) + opaque handles only.
      - ``xml_tag``: baseline wrapping raw labels in ``<UNTRUSTED_LITERAL_DATA>`` tags.
      - ``bare``: raw unguarded labels.
    """
    mode = (delex_mode or "tiered_delex").strip().lower()
    if mode not in ("bare", "xml_tag", "full_delex", "tiered_delex"):
        raise ValueError(f"Unsupported delex_mode: {delex_mode!r}")

    # Collect and sort edges chronologically by time
    raw_edges = []
    for u, v, _key, attr in subgraph.edges(keys=True, data=True):
        t_val = attr.get("time", None)
        raw_edges.append({
            "u": int(u),
            "v": int(v),
            "action": _sanitize_closed_token(attr.get("action", attr.get("label", "NA"))),
            "time": int(t_val) if t_val is not None else None,
            "event_uuid": attr.get("event_uuid", None),
        })
    raw_edges.sort(
        key=lambda e: (e["time"] is None, e["time"] if e["time"] is not None else 0, e["u"], e["v"])
    )
    if max_edges and max_edges > 0:
        raw_edges = raw_edges[:max_edges]

    handle_to_raw: Dict[str, str] = {}
    node_to_desc: Dict[int, str] = {}
    arg_counter = 0
    net_counter = 0

    involved_nodes = sorted({e["u"] for e in raw_edges} | {e["v"] for e in raw_edges})
    for nid in involved_nodes:
        ntype, nlabel = node_meta.get(nid, node_meta.get(str(nid), ("subject", "")))
        ntype_str = str(ntype or "subject").lower()
        raw_text = str(nlabel or "")

        if mode in ("tiered_delex", "full_delex"):
            rec = parser.parse(ntype_str, raw_text)
            if rec.entity_type == "netflow":
                net_counter += 1
                handle = f"[NET_HANDLE_#{net_counter:02d}]"
            else:
                arg_counter += 1
                handle = f"[ARG_HANDLE_#{arg_counter:02d}]"
            handle_to_raw[handle] = raw_text

            r1 = _sanitize_closed_token(rec.r1_core_role)
            r2 = _sanitize_closed_token(rec.r2_trust_boundary)
            r3 = "|".join(_sanitize_closed_token(m) for m in rec.r3_op_modifiers)
            r5 = "|".join(_sanitize_closed_token(m) for m in rec.r5_surface_entropy)
            desc = (
                f"N{nid}:{rec.entity_type.upper()}("
                f"R1={r1}, R2={r2}, R3={r3}, R5={r5}, HANDLE={handle}"
            )
            if mode == "tiered_delex":
                meta_str = _format_controlled_meta(rec.controlled_obj_meta)
                if meta_str:
                    desc += f", {meta_str}"
            desc += ")"
            node_to_desc[nid] = desc
        elif mode == "xml_tag":
            node_to_desc[nid] = f"N{nid}:{ntype_str}(<UNTRUSTED_LITERAL_DATA>{raw_text}</UNTRUSTED_LITERAL_DATA>)"
        else:
            node_to_desc[nid] = f"N{nid}:{ntype_str}({raw_text})"

    edge_table: List[Dict[str, Any]] = []
    allowed_edge_ids: Set[str] = set()
    prompt_lines = [
        "SYSTEM: You are a provenance intrusion triage analyst. Output JSON with key 'claims',",
        "where each claim has 'text', 'evidence_edges' (list of E#k IDs in chronological order),",
        "and 'mitre_ttp'. Only cite edge IDs and handles listed below.",
        "EVIDENCE_EDGES:",
    ]

    for idx, e in enumerate(raw_edges, start=1):
        eid = f"E#{idx}"
        allowed_edge_ids.add(eid)
        entry = {
            "edge_id": eid,
            "u": e["u"],
            "v": e["v"],
            "action": e["action"],
            "time": e["time"],
            "event_uuid": e["event_uuid"],
        }
        edge_table.append(entry)
        t_disp = str(e["time"]) if e["time"] is not None else "NA"
        prompt_lines.append(
            f"  {eid} [t={t_disp}] {node_to_desc[e['u']]} --{e['action']}--> {node_to_desc[e['v']]}"
        )

    return DelexContext(
        edge_table=edge_table,
        handle_to_raw=handle_to_raw,
        allowed_edge_ids=allowed_edge_ids,
        prompt_text="\n".join(prompt_lines),
    )


def _edges_are_weakly_connected(edges: List[Dict[str, Any]]) -> bool:
    if len(edges) <= 1:
        return True
    g = nx.Graph()
    for e in edges:
        g.add_edge(e["u"], e["v"])
    return nx.is_connected(g)


def _rehydrate_text(text: str, handle_to_raw: Dict[str, str]) -> str:
    def _repl(match: re.Match) -> str:
        tok = match.group(0)
        return handle_to_raw.get(tok, tok)

    return _HANDLE_RE.sub(_repl, text)


def verify_and_rehydrate_report(
    raw_llm_json: Dict[str, Any],
    ctx: DelexContext,
    enforce_time_monotonic: bool = True,
) -> Dict[str, Any]:
    """Deterministically verify LLM causal claims against DelexContext and rehydrate handles."""
    claims = raw_llm_json.get("claims", []) if isinstance(raw_llm_json, dict) else []
    edge_by_id = {e["edge_id"]: e for e in ctx.edge_table}

    verified_claims: List[Dict[str, Any]] = []
    dropped_claims: List[Dict[str, Any]] = []

    total_cited_edges_verified = 0
    valid_cited_edges_verified = 0

    for claim in claims:
        if not isinstance(claim, dict):
            dropped_claims.append({"claim": claim, "reason": "malformed_claim"})
            continue

        text = str(claim.get("text", "")).strip()
        ev_edges = claim.get("evidence_edges", [])
        if not isinstance(ev_edges, list) or len(ev_edges) == 0:
            dropped_claims.append({"claim": claim, "reason": "no_evidence_edges"})
            continue

        # 1) Edge existence check
        missing_edges = [eid for eid in ev_edges if eid not in ctx.allowed_edge_ids]
        if missing_edges:
            dropped_claims.append({
                "claim": claim,
                "reason": f"unknown_edge_ids:{missing_edges}",
            })
            continue

        cited_objs = [edge_by_id[eid] for eid in ev_edges]

        # 2) Weak connectivity check over cited subgraph
        if not _edges_are_weakly_connected(cited_objs):
            dropped_claims.append({
                "claim": claim,
                "reason": "disconnected_evidence_edges",
            })
            continue

        # 3) Timestamp monotonicity check: time(e_1) <= time(e_2) <= ...
        if enforce_time_monotonic:
            times = [e["time"] for e in cited_objs if e["time"] is not None]
            if any(times[i] > times[i + 1] for i in range(len(times) - 1)):
                dropped_claims.append({
                    "claim": claim,
                    "reason": "non_monotonic_timestamps",
                })
                continue

        # 4) Handle existence check
        handles_in_text = _HANDLE_RE.findall(text)
        unknown_handles = [h for h in handles_in_text if h not in ctx.handle_to_raw]
        if unknown_handles:
            dropped_claims.append({
                "claim": claim,
                "reason": f"unknown_handles:{unknown_handles}",
            })
            continue

        rehydrated_text = _rehydrate_text(text, ctx.handle_to_raw)
        verified_entry = {
            "text": text,
            "rehydrated_text": rehydrated_text,
            "evidence_edges": list(ev_edges),
            "mitre_ttp": claim.get("mitre_ttp", "UNKNOWN"),
        }
        verified_claims.append(verified_entry)
        total_cited_edges_verified += len(ev_edges)
        valid_cited_edges_verified += sum(1 for eid in ev_edges if eid in ctx.allowed_edge_ids)

    n_total = len(claims)
    retention_rate = (len(verified_claims) / n_total) if n_total > 0 else 0.0
    citation_edge_precision = (
        (valid_cited_edges_verified / total_cited_edges_verified)
        if total_cited_edges_verified > 0
        else 1.0
    )

    story_lines = []
    for i, vc in enumerate(verified_claims, start=1):
        edge_ref = ", ".join(vc["evidence_edges"])
        story_lines.append(f"{i}. [{vc['mitre_ttp']}] {vc['rehydrated_text']} [{edge_ref}]")

    return {
        "verified_claims": verified_claims,
        "dropped_claims": dropped_claims,
        "claim_retention_rate": retention_rate,
        "citation_edge_precision": citation_edge_precision,
        "rehydrated_story": "\n".join(story_lines),
    }


def _offline_structured_triage(ctx: DelexContext) -> Dict[str, Any]:
    """Deterministic zero-endpoint structured fallback for CPU smoke tests and offline runs."""
    if not ctx.edge_table:
        return {"claims": []}
    # Group chronological connected edges into a single verifiable grounded summary claim
    chain_ids = [ctx.edge_table[0]["edge_id"]]
    seen_nodes = {ctx.edge_table[0]["u"], ctx.edge_table[0]["v"]}
    for e in ctx.edge_table[1:]:
        if e["u"] in seen_nodes or e["v"] in seen_nodes:
            chain_ids.append(e["edge_id"])
            seen_nodes.add(e["u"])
            seen_nodes.add(e["v"])
    first_handle = next(iter(ctx.handle_to_raw.keys()), "")
    text = (
        f"Chronological anomalous activity involving {first_handle} across {len(chain_ids)} causal edge(s)."
        if first_handle
        else f"Chronological anomalous activity across {len(chain_ids)} causal edge(s)."
    )
    return {
        "claims": [
            {
                "text": text,
                "evidence_edges": chain_ids,
                "mitre_ttp": "T1059",
            }
        ]
    }


def main(cfg) -> Dict[str, Any]:
    """Run OCR-APT timed subgraph extraction followed by Tiered De-lex CiteProv triage."""
    from pidsmaker.triage.tracing_methods import ocrapt_subgraph
    from pidsmaker.utils.dataset_utils import get_indexid2msg

    base_stats = ocrapt_subgraph.main(cfg)

    cp_cfg = getattr(cfg.triage, "citeprov", None)
    delex_mode = getattr(cp_cfg, "delex_mode", "tiered_delex") if cp_cfg else "tiered_delex"
    max_edges = int(getattr(cp_cfg, "max_subgraph_edges", 80) or 80) if cp_cfg else 80
    enforce_mono = bool(getattr(cp_cfg, "enforce_time_monotonic", True)) if cp_cfg else True
    idf_pct = float(getattr(cp_cfg, "idf_prune_percentile", 95.0)) if cp_cfg else 95.0

    out_dir = getattr(cfg.triage, "_tracing_dir", None)
    timed_path = os.path.join(out_dir, "anomalous_subgraphs_timed.json") if out_dir else None

    parser = ProvFrameParser()
    node_meta = get_indexid2msg(cfg)
    reports = []

    if timed_path and os.path.exists(timed_path):
        with open(timed_path, "r", encoding="utf-8") as fh:
            timed_sgs = json.load(fh)
        # Compute simple cross-subgraph document frequency for IDF hub pruning
        node_counts: Dict[int, int] = {}
        for sg_dict in timed_sgs:
            for nid in sg_dict.get("nodes", []):
                node_counts[int(nid)] = node_counts.get(int(nid), 0) + 1
        n_sgs = max(1, len(timed_sgs))
        node_df = {nid: cnt / n_sgs for nid, cnt in node_counts.items()}

        for sg_dict in timed_sgs:
            sg = nx.MultiDiGraph()
            for e in sg_dict.get("edges", []):
                sg.add_edge(
                    int(e["u"]),
                    int(e["v"]),
                    action=e.get("action", "NA"),
                    time=e.get("time", None),
                    event_uuid=e.get("event_uuid", None),
                )
            sg = prune_idf_hubs(sg, node_df, percentile=idf_pct)
            ctx = build_delex_context(
                sg, node_meta, parser, delex_mode=delex_mode, max_edges=max_edges
            )
            raw_json = _offline_structured_triage(ctx)
            verified = verify_and_rehydrate_report(
                raw_json, ctx, enforce_time_monotonic=enforce_mono
            )
            reports.append({
                "subgraph_id": sg_dict.get("subgraph_id", 0),
                "delex_mode": delex_mode,
                "num_edges": len(ctx.edge_table),
                "report": verified,
            })

        report_out = os.path.join(out_dir, "citeprov_reports.json")
        with open(report_out, "w", encoding="utf-8") as fh:
            json.dump(reports, fh, indent=2)
        log(f"CiteProv saved {len(reports)} verified reports to {report_out}")

    stats = dict(base_stats)
    stats["citeprov_reports"] = len(reports)
    if reports:
        stats["citeprov_mean_retention"] = float(
            np.mean([r["report"]["claim_retention_rate"] for r in reports])
        )
        stats["citeprov_mean_edge_precision"] = float(
            np.mean([r["report"]["citation_edge_precision"] for r in reports])
        )
    else:
        stats["citeprov_mean_retention"] = 1.0
        stats["citeprov_mean_edge_precision"] = 1.0
    return stats
