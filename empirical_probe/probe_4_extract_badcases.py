#!/usr/bin/env python3
"""Read-only Probe 4:
Extracts concrete Bad Case samples from Probe 1 & Probe 2 JSONs (CADETS_E3, OPTC, Carbanak, ClearScope)
and measures adaptive 1-hop context dilution across realistic node degrees on clearscope_e3_sample.
"""
import json
import os
import random
from collections import defaultdict
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F

REPO = "/home/antigravity/florentinelemming000/PIDSMaker"
OUT_DIR = os.path.join(REPO, "empirical_probe")


def main():
    with open(os.path.join(OUT_DIR, "probe_1_results.json")) as f:
        p1 = json.load(f)
    with open(os.path.join(OUT_DIR, "probe_2_results.json")) as f:
        p2 = json.load(f)

    print("=== CONCRETE BAD CASES FROM PROBE 1 (CADETS_E3 & THRESHOLD COLLAPSE) ===")
    for r in p1["cadets_e3_all_systems"]:
        print(f"  [CADETS_E3] {r['system']:17s} | ADP={str(r['adp_score']):6s} | AP={str(r['ap']):7s} | "
              f"F1={str(r['fscore']):7s} | Rec={str(r['recall']):7s} | AUC={str(r['auc']):7s} | "
              f"TP={str(r['tp']):4s} FP={str(r['fp']):6s} FN={str(r['fn']):4s} | val_score={r['val_score']}")

    print("\n=== CONCRETE THRESHOLD UNDER-ALERT EXAMPLES ===")
    for r in p1["threshold_under_alert_examples"][:10]:
        print(f"  {r['system']:17s} on {r['dataset']:14s} | AUC={r['auc']} ADP={r['adp_score']} -> "
              f"Recall={r['recall']} F1={r['fscore']} (TP={r['tp']}, FP={r['fp']}, FN={r['fn']}, thr={r['threshold']})")

    print("\n=== CONCRETE ALERT-FATIGUE FLOOD EXAMPLES ===")
    for r in p1["threshold_over_alert_examples"][:8]:
        print(f"  {r['system']:17s} on {r['dataset']:14s} | FP={r['fp']} TP={r['tp']} F1={r['fscore']} ADP={r['adp_score']}")

    sem = p2["semantic_erasure_on_orthrus_gt"]
    print("\n=== CONCRETE BAD CASES FROM PROBE 2 (SEMANTIC ERASURE & BUGS) ===")
    print("  [Bug A: 'None <cmd>' -> extracted_basename='None' -> 'binary']")
    for ex in sem["none_prefix_bug_examples"][:6]:
        print("   ", ex)
    print("  [Bug B: Malicious Windows .exe -> misclassified as 'win_system']")
    seen_lbls = set()
    for ex in sem["win_exe_misclassified_examples"]:
        if ex["raw_label"] not in seen_lbls:
            seen_lbls.add(ex["raw_label"])
            print("   ", ex)
        if len(seen_lbls) >= 8:
            break
    print("  [Bug C: Multi-arg malicious command lines erased & down-weighted by Word2Vec decline_rate=30]")
    seen_cmd = set()
    for ex in sem["cmd_arg_erasure_examples"]:
        if ex["raw_label"] not in seen_cmd:
            seen_cmd.add(ex["raw_label"])
            print("   ", ex)
        if len(seen_cmd) >= 6:
            break
    print("  [GT Class Distribution on h501, carbanakv2_edr, E3-CADETS, E3-CLEARSCOPE]")
    for ds in ["E3-CADETS", "E3-THEIA", "E3-CLEARSCOPE", "h501", "h201", "carbanakv2_edr", "atlasv2_edr"]:
        print(f"    {ds}: {sem['gt_class_distribution_by_dataset'].get(ds)}")

    # Evasion & Heterophily dilution probe across all moderate-degree anomalous test nodes (1 <= deg <= 50)
    sample_dir = os.path.join(REPO, "tests/fixtures/clearscope_e3_sample")
    events = pd.read_parquet(os.path.join(sample_dir, "event_table")).sort_values("timestamp_rec").reset_index(drop=True)
    subj = pd.read_parquet(os.path.join(sample_dir, "subject_node_table"))
    files = pd.read_parquet(os.path.join(sample_dir, "file_node_table"))
    nets = pd.read_parquet(os.path.join(sample_dir, "netflow_node_table"))

    nid2type, nid2label = {}, {}
    for _, r in subj.iterrows():
        nid2type[int(r["index_id"])] = 0
        nid2label[int(r["index_id"])] = f"{r.get('path')} {r.get('cmd')}"
    for _, r in files.iterrows():
        nid2type[int(r["index_id"])] = 1
        nid2label[int(r["index_id"])] = f"{r.get('path')}"
    for _, r in nets.iterrows():
        nid2type[int(r["index_id"])] = 2
        nid2label[int(r["index_id"])] = f"{r.get('dst_addr')}:{r.get('dst_port')}"

    random.seed(42)
    torch.manual_seed(42)
    ops = sorted(events["operation"].astype(str).unique())
    op2id = {op: i for i, op in enumerate(ops)}
    all_nids = sorted(set(events["src_index_id"].astype(int)) | set(events["dst_index_id"].astype(int)))
    nid2idx = {n: i for i, n in enumerate(all_nids)}
    N, feat_dim, num_ops = len(all_nids), 32, len(ops)

    raw_x = torch.zeros(N, feat_dim)
    y_type = torch.zeros(N, dtype=torch.long)
    for n, idx in nid2idx.items():
        y_type[idx] = nid2type.get(n, 0)
        for tok in nid2label.get(n, "").split():
            raw_x[idx, hash(tok) % feat_dim] += 1.0
    raw_x = F.normalize(raw_x + 1e-6, p=2, dim=-1)

    split = int(len(events) * 0.7)
    train_ev, test_ev = events.iloc[:split], events.iloc[split:]

    def agg(ev_df, extra=()):
        ns = torch.zeros(N, feat_dim)
        oh = torch.zeros(N, num_ops)
        dg = torch.zeros(N, 1)
        for u, v, o in zip(ev_df["src_index_id"], ev_df["dst_index_id"], ev_df["operation"]):
            ui, vi, oi = nid2idx[int(u)], nid2idx[int(v)], op2id[str(o)]
            ns[ui] += raw_x[vi]; ns[vi] += raw_x[ui]
            oh[ui, oi] += 1.0; oh[vi, oi] += 1.0
            dg[ui] += 1.0; dg[vi] += 1.0
        for ui, vi, oi in extra:
            ns[ui] += raw_x[vi]; ns[vi] += raw_x[ui]
            oh[ui, oi] += 1.0; oh[vi, oi] += 1.0
            dg[ui] += 1.0; dg[vi] += 1.0
        return torch.cat([raw_x, ns / dg.clamp(min=1.0), oh / dg.clamp(min=1.0)], dim=-1), dg.squeeze(-1)

    xt, dt = agg(train_ev)
    mask = dt > 0
    clf = nn.Sequential(nn.Linear(feat_dim * 2 + num_ops, 64), nn.ReLU(), nn.Linear(64, 3))
    opt = torch.optim.Adam(clf.parameters(), lr=0.01)
    for _ in range(120):
        opt.zero_grad()
        F.cross_entropy(clf(xt[mask]), y_type[mask]).backward()
        opt.step()

    clf.eval()
    with torch.no_grad():
        thr = float(np.percentile(F.cross_entropy(clf(xt[mask]), y_type[mask], reduction="none").numpy(), 95))
        x_te, d_te = agg(test_ev)
        losses = F.cross_entropy(clf(x_te), y_type, reduction="none")

    test_inc = defaultdict(list)
    for u, v, o in zip(test_ev["src_index_id"], test_ev["dst_index_id"], test_ev["operation"]):
        ui, vi, oi = nid2idx[int(u)], nid2idx[int(v)], op2id[str(o)]
        test_inc[ui].append(("OUT", vi, oi))
        test_inc[vi].append(("IN", ui, oi))

    flagged_all = [i for i in range(N) if 1 <= d_te[i] <= 50 and float(losses[i]) > thr]
    benign_by_type = {
        t: sorted([i for i in range(N) if int(y_type[i]) == t and 3 <= d_te[i] <= 15 and float(losses[i]) <= thr],
                  key=lambda i: float(losses[i]))[:8]
        for t in (0, 1, 2)
    }
    all_nodes_list = list(range(N))
    naive_ev, ctx_ev = 0, 0
    orig_l, naive_l, ctx_l = [], [], []
    for tgt in flagged_all:
        t_cls = int(y_type[tgt])
        orig_l.append(float(losses[tgt]))
        # Naive random gadget (10 random edges)
        n_edges = [(tgt, random.choice(all_nodes_list), random.randrange(num_ops)) for _ in range(10)]
        with torch.no_grad():
            xn, _ = agg(test_ev, n_edges)
            sn = float(F.cross_entropy(clf(xn[tgt:tgt+1]), y_type[tgt:tgt+1]).item())
        naive_l.append(sn)
        if sn <= thr:
            naive_ev += 1

        # Context-aligned 1-hop cloning (<=10 edges from same-type low-loss benign node)
        best_c = float(losses[tgt])
        for ref in benign_by_type.get(t_cls, [])[:5]:
            c_edges = [
                (tgt, nb, oi) if d == "OUT" else (nb, tgt, oi)
                for d, nb, oi in test_inc[ref][:10]
            ]
            with torch.no_grad():
                xc, _ = agg(test_ev, c_edges)
                sc = float(F.cross_entropy(clf(xc[tgt:tgt+1]), y_type[tgt:tgt+1]).item())
            best_c = min(best_c, sc)
        ctx_l.append(best_c)
        if best_c <= thr:
            ctx_ev += 1

    evasion_summary = {
        "threshold_95pct": round(thr, 4),
        "flagged_moderate_deg_entities": len(flagged_all),
        "orig_mean_loss": round(float(np.mean(orig_l)), 4) if orig_l else 0,
        "naive_random_10edges_mean_loss": round(float(np.mean(naive_l)), 4) if naive_l else 0,
        "context_aligned_10edges_mean_loss": round(float(np.mean(ctx_l)), 4) if ctx_l else 0,
        "naive_evasion_success": f"{naive_ev}/{len(flagged_all)} ({100*naive_ev/max(len(flagged_all),1):.1f}%)",
        "context_aligned_evasion_success": f"{ctx_ev}/{len(flagged_all)} ({100*ctx_ev/max(len(flagged_all),1):.1f}%)",
    }
    with open(os.path.join(OUT_DIR, "probe_4_results.json"), "w") as f:
        json.dump(evasion_summary, f, indent=2)
    print("\n=== MODERATE-DEGREE (1..50) CONTEXT-DISTORTION VS NAIVE MIMICRY ON CLEARSCOPE_E3 ===")
    print(" ", evasion_summary)


if __name__ == "__main__":
    main()
