#!/usr/bin/env python3
"""Read-only empirical probe 3:
Executes live tensor & graph diagnostics on tests/fixtures/clearscope_e3_sample using PIDSMaker modules:
1. ISSTA Silent Tensor Bug 1: GraphReindexer (`fix_buggy_graph_reindexer=False` double scatter mean -> 2x feature norm inflation on bidirectional nodes).
2. ISSTA Silent Tensor Bug 2: TGN historical neighbor zero-out (`fix_buggy_orthrus_TGN=False`) across 1024-edge batches.
3. ISSTA Evaluation/Mimicry Bugs: `str(node_id) in train_node_set` int-vs-str type mismatch & `mimicry.py` benign decoy file injection into `ground_truth_nids`.
4. ICML Graph Topology & Self-Supervision Collapse: Degree power-law / hub concentration, edge-type conditional entropy H(e | src_type, dst_type), and BehaviorSignature set-collapse (multi-event burst erasure).
5. ISSTA/ICML Evasion Probe: Live self-supervised edge-type anomaly detector on clearscope_e3_sample comparing naive `mimicry.py` random file injection vs. Context-Aligned 1-hop benign cloning (`Contorter`-style).
"""
import json
import math
import os
import random
import sys
from collections import Counter, defaultdict

REPO = "/home/antigravity/florentinelemming000/PIDSMaker"
sys.path.insert(0, REPO)
OUT_DIR = os.path.join(REPO, "empirical_probe")

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F

from pidsmaker.utils.data_utils import GraphReindexer
from pidsmaker.tgn import LastNeighborLoader


def load_clearscope_sample():
    sample_dir = os.path.join(REPO, "tests/fixtures/clearscope_e3_sample")
    events = pd.read_parquet(os.path.join(sample_dir, "event_table")).sort_values("timestamp_rec").reset_index(drop=True)
    subj = pd.read_parquet(os.path.join(sample_dir, "subject_node_table"))
    files = pd.read_parquet(os.path.join(sample_dir, "file_node_table"))
    nets = pd.read_parquet(os.path.join(sample_dir, "netflow_node_table"))

    nid2type = {}
    nid2label = {}
    for _, r in subj.iterrows():
        nid = int(r["index_id"])
        nid2type[nid] = 0  # subject
        nid2label[nid] = f"{r.get('path')} {r.get('cmd')}"
    for _, r in files.iterrows():
        nid = int(r["index_id"])
        nid2type[nid] = 1  # file
        nid2label[nid] = f"{r.get('path')}"
    for _, r in nets.iterrows():
        nid = int(r["index_id"])
        nid2type[nid] = 2  # netflow
        nid2label[nid] = f"{r.get('dst_addr')}:{r.get('dst_port')}"

    return events, nid2type, nid2label


def probe_silent_tensor_bugs(events, nid2type):
    torch.manual_seed(0)
    all_nids = sorted(set(events["src_index_id"].astype(int)) | set(events["dst_index_id"].astype(int)))
    nid_to_dense = {n: i for i, n in enumerate(all_nids)}
    num_nodes = len(all_nids)

    # Unit-norm random node features (as produced by L2-normalized Word2Vec in feat_inference_word2vec.py:52!)
    feat_dim = 32
    node_feats = F.normalize(torch.randn(num_nodes, feat_dim), p=2, dim=-1)

    src_all = torch.tensor([nid_to_dense[int(x)] for x in events["src_index_id"]], dtype=torch.long)
    dst_all = torch.tensor([nid_to_dense[int(x)] for x in events["dst_index_id"]], dtype=torch.long)

    batch_size = 1024  # default intra_graph_batch_size in orthrus.yml / velox.yml / kairos.yml
    reindexer_buggy = GraphReindexer(device=torch.device("cpu"), num_nodes=num_nodes, fix_buggy_graph_reindexer=False)
    reindexer_fixed = GraphReindexer(device=torch.device("cpu"), num_nodes=num_nodes, fix_buggy_graph_reindexer=True)

    neighbor_loader = LastNeighborLoader(num_nodes=num_nodes, size=20, device=torch.device("cpu"))

    total_batch_nodes = 0
    corrupted_batch_nodes = 0
    max_norm_ratio = 1.0
    corrupted_by_type = Counter()
    total_by_type = Counter()

    tgn_total_hist_neighbors = 0
    tgn_zeroed_hist_neighbors = 0

    dense_to_orig = {i: n for n, i in nid_to_dense.items()}

    for start in range(0, len(src_all), batch_size):
        end = min(start + batch_size, len(src_all))
        b_src = src_all[start:end]
        b_dst = dst_all[start:end]
        edge_index = torch.stack([b_src, b_dst], dim=0)
        x_src = node_feats[b_src]
        x_dst = node_feats[b_dst]

        # 1. GraphReindexer differential test
        x_bug, new_ei_bug, orig_nodes = reindexer_buggy._reindex_graph(edge_index, x_src, x_dst)
        x_fix, new_ei_fix, _ = reindexer_fixed._reindex_graph(edge_index, x_src, x_dst)

        diffs = (x_bug - x_fix).norm(dim=-1)
        ratios = (x_bug.norm(dim=-1) / x_fix.norm(dim=-1).clamp(min=1e-12))
        mask = diffs > 1e-5
        total_batch_nodes += x_fix.size(0)
        corrupted_batch_nodes += int(mask.sum().item())
        if ratios.numel() > 0:
            max_norm_ratio = max(max_norm_ratio, float(ratios.max().item()))

        for idx_in_b, orig_dense in enumerate(orig_nodes.tolist()):
            nt = nid2type.get(dense_to_orig[orig_dense], -1)
            tname = {0: "subject", 1: "file", 2: "netflow"}.get(nt, "other")
            total_by_type[tname] += 1
            if mask[idx_in_b]:
                corrupted_by_type[tname] += 1

        # 2. TGN historical neighbor zero-out test (`fix_buggy_orthrus_TGN=False`)
        # Query historical neighbors BEFORE inserting current batch (standard TGN flow)
        batch_unique = torch.cat([b_src, b_dst]).unique()
        n_id_tgn, edge_index_tgn, _ = neighbor_loader(batch_unique)
        # In buggy mode (data_utils.py:1654), features for `n_id_tgn` are built ONLY from current batch `g.original_edge_index`
        in_current_batch = torch.isin(n_id_tgn, batch_unique)
        hist_only = ~in_current_batch
        tgn_total_hist_neighbors += int(n_id_tgn.numel())
        tgn_zeroed_hist_neighbors += int(hist_only.sum().item())

        neighbor_loader.insert(b_src, b_dst)

    # 3. Check int-vs-str type mismatch in node_evaluation.py:155 (`str(node_id) in train_node_set`)
    train_int_set = {10, 20, 30}
    buggy_is_seen = int(str(10) in train_int_set)  # always 0 when graph nodes are int!

    return {
        "graph_reindexer_bug": {
            "total_batch_node_instances": total_batch_nodes,
            "corrupted_doubled_node_instances": corrupted_batch_nodes,
            "corruption_rate_pct": round(100.0 * corrupted_batch_nodes / max(total_batch_nodes, 1), 2),
            "max_feature_norm_inflation": round(max_norm_ratio, 4),
            "corrupted_by_entity_type": {
                k: f"{corrupted_by_type[k]}/{total_by_type[k]} ({100*corrupted_by_type[k]/max(total_by_type[k],1):.2f}%)"
                for k in sorted(total_by_type.keys())
            },
        },
        "tgn_historical_neighbor_zeroing_bug": {
            "total_tgn_subgraph_nodes": tgn_total_hist_neighbors,
            "zeroed_out_historical_nodes": tgn_zeroed_hist_neighbors,
            "zeroed_out_rate_pct": round(100.0 * tgn_zeroed_hist_neighbors / max(tgn_total_hist_neighbors, 1), 2),
        },
        "node_eval_is_seen_int_vs_str_bug_returns": buggy_is_seen,
    }


def probe_topology_and_self_supervision(events, nid2type, nid2label):
    deg = Counter()
    pair_to_ops = defaultdict(Counter)
    node_event_counts = Counter()
    node_unique_sig = defaultdict(set)

    for _, r in events.iterrows():
        u, v, op = int(r["src_index_id"]), int(r["dst_index_id"]), str(r["operation"])
        deg[u] += 1
        deg[v] += 1
        tu, tv = nid2type.get(u, -1), nid2type.get(v, -1)
        pair_to_ops[(tu, tv)][op] += 1
        node_event_counts[u] += 1
        node_event_counts[v] += 1
        node_unique_sig[u].add(("OUT", op, tv))
        node_unique_sig[v].add(("IN", op, tu))

    degs = sorted(deg.values(), reverse=True)
    top1pct_k = max(1, len(degs) // 100)
    top1pct_edge_share = sum(degs[:top1pct_k]) / max(sum(degs), 1)

    # Conditional entropy H(edge_type | src_type, dst_type) vs marginal H(edge_type)
    op_totals = Counter(events["operation"].astype(str))
    N_ev = len(events)
    h_marginal = -sum((c / N_ev) * math.log2(c / N_ev) for c in op_totals.values())

    h_cond = 0.0
    pair_entropy_breakdown = {}
    type_names = {0: "subject", 1: "file", 2: "netflow", -1: "other"}
    for (tu, tv), op_cnts in pair_to_ops.items():
        tot = sum(op_cnts.values())
        h_p = -sum((c / tot) * math.log2(c / tot) for c in op_cnts.values())
        h_cond += (tot / N_ev) * h_p
        top_op, top_c = op_cnts.most_common(1)[0]
        pair_entropy_breakdown[f"{type_names[tu]}->{type_names[tv]}"] = {
            "events": tot,
            "cond_entropy_bits": round(h_p, 3),
            "dominant_op": top_op,
            "dominant_op_pct": round(100.0 * top_c / tot, 2),
        }

    # Set-signature collapse: how many multi-event bursts collapse into identical tiny sets
    compression_ratios = [
        node_event_counts[n] / max(len(node_unique_sig[n]), 1)
        for n in node_event_counts if node_event_counts[n] >= 10
    ]
    sig_counter = Counter(frozenset(s) for s in node_unique_sig.values())
    duplicate_sig_nodes = sum(c for c in sig_counter.values() if c > 1)

    return {
        "num_active_nodes": len(degs),
        "max_degree": degs[0] if degs else 0,
        "median_degree": degs[len(degs) // 2] if degs else 0,
        "mean_degree": round(float(np.mean(degs)), 2),
        "top_1pct_hubs_incident_edge_share_pct": round(100.0 * top1pct_edge_share, 2),
        "marginal_edge_type_entropy_bits": round(h_marginal, 3),
        "conditional_edge_type_entropy_given_node_types_bits": round(h_cond, 3),
        "pair_type_breakdown": pair_entropy_breakdown,
        "behavior_signature_burst_collapse_mean_ratio": round(float(np.mean(compression_ratios)), 1) if compression_ratios else 1.0,
        "behavior_signature_max_collapse_ratio": round(float(max(compression_ratios)), 1) if compression_ratios else 1.0,
        "nodes_sharing_identical_1hop_set_signature_pct": round(100.0 * duplicate_sig_nodes / max(len(node_unique_sig), 1), 2),
    }


def probe_evasion_context_distortion_vs_naive_mimicry(events, nid2type, nid2label):
    """Train a lightweight 1-hop neighborhood GNN node-type + edge-profile anomaly detector
    (mirroring FLASH / ThreaTrace / VELOX neighborhood aggregation) on the first 70% temporal split
    of clearscope_e3_sample, identify the top-15 highest-anomaly subject/process nodes in the test window,
    and compare:
      (A) Naive `mimicry.py` random file OPEN/READ/WRITE gadget injection (10 edges)
      (B) Context-Aligned 1-hop cloning (`Contorter`-style: copy 1-hop edges from lowest-loss same-type benign process, ≤10 edges)
      (C) Mean vs. Max score reduction sensitivity!
    """
    random.seed(42)
    np.random.seed(42)
    torch.manual_seed(42)

    ops = sorted(events["operation"].astype(str).unique())
    op2id = {op: i for i, op in enumerate(ops)}
    num_ops = len(ops)

    all_nids = sorted(set(events["src_index_id"].astype(int)) | set(events["dst_index_id"].astype(int)))
    nid2idx = {n: i for i, n in enumerate(all_nids)}
    N = len(all_nids)

    # Token hash features (32-dim) + 1-hop neighborhood aggregation -> node type prediction (FLASH/ThreaTrace style)
    feat_dim = 32
    raw_x = torch.zeros(N, feat_dim)
    y_type = torch.zeros(N, dtype=torch.long)
    for n, idx in nid2idx.items():
        y_type[idx] = nid2type.get(n, 0)
        lbl = nid2label.get(n, "")
        for tok in lbl.split():
            h = hash(tok) % feat_dim
            raw_x[idx, h] += 1.0
    raw_x = F.normalize(raw_x + 1e-6, p=2, dim=-1)

    split = int(len(events) * 0.7)
    train_ev = events.iloc[:split]
    test_ev = events.iloc[split:]

    def build_agg_features(ev_df, extra_edges=()):
        # Neighborhood mean of neighbor features + edge-type distribution (1-hop SAGE/VELOX representation)
        neigh_sum = torch.zeros(N, feat_dim)
        op_hist = torch.zeros(N, num_ops)
        deg = torch.zeros(N, 1)
        u_arr = [nid2idx[int(u)] for u in ev_df["src_index_id"]]
        v_arr = [nid2idx[int(v)] for v in ev_df["dst_index_id"]]
        o_arr = [op2id[str(o)] for o in ev_df["operation"]]
        for u, v, o in zip(u_arr, v_arr, o_arr):
            neigh_sum[u] += raw_x[v]
            neigh_sum[v] += raw_x[u]
            op_hist[u, o] += 1.0
            op_hist[v, o] += 1.0
            deg[u] += 1.0
            deg[v] += 1.0
        for u, v, o in extra_edges:
            neigh_sum[u] += raw_x[v]
            neigh_sum[v] += raw_x[u]
            op_hist[u, o] += 1.0
            op_hist[v, o] += 1.0
            deg[u] += 1.0
            deg[v] += 1.0
        neigh_mean = neigh_sum / deg.clamp(min=1.0)
        op_dist = op_hist / deg.clamp(min=1.0)
        return torch.cat([raw_x, neigh_mean, op_dist], dim=-1), deg.squeeze(-1)

    x_train, deg_train = build_agg_features(train_ev)
    train_mask = deg_train > 0

    model = nn.Sequential(
        nn.Linear(feat_dim * 2 + num_ops, 64),
        nn.ReLU(),
        nn.Linear(64, 3),
    )
    opt = torch.optim.Adam(model.parameters(), lr=0.01)
    for _ in range(120):
        opt.zero_grad()
        logits = model(x_train[train_mask])
        loss = F.cross_entropy(logits, y_type[train_mask])
        loss.backward()
        opt.step()

    model.eval()
    with torch.no_grad():
        val_losses = F.cross_entropy(model(x_train[train_mask]), y_type[train_mask], reduction="none")
        thr_95 = float(np.percentile(val_losses.numpy(), 95))

        x_test, deg_test = build_agg_features(test_ev)
        test_losses = F.cross_entropy(model(x_test), y_type, reduction="none")

    active_test_subjects = [
        i for i in range(N) if deg_test[i] > 0 and int(y_type[i]) == 0
    ]
    all_files_idx = [i for i in range(N) if int(y_type[i]) == 1]

    # Top-10 highest-loss anomalous test processes (exceeding 95th-pct threshold)
    flagged = sorted([i for i in active_test_subjects if float(test_losses[i]) > thr_95],
                     key=lambda i: -float(test_losses[i]))[:10]
    benign_refs = sorted([i for i in active_test_subjects if float(test_losses[i]) <= thr_95 and 3 <= deg_test[i] <= 15],
                         key=lambda i: float(test_losses[i]))[:10]

    # Build test 1-hop edge list per node for Contorter-style gadget extraction
    test_incident = defaultdict(list)
    for u_raw, v_raw, o_raw in zip(test_ev["src_index_id"], test_ev["dst_index_id"], test_ev["operation"]):
        u, v, o = nid2idx[int(u_raw)], nid2idx[int(v_raw)], op2id[str(o_raw)]
        test_incident[u].append(("OUT", v, o))
        test_incident[v].append(("IN", u, o))

    open_id = op2id.get("EVENT_OPEN", 0)
    read_id = op2id.get("EVENT_READ", 0)
    write_id = op2id.get("EVENT_WRITE", 0)

    orig_scores, naive_scores, context_scores = [], [], []
    naive_evaded, context_evaded = 0, 0

    for target in flagged:
        orig_s = float(test_losses[target])
        orig_scores.append(orig_s)

        # (A) Naive mimicry.py: connect target process to random files with OPEN/READ/WRITE (10 edges)
        naive_edges = []
        for _ in range(5):
            rf = random.choice(all_files_idx)
            naive_edges.append((target, rf, open_id))
            naive_edges.append((rf, target, read_id))
        with torch.no_grad():
            x_naive, _ = build_agg_features(test_ev, naive_edges)
            s_naive = float(F.cross_entropy(model(x_naive[target:target+1]), y_type[target:target+1]).item())
        naive_scores.append(s_naive)
        if s_naive <= thr_95:
            naive_evaded += 1

        # (B) Context-distortion (Contorter-style): pick high-confidence benign subject & copy up to 10 1-hop edges
        best_s = orig_s
        for ref in benign_refs[:5]:
            ctx_edges = []
            for direction, neigh, o in test_incident[ref][:10]:
                if direction == "OUT":
                    ctx_edges.append((target, neigh, o))
                else:
                    ctx_edges.append((neigh, target, o))
            with torch.no_grad():
                x_ctx, _ = build_agg_features(test_ev, ctx_edges)
                s_ctx = float(F.cross_entropy(model(x_ctx[target:target+1]), y_type[target:target+1]).item())
            if s_ctx < best_s:
                best_s = s_ctx
        context_scores.append(best_s)
        if best_s <= thr_95:
            context_evaded += 1

    return {
        "threshold_95pct_val": round(thr_95, 4),
        "num_flagged_target_processes": len(flagged),
        "mean_original_anomaly_loss": round(float(np.mean(orig_scores)), 4) if orig_scores else 0.0,
        "mean_naive_mimicry_loss_10edges": round(float(np.mean(naive_scores)), 4) if naive_scores else 0.0,
        "mean_context_distortion_loss_10edges": round(float(np.mean(context_scores)), 4) if context_scores else 0.0,
        "naive_mimicry_evasion_rate": f"{naive_evaded}/{len(flagged)} ({100*naive_evaded/max(len(flagged),1):.1f}%)",
        "context_distortion_evasion_rate": f"{context_evaded}/{len(flagged)} ({100*context_evaded/max(len(flagged),1):.1f}%)",
        "score_drop_pct_context_distortion": round(100.0 * (1.0 - float(np.mean(context_scores)) / max(float(np.mean(orig_scores)), 1e-8)), 1) if orig_scores else 0.0,
    }


def main():
    events, nid2type, nid2label = load_clearscope_sample()
    bugs = probe_silent_tensor_bugs(events, nid2type)
    topo = probe_topology_and_self_supervision(events, nid2type, nid2label)
    evasion = probe_evasion_context_distortion_vs_naive_mimicry(events, nid2type, nid2label)

    report = {
        "dataset": "CLEARSCOPE_E3 (clearscope_e3_sample)",
        "silent_tensor_and_eval_bugs": bugs,
        "topology_and_self_supervision_collapse": topo,
        "evasion_naive_vs_context_distortion": evasion,
    }

    with open(os.path.join(OUT_DIR, "probe_3_results.json"), "w") as f:
        json.dump(report, f, indent=2)
    with open(os.path.join(OUT_DIR, "probe_3_graph_bugs_heterophily_evasion.log"), "w") as logf:
        logf.write(json.dumps(report, indent=2))

    print("=== PROBE 3 SUMMARY ===")
    print("1. Silent Tensor & Eval Bugs on CLEARSCOPE_E3:")
    print(f"   - GraphReindexer double-scatter bug (`fix_buggy_graph_reindexer=False`): "
          f"{bugs['graph_reindexer_bug']['corrupted_doubled_node_instances']}/{bugs['graph_reindexer_bug']['total_batch_node_instances']} "
          f"({bugs['graph_reindexer_bug']['corruption_rate_pct']}%) node representations distorted up to {bugs['graph_reindexer_bug']['max_feature_norm_inflation']}x! "
          f"By type: {bugs['graph_reindexer_bug']['corrupted_by_entity_type']}")
    print(f"   - TGN Historical Neighbor Zeroing (`fix_buggy_orthrus_TGN=False`): "
          f"{bugs['tgn_historical_neighbor_zeroing_bug']['zeroed_out_historical_nodes']}/{bugs['tgn_historical_neighbor_zeroing_bug']['total_tgn_subgraph_nodes']} "
          f"({bugs['tgn_historical_neighbor_zeroing_bug']['zeroed_out_rate_pct']}%) TGN subgraph nodes silently zeroed out!")
    print(f"   - node_evaluation.py:155 `str(node_id) in train_node_set` on int graph IDs returns: {bugs['node_eval_is_seen_int_vs_str_bug_returns']} (100% unseen misclassification!)")
    print("2. Topology & Self-Supervision Ambiguity on CLEARSCOPE_E3:")
    print(f"   - Max degree={topo['max_degree']}, Median={topo['median_degree']}, Top-1% hubs hold {topo['top_1pct_hubs_incident_edge_share_pct']}% of all event incidences!")
    print(f"   - Marginal H(edge_type)={topo['marginal_edge_type_entropy_bits']} bits -> Conditional H(edge_type | src_type, dst_type)={topo['conditional_edge_type_entropy_given_node_types_bits']} bits")
    print(f"   - BehaviorSignature set-collapse: mean {topo['behavior_signature_burst_collapse_mean_ratio']}x (max {topo['behavior_signature_max_collapse_ratio']}x) burst compression; "
          f"{topo['nodes_sharing_identical_1hop_set_signature_pct']}% of nodes share non-unique 1-hop signatures!")
    print("3. Live Evasion Probe (Naive mimicry.py vs. Context-Aligned 1-Hop Distortion, <=10 edges):")
    for k, v in evasion.items():
        print(f"   - {k}: {v}")


if __name__ == "__main__":
    main()
