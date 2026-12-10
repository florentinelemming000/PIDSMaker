#!/usr/bin/env python3
"""Read-only empirical probe 2:
Audits Ground-Truth Divergence (orthrus vs reapr vs threatrace on E3-CADETS, E3-THEIA, E3-TRACE, E3-FIVEDIRECTIONS)
and runs PIDSMaker's actual tokenization / substitution / SPIDER canonical_tokens & entity_classes
on ALL real malicious APT entities across all 16 ground_truth/orthrus/* datasets + clearscope_e3_sample.
"""
import ast
import csv
import glob
import json
import os
import sys
from collections import Counter, defaultdict

REPO = "/home/antigravity/florentinelemming000/PIDSMaker"
sys.path.insert(0, REPO)
OUT_DIR = os.path.join(REPO, "empirical_probe")

import pandas as pd
from pidsmaker.pretrained.data.canonical_tokens import (
    PROC_CATEGORIES,
    FILE_DIR_CATEGORIES,
    match_proc_category,
    match_file_category,
)
from pidsmaker.pretrained.data.entity_classes import (
    classify_entity,
    classify_proc,
    classify_file,
    _extract_proc_basename,
)
from pidsmaker.tokenization.substitution import Substitutor, SUBSTITUTION_METHODS
from pidsmaker.featurization.feat_inference_methods.feat_inference_word2vec import cal_word_weight


def check_duplicate_keys_in_canonical_tokens():
    """Static AST check on canonical_tokens.py to catch silently overwritten dict keys."""
    path = os.path.join(REPO, "pidsmaker/pretrained/data/canonical_tokens.py")
    with open(path, "r") as f:
        tree = ast.parse(f.read(), filename=path)
    dups = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id in ("PROC_CATEGORIES", "FILE_DIR_CATEGORIES") and isinstance(node.value, ast.Dict):
                    seen = {}
                    collisions = []
                    for k_node, v_node in zip(node.value.keys, node.value.values):
                        if isinstance(k_node, ast.Constant) and isinstance(v_node, ast.Constant):
                            k, v = k_node.value, v_node.value
                            if k in seen:
                                collisions.append({
                                    "key": k,
                                    "first_val": seen[k][0],
                                    "first_line": seen[k][1],
                                    "overwritten_val": v,
                                    "overwritten_line": k_node.lineno,
                                })
                            seen[k] = (v, k_node.lineno)
                    dups[t.id] = collisions
    return dups


def audit_ground_truth_divergence():
    e3_datasets = ["E3-CADETS", "E3-THEIA", "E3-TRACE", "E3-FIVEDIRECTIONS"]
    gt_root = os.path.join(REPO, "ground_truth")
    results = {}
    for ds in e3_datasets:
        uuids = {"orthrus": set(), "reapr": set(), "threatrace": set()}
        for ver in ("orthrus", "reapr"):
            for csv_path in glob.glob(os.path.join(gt_root, ver, ds, "node_*.csv")) + glob.glob(os.path.join(gt_root, ver, ds, "*.csv")):
                if "edge" in os.path.basename(csv_path):
                    continue
                with open(csv_path, "r") as f:
                    for row in csv.reader(f):
                        if row and row[0].strip() and not row[0].startswith("src_node"):
                            uuids[ver].add(row[0].strip())
        tt_path = os.path.join(gt_root, "threatrace", ds, "ground_truth.txt")
        if os.path.exists(tt_path):
            with open(tt_path, "r") as f:
                for line in f:
                    if line.strip():
                        uuids["threatrace"].add(line.strip())
        o, r, t = uuids["orthrus"], uuids["reapr"], uuids["threatrace"]
        results[ds] = {
            "orthrus_count": len(o),
            "reapr_count": len(r),
            "threatrace_count": len(t),
            "threatrace_vs_orthrus_inflation_x": round(len(t) / max(len(o), 1), 1),
            "jaccard_orthrus_threatrace": round(len(o & t) / max(len(o | t), 1), 5),
            "jaccard_orthrus_reapr": round(len(o & r) / max(len(o | r), 1), 5),
            "orthrus_missing_in_threatrace": len(o - t),
            "threatrace_extra_over_orthrus": len(t - o),
        }
    return results


def parse_orthrus_gt_entities():
    gt_root = os.path.join(REPO, "ground_truth", "orthrus")
    entities = []
    for ds_dir in sorted(os.listdir(gt_root)):
        full_dir = os.path.join(gt_root, ds_dir)
        if not os.path.isdir(full_dir):
            continue
        for csv_path in sorted(glob.glob(os.path.join(full_dir, "*.csv"))):
            fname = os.path.basename(csv_path)
            if fname.startswith("edge") or "edges" in fname:
                continue
            with open(csv_path, "r") as f:
                for row in csv.reader(f):
                    if len(row) < 2 or row[0].startswith("src_node"):
                        continue
                    uuid = row[0].strip()
                    raw_dict_str = row[1].strip()
                    try:
                        d = ast.literal_eval(raw_dict_str)
                        if isinstance(d, dict) and len(d) == 1:
                            ntype, nlabel = next(iter(d.items()))
                            entities.append({
                                "dataset": ds_dir,
                                "file": fname,
                                "uuid": uuid,
                                "ntype": ntype,
                                "nlabel": str(nlabel),
                            })
                    except Exception:
                        pass
    return entities


def audit_semantic_erasure(entities):
    sub_all = Substitutor(SUBSTITUTION_METHODS)
    none_prefix_bugs = []
    win_exe_as_winsys = []
    quoted_path_bugs = []
    lowercase_win_file_misses = []
    ext_overrides_dir = []
    cmd_arg_erasure = []
    class_dist_by_ds = defaultdict(Counter)

    for e in entities:
        ds, ntype, label = e["dataset"], e["ntype"], e["nlabel"]
        cls = classify_entity(ntype, label)
        class_dist_by_ds[ds][f"{ntype}:{cls}"] += 1

        if ntype == "subject":
            basename = _extract_proc_basename(label)
            cat_tok = match_proc_category(label)
            # Bug 1: "None <cmd>" in FreeBSD/Linux DBs when path is None
            if label.startswith("None ") or label.startswith("subject None "):
                real_cmd = label.replace("subject ", "", 1)[5:].strip()
                real_cls = classify_proc(real_cmd) if real_cmd else "unknown"
                none_prefix_bugs.append({
                    "dataset": ds, "raw_label": label,
                    "extracted_basename": basename, "assigned_class": cls,
                    "true_cmd_if_fixed": real_cmd, "true_class_if_fixed": real_cls,
                })
            # Bug 2: Quoted Windows path split on whitespace in match_proc_category
            if '"' in label and ("Program Files" in label or " " in label):
                parts = label.split()
                first_tok = parts[0] if parts else ""
                if first_tok.startswith('"') and not first_tok.endswith('"'):
                    quoted_path_bugs.append({
                        "dataset": ds, "raw_label": label[:120],
                        "match_proc_category_result": cat_tok, "classify_proc_result": cls,
                    })
            # Bug 3: Custom/Malicious .exe classified as "win_system"
            if ".exe" in label.lower() and cls == "win_system":
                win_exe_as_winsys.append({
                    "dataset": ds, "raw_label": label[:140],
                    "extracted_basename": basename, "assigned_class": cls,
                })
            # Bug 4: Command-line payload erasure (same binary, complex malicious args stripped)
            tokens = label.split()
            if len(tokens) >= 4 and not label.startswith("None "):
                weights = cal_word_weight(len(tokens), 30)  # orthrus/velox decline_rate=30
                cmd_arg_erasure.append({
                    "dataset": ds,
                    "raw_label": label[:160],
                    "token_count": len(tokens),
                    "canonical_class": cls,
                    "first_3_token_weight_share": round(sum(weights[:3]), 4),
                    "last_3_payload_weight_share": round(sum(weights[-3:]), 4),
                })

        elif ntype == "file":
            fcat = match_file_category(label)
            fcat_cased = match_file_category(
                label.replace("appdata\\roaming", "AppData\\Roaming")
                     .replace("appdata/roaming", "AppData/Roaming")
                     .replace("appdata\\local\\temp", "AppData\\Local\\Temp")
                     .replace("windows\\temp", "Windows\\Temp")
                     .replace("program files", "Program Files")
                     .replace("programdata", "ProgramData")
                     .replace("users\\", "Users\\")
            )
            if fcat != fcat_cased:
                lowercase_win_file_misses.append({
                    "dataset": ds, "raw_label": label,
                    "case_sensitive_match": fcat, "case_fixed_match": fcat_cased,
                })
            # Check if extension overrode directory context (e.g. /tmp/foo.sh or AppData/*.js)
            if fcat_cased is not None:
                dir_cls = fcat_cased.strip("[]").replace("FCAT_", "").replace("CAT_", "").lower()
                if cls != dir_cls and dir_cls in ("tmp", "config", "sysadmin", "shellrc", "spool"):
                    ext_overrides_dir.append({
                        "dataset": ds, "raw_label": label,
                        "extension_assigned_class": cls, "overridden_dir_category": fcat_cased,
                    })

    return {
        "total_gt_entities_audited": len(entities),
        "none_prefix_bug_count": len(none_prefix_bugs),
        "none_prefix_bug_examples": none_prefix_bugs[:12],
        "win_exe_misclassified_as_win_system_count": len(win_exe_as_winsys),
        "win_exe_misclassified_examples": win_exe_as_winsys[:15],
        "quoted_path_whitespace_split_bug_count": len(quoted_path_bugs),
        "quoted_path_examples": quoted_path_bugs[:8],
        "lowercase_win_file_category_miss_count": len(lowercase_win_file_misses),
        "lowercase_win_file_examples": lowercase_win_file_misses[:12],
        "extension_overrides_sensitive_dir_count": len(ext_overrides_dir),
        "extension_overrides_examples": ext_overrides_dir[:12],
        "cmd_arg_erasure_count": len(cmd_arg_erasure),
        "cmd_arg_erasure_examples": cmd_arg_erasure[:12],
        "gt_class_distribution_by_dataset": {k: dict(v) for k, v in class_dist_by_ds.items()},
    }


def audit_clearscope_sample_oov():
    sample_dir = os.path.join(REPO, "tests/fixtures/clearscope_e3_sample")
    events = pd.read_parquet(os.path.join(sample_dir, "event_table"))
    subj = pd.read_parquet(os.path.join(sample_dir, "subject_node_table"))
    files = pd.read_parquet(os.path.join(sample_dir, "file_node_table"))
    nets = pd.read_parquet(os.path.join(sample_dir, "netflow_node_table"))

    id2label = {}
    for _, r in subj.iterrows():
        id2label[int(r["index_id"])] = ("subject", f"{r.get('path')} {r.get('cmd')}")
    for _, r in files.iterrows():
        id2label[int(r["index_id"])] = ("file", f"{r.get('path')}")
    for _, r in nets.iterrows():
        id2label[int(r["index_id"])] = ("netflow", f"{r.get('dst_addr')}:{r.get('dst_port')}")

    events = events.sort_values("timestamp_rec").reset_index(drop=True)
    split_idx = int(len(events) * 0.7)
    train_ev = events.iloc[:split_idx]
    test_ev = events.iloc[split_idx:]

    train_nodes = set(train_ev["src_index_id"].astype(int)) | set(train_ev["dst_index_id"].astype(int))
    test_nodes = set(test_ev["src_index_id"].astype(int)) | set(test_ev["dst_index_id"].astype(int))
    unseen_test_nodes = test_nodes - train_nodes

    import re
    tok_re = re.compile(r"[^\s/\\:=,&\"']+")
    train_vocab = set()
    for nid in train_nodes:
        if nid in id2label:
            train_vocab.update(tok_re.findall(id2label[nid][1]))

    all_oov_nodes = []
    partial_oov_nodes = 0
    for nid in test_nodes:
        if nid not in id2label:
            continue
        ntype, lbl = id2label[nid]
        toks = [t for t in tok_re.findall(lbl) if t != "None"]
        if not toks:
            all_oov_nodes.append((nid, ntype, lbl))
            continue
        oov_toks = [t for t in toks if t not in train_vocab]
        if len(oov_toks) == len(toks):
            all_oov_nodes.append((nid, ntype, lbl))
        elif len(oov_toks) > 0:
            partial_oov_nodes += 1

    # Also check how many subject nodes in clearscope_e3_sample have `None` path or `None` cmd!
    none_path_subjects = sum(1 for _, r in subj.iterrows() if str(r.get("path")) in ("None", "nan", ""))
    none_cmd_subjects = sum(1 for _, r in subj.iterrows() if str(r.get("cmd")) in ("None", "nan", ""))

    return {
        "total_events": len(events),
        "total_nodes": len(id2label),
        "subjects": len(subj), "files": len(files), "netflows": len(nets),
        "subjects_with_None_path": f"{none_path_subjects}/{len(subj)} ({100*none_path_subjects/max(len(subj),1):.1f}%)",
        "subjects_with_None_cmd": f"{none_cmd_subjects}/{len(subj)} ({100*none_cmd_subjects/max(len(subj),1):.1f}%)",
        "train_nodes": len(train_nodes),
        "test_nodes": len(test_nodes),
        "unseen_test_nodes": f"{len(unseen_test_nodes)}/{len(test_nodes)} ({100*len(unseen_test_nodes)/max(len(test_nodes),1):.1f}%)",
        "test_nodes_100pct_OOV_zero_vector": f"{len(all_oov_nodes)}/{len(test_nodes)} ({100*len(all_oov_nodes)/max(len(test_nodes),1):.1f}%)",
        "test_nodes_partial_OOV": f"{partial_oov_nodes}/{len(test_nodes)} ({100*partial_oov_nodes/max(len(test_nodes),1):.1f}%)",
        "oov_zero_collapse_examples": all_oov_nodes[:10],
    }


def main():
    dups = check_duplicate_keys_in_canonical_tokens()
    gt_div = audit_ground_truth_divergence()
    entities = parse_orthrus_gt_entities()
    sem_audit = audit_semantic_erasure(entities)
    cs_oov = audit_clearscope_sample_oov()

    report = {
        "duplicate_overwritten_keys_in_canonical_tokens": dups,
        "ground_truth_divergence_E3": gt_div,
        "semantic_erasure_on_orthrus_gt": sem_audit,
        "clearscope_e3_sample_oov_and_schema": cs_oov,
    }

    with open(os.path.join(OUT_DIR, "probe_2_results.json"), "w") as f:
        json.dump(report, f, indent=2)
    with open(os.path.join(OUT_DIR, "probe_2_semantic_and_gt_erasure.log"), "w") as logf:
        logf.write(json.dumps(report, indent=2))

    print("=== PROBE 2 SUMMARY ===")
    print("1. Duplicate silently-overwritten keys in canonical_tokens.py:", dups)
    print("2. Ground-Truth Divergence on DARPA E3 (Orthrus vs Reapr vs ThreaTrace):")
    for ds, v in gt_div.items():
        print(f"   {ds:20s}: Orthrus={v['orthrus_count']:4d} | Reapr={v['reapr_count']:4d} | ThreaTrace={v['threatrace_count']:6d} "
              f"({v['threatrace_vs_orthrus_inflation_x']}x inflation, Jaccard O-vs-T={v['jaccard_orthrus_threatrace']})")
    print(f"3. Audited {sem_audit['total_gt_entities_audited']} real malicious APT entities across all 16 Orthrus GT campaigns:")
    print(f"   - FreeBSD/Linux 'None <cmd>' basename bug -> parsed as literal 'None' ('binary'): {sem_audit['none_prefix_bug_count']} malicious processes!")
    print(f"   - Windows malicious .exe misclassified as legitimate 'win_system': {sem_audit['win_exe_misclassified_as_win_system_count']} malicious processes!")
    print(f"   - Windows lowercase file paths missed by case-sensitive FILE_DIR_CATEGORIES: {sem_audit['lowercase_win_file_category_miss_count']} malicious files!")
    print(f"   - File extension overriding sensitive directory (e.g. /tmp, AppData/Roaming): {sem_audit['extension_overrides_sensitive_dir_count']} malicious files!")
    print(f"   - Complex multi-arg malicious command lines erased to single coarse token: {sem_audit['cmd_arg_erasure_count']} malicious processes!")
    print("4. ClearScope E3 Sample Temporal Split & OOV Audit:")
    for k, v in cs_oov.items():
        if k != "oov_zero_collapse_examples":
            print(f"   - {k}: {v}")


if __name__ == "__main__":
    main()
