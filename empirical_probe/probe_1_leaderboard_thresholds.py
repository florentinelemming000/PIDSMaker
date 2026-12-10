#!/usr/bin/env python3
"""Read-only empirical probe 1:
Audits all 162 official evaluation JSONs in scripts/leaderboard/results/collected/,
5-seed tuned baseline variance in config/tuned_baselines/, and config/*.yml leakage/bug flags.
"""
import glob
import json
import os
import re
from collections import defaultdict
import numpy as np
import yaml

REPO = "/home/antigravity/florentinelemming000/PIDSMaker"
OUT_DIR = os.path.join(REPO, "empirical_probe")


def audit_configs():
    cfg_summary = []
    for path in sorted(glob.glob(os.path.join(REPO, "config", "*.yml"))):
        name = os.path.basename(path)
        if name in ("default.yml", "tests.yml", "viz_config.yml"):
            continue
        with open(path, "r") as f:
            data = yaml.safe_load(f) or {}
        feat = data.get("featurization") or {}
        batch = data.get("batching") or {}
        intra = (batch.get("intra_graph_batching") or {}).get("tgn_last_neighbor") or {}
        ev = data.get("evaluation") or {}
        node_ev = ev.get("node_evaluation") or {}
        cfg_summary.append({
            "config": name,
            "include": data.get("_include_yml"),
            "training_split": feat.get("training_split"),
            "token_substitutions": ((feat.get("tokenization") or {}).get("nltk") or {}).get("substitutions")
                                   or ((feat.get("tokenization") or {}).get("hierarchical") or {}).get("substitutions"),
            "fix_buggy_graph_reindexer": batch.get("fix_buggy_graph_reindexer"),
            "fix_buggy_orthrus_TGN": intra.get("fix_buggy_orthrus_TGN"),
            "fix_tgn_neighbor_loader": intra.get("fix_tgn_neighbor_loader"),
            "reset_state_every_day": intra.get("reset_state_every_day"),
            "eval_method": ev.get("used_method"),
            "threshold_method": node_ev.get("threshold_method"),
        })
    return cfg_summary


def audit_tuned_variance():
    # Parse `# adp_score X ± Y over 5 runs (default config: Z).` or similar metric comments
    pattern = re.compile(r"#\s*(\w+)\s+([0-9.]+)\s*±\s*([0-9.]+)\s+over\s+(\d+)\s+runs\s+\(default config:\s*([0-9.nanNaN-]+)\)")
    records = []
    for path in sorted(glob.glob(os.path.join(REPO, "config", "tuned_baselines", "*", "*.yml"))):
        ds = os.path.basename(os.path.dirname(path))
        sys_name = os.path.basename(path).replace("tuned_", "").replace(".yml", "")
        with open(path, "r") as f:
            text = f.read()
        m = pattern.search(text)
        if m:
            metric, mean_v, std_v, n_runs, def_v = m.groups()
            try:
                def_f = float(def_v)
            except ValueError:
                def_f = float("nan")
            records.append({
                "dataset": ds,
                "system": sys_name,
                "metric": metric,
                "mean_5run": float(mean_v),
                "std_5run": float(std_v),
                "n_runs": int(n_runs),
                "default_cfg": def_f,
            })
    return records


def audit_collected_jsons():
    files = sorted(glob.glob(os.path.join(REPO, "scripts/leaderboard/results/collected/*.json")))
    best_runs = []
    all_configs = []
    hp_swings = []

    for path in files:
        with open(path, "r") as f:
            d = json.load(f)
        sys_name = d["system"]
        ds = d["dataset"]
        best_name = d.get("best")
        default_name = d.get("default")
        valid_cfgs = [c for c in d.get("configs", []) if c.get("returncode") == 0 and isinstance(c.get("result"), dict)]
        if not valid_cfgs:
            continue

        adps = [c["result"].get("adp_score") for c in valid_cfgs if c["result"].get("adp_score") is not None]
        f1s = [c["result"].get("fscore") for c in valid_cfgs if c["result"].get("fscore") is not None]
        aps = [c["result"].get("ap") for c in valid_cfgs if c["result"].get("ap") is not None]
        if len(valid_cfgs) >= 2:
            hp_swings.append({
                "job_id": d["job_id"],
                "system": sys_name,
                "dataset": ds,
                "n_cfgs": len(valid_cfgs),
                "adp_min": min(adps) if adps else None,
                "adp_max": max(adps) if adps else None,
                "adp_swing": (max(adps) - min(adps)) if adps else 0.0,
                "f1_min": min(f1s) if f1s else None,
                "f1_max": max(f1s) if f1s else None,
                "f1_swing": (max(f1s) - min(f1s)) if f1s else 0.0,
                "ap_swing": (max(aps) - min(aps)) if aps else 0.0,
            })

        for c in valid_cfgs:
            r = c["result"]
            rec = {
                "job_id": d["job_id"],
                "system": sys_name,
                "dataset": ds,
                "cfg_name": c["name"],
                "is_best": c["name"] == best_name,
                "is_default": c["name"] == default_name,
                "precision": r.get("precision"),
                "recall": r.get("recall"),
                "fscore": r.get("fscore"),
                "ap": r.get("ap"),
                "auc": r.get("auc"),
                "adp_score": r.get("adp_score"),
                "tp": r.get("tp"),
                "fp": r.get("fp"),
                "tn": r.get("tn"),
                "fn": r.get("fn"),
                "threshold": r.get("threshold"),
                "val_score": r.get("val_score"),
                "percent_detected_attacks": r.get("percent_detected_attacks"),
                "fps_if_all_attacks_detected": r.get("fps_if_all_attacks_detected"),
                "discrimination": r.get("discrimination"),
            }
            all_configs.append(rec)
            if c["name"] == best_name:
                best_runs.append(rec)

    return best_runs, all_configs, hp_swings


def main():
    cfg_summary = audit_configs()
    tuned_var = audit_tuned_variance()
    best_runs, all_configs, hp_swings = audit_collected_jsons()

    # 1. Validation blindness: val_score == 0.0
    zero_val_all = sum(1 for c in all_configs if c["val_score"] == 0.0)
    zero_val_best = sum(1 for c in best_runs if c["val_score"] == 0.0)

    # 2. Threshold collapse in best_runs:
    # Case A (Silent Under-Alerting / Zero-Recall Collapse): AUC >= 0.75 or ADP >= 0.70, yet Recall < 0.05 or TP == 0
    under_alert = [
        r for r in best_runs
        if ((r["auc"] or 0) >= 0.75 or (r["adp_score"] or 0) >= 0.70)
        and ((r["recall"] is not None and r["recall"] < 0.05) or r["tp"] == 0)
    ]
    # Case B (Alert Fatigue Flood): FP >= 500 at selected threshold
    over_alert = [r for r in best_runs if (r["fp"] or 0) >= 500]
    # Case C (ADP Illusion): ADP >= 0.75 while F1 < 0.15 and AP < 0.15
    adp_illusion = [
        r for r in best_runs
        if (r["adp_score"] or 0) >= 0.75 and (r["fscore"] or 0) < 0.15 and (r["ap"] or 0) < 0.15
    ]

    # 3. Cross-OS / Dataset regime breakdown across Host PIDS
    host_systems = {"velox", "pretrained_velox", "orthrus", "kairos", "magic", "flash",
                    "nodlink", "ocrapt", "prographer", "rcaid", "shadewatcher", "threatrace"}
    ds_groups = {
        "DARPA_E3_Unix": ["CADETS_E3", "THEIA_E3", "CLEARSCOPE_E3"],
        "DARPA_E5_Scale": ["THEIA_E5", "CLEARSCOPE_E5"],
        "OpTC_Windows": ["optc_h051", "optc_h201", "optc_h501"],
        "ATLASv2_Windows_EDR": ["ATLASV2_EDR"],
    }
    regime_stats = {}
    for gname, dlist in ds_groups.items():
        sub = [r for r in best_runs if r["system"] in host_systems and r["dataset"] in dlist]
        regime_stats[gname] = {
            "n_runs": len(sub),
            "mean_adp": float(np.nanmean([r["adp_score"] if r["adp_score"] is not None else np.nan for r in sub])),
            "mean_ap": float(np.nanmean([r["ap"] if r["ap"] is not None else np.nan for r in sub])),
            "mean_f1": float(np.nanmean([r["fscore"] if r["fscore"] is not None else np.nan for r in sub])),
            "mean_auc": float(np.nanmean([r["auc"] if r["auc"] is not None else np.nan for r in sub])),
            "zero_tp_runs": sum(1 for r in sub if r["tp"] == 0),
        }

    # 4. Velox vs Velox+SPIDER (pretrained_velox) head-to-head across all 9 datasets
    velox_vs_spider = []
    by_sys_ds = {(r["system"], r["dataset"]): r for r in best_runs}
    for ds in ["CADETS_E3", "THEIA_E3", "CLEARSCOPE_E3", "THEIA_E5", "CLEARSCOPE_E5",
               "optc_h051", "optc_h201", "optc_h501", "ATLASV2_EDR"]:
        v = by_sys_ds.get(("velox", ds))
        s = by_sys_ds.get(("pretrained_velox", ds))
        if v and s:
            velox_vs_spider.append({
                "dataset": ds,
                "velox_adp": v["adp_score"], "spider_adp": s["adp_score"],
                "velox_ap": v["ap"], "spider_ap": s["ap"],
                "velox_f1": v["fscore"], "spider_f1": s["fscore"],
                "velox_auc": v["auc"], "spider_auc": s["auc"],
                "velox_tp_fp": (v["tp"], v["fp"]), "spider_tp_fp": (s["tp"], s["fp"]),
            })

    # 5. CADETS_E3 full system table
    cadets_table = sorted(
        [r for r in best_runs if r["dataset"] == "CADETS_E3"],
        key=lambda x: -(x["adp_score"] if x["adp_score"] is not None else -1),
    )

    # 6. High multi-seed instability (std >= 0.15 across 5 seeds)
    high_std_5run = sorted([x for x in tuned_var if x["std_5run"] >= 0.15], key=lambda x: -x["std_5run"])
    top_hp_swings = sorted(hp_swings, key=lambda x: -x["adp_swing"])[:15]

    report = {
        "total_collected_best_runs": len(best_runs),
        "total_swept_configs": len(all_configs),
        "zero_val_score_configs": f"{zero_val_all}/{len(all_configs)} ({100*zero_val_all/max(len(all_configs),1):.1f}%)",
        "zero_val_score_best_runs": f"{zero_val_best}/{len(best_runs)} ({100*zero_val_best/max(len(best_runs),1):.1f}%)",
        "threshold_under_alert_count": len(under_alert),
        "threshold_under_alert_examples": under_alert[:15],
        "threshold_over_alert_fp500_count": len(over_alert),
        "threshold_over_alert_examples": sorted(over_alert, key=lambda x: -(x["fp"] or 0))[:12],
        "adp_illusion_count": len(adp_illusion),
        "adp_illusion_examples": adp_illusion[:15],
        "regime_stats": regime_stats,
        "velox_vs_spider": velox_vs_spider,
        "cadets_e3_all_systems": cadets_table,
        "high_5seed_instability_count": len(high_std_5run),
        "high_5seed_instability_top15": high_std_5run[:15],
        "top_hp_swings": top_hp_swings,
        "config_audit": cfg_summary,
    }

    with open(os.path.join(OUT_DIR, "probe_1_results.json"), "w") as f:
        json.dump(report, f, indent=2)

    with open(os.path.join(OUT_DIR, "probe_1_leaderboard_and_thresholds.log"), "w") as logf:
        logf.write(json.dumps(report, indent=2))

    # Concise stdout summary
    print("=== PROBE 1 SUMMARY ===")
    print(f"Analyzed {len(best_runs)} system-dataset pairs ({len(all_configs)} swept configs).")
    print(f"1. Validation Blindness (val_score == 0.0): {report['zero_val_score_configs']} configs, {report['zero_val_score_best_runs']} best runs.")
    print(f"2. Threshold Under-Alert Collapse (AUC>=0.75 or ADP>=0.70 but Recall<5% or TP=0): {len(under_alert)}/{len(best_runs)} best runs!")
    print(f"3. Alert-Fatigue Flood (FP >= 500 at threshold): {len(over_alert)}/{len(best_runs)} best runs!")
    print(f"4. ADP-vs-F1/AP Illusion (ADP>=0.75 yet F1<0.15 & AP<0.15): {len(adp_illusion)}/{len(best_runs)} best runs!")
    print("5. Cross-Regime Host PIDS Performance:")
    for k, v in regime_stats.items():
        print(f"   {k:22s}: n={v['n_runs']:2d} | ADP={v['mean_adp']:.3f} | AP={v['mean_ap']:.3f} | F1={v['mean_f1']:.3f} | AUC={v['mean_auc']:.3f} | Zero-TP={v['zero_tp_runs']}")
    print("6. Velox vs Velox+SPIDER (pretrained_velox):")
    for row in velox_vs_spider:
        print(f"   {row['dataset']:15s}: Velox ADP={row['velox_adp']} (AP={row['velox_ap']}, F1={row['velox_f1']}, TP/FP={row['velox_tp_fp']}) "
              f"-> SPIDER ADP={row['spider_adp']} (AP={row['spider_ap']}, F1={row['spider_f1']}, AUC={row['spider_auc']}, TP/FP={row['spider_tp_fp']})")
    print(f"7. Multi-seed instability (5-run std >= 0.15): {len(high_std_5run)}/{len(tuned_var)} tuned baselines!")
    for x in high_std_5run[:6]:
        print(f"   {x['system']:16s} on {x['dataset']:14s}: {x['metric']} = {x['mean_5run']:.3f} ± {x['std_5run']:.3f} (default={x['default_cfg']})")


if __name__ == "__main__":
    main()
