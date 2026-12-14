#!/usr/bin/env bash
# Step 1 Full Resume-Safe Experiment Suite for COMPASS V4 (RQ1 - RQ4).
# Covers:
#   - Table 1 (RQ1): 10 datasets (Command-Rich / Bare-Entity / Netflow-Dominant) x 5 seeds on VELOX
#   - Table 2 (RQ1): 4 orthogonal PIDS hosts (VELOX / ORTHRUS / FLASH / MAGIC) x 6 datasets x 3 core features x 5 seeds (360 runs)
#   - Table 3 (RQ2): Bidirectional Cross-OS Zero-Shot (Unix-only -> Windows; Windows-only -> Unix/Android)
#   - Table 5 (RQ3): Full 8-rung ablation ladder (SPIDER-Orig -> SPIDER-Clean(60) -> Flat-BPE-128 -> ProvFrame-Symbolic -> COMPASS)
#   - Table 6/7 (RQ3): 4D Adversarial Evasion (V1-a / V1-b / V2 k={5,10,20} / V3) & Benign-Admin Stress Test
#   - Table 8 (RQ4): Tiered De-lex CiteProv triage
#
# Usage:
#   bash scripts/experiments/run_compass_v4_suite.sh --dry-run
#   bash scripts/experiments/run_compass_v4_suite.sh [--gpu 0] [--outdir results/compass_v4_suite] [--only table1|table2|table3|ablation|adversarial|triage|all]
set -euo pipefail

DRY_RUN=0
GPU_ID="0"
OUTDIR="results/compass_v4_suite"
ONLY="all"
SEEDS=(42 43 44 45 46)

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --gpu) GPU_ID="$2"; shift 2 ;;
    --outdir) OUTDIR="$2"; shift 2 ;;
    --only) ONLY="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$OUTDIR/markers"

run_step() {
  local key="$1"
  shift
  local marker="$OUTDIR/markers/${key}.done"
  if [[ "$DRY_RUN" -eq 0 && -f "$marker" ]]; then
    echo "[SKIP] $key already completed"
    return 0
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN][$key] CUDA_VISIBLE_DEVICES=$GPU_ID $*"
    return 0
  fi
  CUDA_VISIBLE_DEVICES="$GPU_ID" "$@"
  touch "$marker"
  echo "[DONE] $key"
}

COMPASS_OVERRIDES=(
  --featurization.tokenization.bpe.mode=prov_frame
  --featurization.tokenization.bpe.max_seq_len=128
  --featurization.tokenization.bpe.clean_parsing=True
  --featurization.pretrained.pretrain_datasets=PROVENANCE_BENIGN,TRACE_E3,FIVEDIRECTIONS_E3
  --featurization.pretrained.spider.pooling_mode=role_gated
  --featurization.pretrained.spider.behavior_sig_mode=instance_log_freq
  --featurization.pretrained.spider.teacher_data=gnn_emb
  --featurization.pretrained.spider.enforce_pure_gnn_teacher=True
  --featurization.pretrained.spider.sens_weight=0.2
  --featurization.pretrained.spider.equiv_weight=0.2
)

CLEAN_OVERRIDES=(
  --featurization.tokenization.bpe.mode=domain_bpe
  --featurization.tokenization.bpe.max_seq_len=60
  --featurization.tokenization.bpe.clean_parsing=True
  --featurization.pretrained.pretrain_datasets=PROVENANCE_BENIGN,TRACE_E3,FIVEDIRECTIONS_E3
  --featurization.pretrained.spider.pooling_mode=mean
  --featurization.pretrained.spider.behavior_sig_mode=merged_binary
)

ALL_10_DATASETS=(
  CARBANAKV2_EDR ATLASV2_EDR THEIA_E5 FIVEDIRECTIONS_E5
  THEIA_E3 CADETS_E3 CLEARSCOPE_E3
  optc_h051 optc_h201 optc_h501
)

TABLE2_6_DATASETS=(CARBANAKV2_EDR ATLASV2_EDR THEIA_E5 THEIA_E3 CADETS_E3 optc_h501)
ABLATION_4_DATASETS=(THEIA_E3 CADETS_E3 CARBANAKV2_EDR optc_h501)

# ── Table 1 (RQ1): 10 datasets x VELOX x 5 seeds ─────────────────────────
if [[ "$ONLY" == "all" || "$ONLY" == "table1" ]]; then
  echo "=== [Table 1] 10-Dataset Main Comparison on VELOX ==="
  for DS in "${ALL_10_DATASETS[@]}"; do
    for SEED in "${SEEDS[@]}"; do
      run_step "t1_w2v_${DS}_s${SEED}" python -m pidsmaker.main velox "$DS" --featurization.seed="$SEED"
      run_step "t1_spider_orig_${DS}_s${SEED}" python -m pidsmaker.main pretrained_velox "$DS" \
        --featurization.seed="$SEED" \
        --featurization.pretrained.pretrain_datasets=PROVENANCE_BENIGN,TRACE_E3,FIVEDIRECTIONS_E3
      run_step "t1_spider_clean_${DS}_s${SEED}" python -m pidsmaker.main spider_clean "$DS" --featurization.seed="$SEED"
      run_step "t1_codebert_${DS}_s${SEED}" python -m pidsmaker.main pretrained_velox "$DS" \
        --featurization.seed="$SEED" \
        --featurization.pretrained.model_type=codebert_pretrained \
        --featurization.pretrained.model_size=base \
        --featurization.tokenization.used_method=huggingface \
        --featurization.pretrained.training.pretrain_tokens=0
      run_step "t1_roberta_${DS}_s${SEED}" python -m pidsmaker.main pretrained_velox "$DS" \
        --featurization.seed="$SEED" \
        --featurization.pretrained.model_type=roberta_pretrained \
        --featurization.pretrained.model_size=base \
        --featurization.tokenization.used_method=huggingface \
        --featurization.pretrained.training.pretrain_tokens=0
      run_step "t1_compass_${DS}_s${SEED}" python -m pidsmaker.main compass "$DS" --featurization.seed="$SEED"
    done
  done
fi

# ── Table 2 (RQ1): 4 orthogonal hosts (VELOX/ORTHRUS/FLASH/MAGIC) x 6 DS x 3 features x 5 seeds ──
if [[ "$ONLY" == "all" || "$ONLY" == "table2" ]]; then
  echo "=== [Table 2] 4 Orthogonal PIDS Paradigms (VELOX / ORTHRUS / FLASH / MAGIC) ==="
  for DS in "${TABLE2_6_DATASETS[@]}"; do
    for SEED in "${SEEDS[@]}"; do
      for HOST in velox orthrus flash magic; do
        run_step "t2_${HOST}_native_${DS}_s${SEED}" python -m pidsmaker.main "$HOST" "$DS" --featurization.seed="$SEED"
        run_step "t2_${HOST}_clean_${DS}_s${SEED}" python -m pidsmaker.main "pretrained_${HOST}" "$DS" \
          --featurization.seed="$SEED" "${CLEAN_OVERRIDES[@]}"
        run_step "t2_${HOST}_compass_${DS}_s${SEED}" python -m pidsmaker.main "pretrained_${HOST}" "$DS" \
          --featurization.seed="$SEED" "${COMPASS_OVERRIDES[@]}"
      done
    done
  done
fi

# ── Table 3 (RQ2): Bidirectional Cross-OS Zero-Shot ──────────────────────
if [[ "$ONLY" == "all" || "$ONLY" == "table3" ]]; then
  echo "=== [Table 3] Bidirectional Cross-OS Zero-Shot Transfer ==="
  # Unix-only (TRACE_E3,CADETS_E5) -> Windows targets
  for DS in optc_h051 optc_h201 optc_h501 ATLASV2_EDR CARBANAKV2_EDR; do
    run_step "t3_unix2win_compass_${DS}" python -m pidsmaker.main compass "$DS" \
      --featurization.pretrained.pretrain_datasets=TRACE_E3,CADETS_E5
  done
  # Windows-only (FIVEDIRECTIONS_E3) -> Unix/Android targets
  for DS in THEIA_E3 CADETS_E3 CLEARSCOPE_E3; do
    run_step "t3_win2unix_compass_${DS}" python -m pidsmaker.main compass "$DS" \
      --featurization.pretrained.pretrain_datasets=FIVEDIRECTIONS_E3
  done
fi

# ── Table 5 (RQ3): 8-Rung Ablation Ladder ────────────────────────────────
if [[ "$ONLY" == "all" || "$ONLY" == "ablation" ]]; then
  echo "=== [Table 5] Ablation Ladder (including max_seq_len=60 vs 128 & ProvFrame-Symbolic) ==="
  for DS in "${ABLATION_4_DATASETS[@]}"; do
    run_step "abl2_clean60_${DS}" python -m pidsmaker.main spider_clean "$DS"
    run_step "abl3_flat128_${DS}" python -m pidsmaker.main spider_clean_flat128 "$DS"
    run_step "abl4_symbolic_${DS}" python -m pidsmaker.main compass "$DS" \
      --featurization.tokenization.bpe.mode=prov_frame_symbolic
    run_step "abl5_provframe_mean_${DS}" python -m pidsmaker.main compass "$DS" \
      --featurization.pretrained.spider.pooling_mode=mean \
      --featurization.pretrained.spider.sens_weight=0.0 \
      --featurization.pretrained.spider.equiv_weight=0.0
    run_step "abl6_no_sens_${DS}" python -m pidsmaker.main compass "$DS" \
      --featurization.pretrained.spider.sens_weight=0.0
    run_step "abl7_no_equiv_${DS}" python -m pidsmaker.main compass "$DS" \
      --featurization.pretrained.spider.equiv_weight=0.0
  done
fi

# ── Table 6 (RQ3): 4D Adversarial Evasion Suite ──────────────────────────
if [[ "$ONLY" == "all" || "$ONLY" == "adversarial" ]]; then
  echo "=== [Table 6] V1-a / V1-b / V2 (k=5,10,20) / V3 Evasion Suite ==="
  for DS in THEIA_E3 CARBANAKV2_EDR; do
    run_step "adv_v1a_${DS}" python -m pidsmaker.main compass "$DS" \
      --feat_inference.rename_attack.enabled=True \
      --feat_inference.rename_attack.attack_mode=v1a_rename \
      --feat_inference.rename_attack.entities=gtcache,wscript.exe \
      --feat_inference.rename_attack.top_k=5
    run_step "adv_v1b_${DS}" python -m pidsmaker.main compass "$DS" \
      --feat_inference.rename_attack.enabled=True \
      --feat_inference.rename_attack.attack_mode=v1b_sys_lotl \
      --feat_inference.rename_attack.entities=gtcache,wscript.exe
    for K in 5 10 20; do
      run_step "adv_v2_k${K}_${DS}" python -m pidsmaker.main compass "$DS" \
        --feat_inference.rename_attack.enabled=True \
        --feat_inference.rename_attack.attack_mode=v2_padding \
        --feat_inference.rename_attack.padding_flags_count="$K" \
        --feat_inference.rename_attack.entities=gtcache,wscript.exe
    done
    run_step "adv_v3_${DS}" python -m pidsmaker.main compass "$DS" \
      --feat_inference.rename_attack.enabled=True \
      --feat_inference.rename_attack.attack_mode=v3_alias_obfusc \
      --feat_inference.rename_attack.entities=gtcache,wscript.exe
  done
fi

# ── Table 8 (RQ4): Tiered De-lex CiteProv Triage ─────────────────────────
if [[ "$ONLY" == "all" || "$ONLY" == "triage" ]]; then
  echo "=== [Table 8] Tiered De-lex CiteProv Triage ==="
  for DS in THEIA_E3 CARBANAKV2_EDR optc_h501; do
    for MODE in bare xml_tag full_delex tiered_delex; do
      run_step "triage_${MODE}_${DS}" python -m pidsmaker.main compass "$DS" \
        --triage.used_method=citeprov \
        --triage.citeprov.delex_mode="$MODE"
    done
  done
fi

echo "=== COMPASS V4 Experiment Suite Completed (DRY_RUN=$DRY_RUN) ==="
