#!/usr/bin/env bash
# Step 0 GPU Timing Pilot for COMPASS V4 (ACL Research Plan V4 Section 5.3).
# Runs 1-seed calibration on 1 Unix (THEIA_E3) + 1 Windows (optc_h501) across
# all 4 orthogonal PIDS paradigms (VELOX, ORTHRUS, FLASH, MAGIC) and records
# wall-clock timing + unique-label inflation stats before launching the full suite.
#
# Usage:
#   bash scripts/experiments/run_compass_v4_step0_pilot.sh --dry-run
#   bash scripts/experiments/run_compass_v4_step0_pilot.sh [--gpu 0] [--outdir results/compass_v4_pilot]
set -euo pipefail

DRY_RUN=0
GPU_ID="0"
OUTDIR="results/compass_v4_pilot"
SEED=42

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --gpu) GPU_ID="$2"; shift 2 ;;
    --outdir) OUTDIR="$2"; shift 2 ;;
    --seed) SEED="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$OUTDIR"
TIMING_CSV="$OUTDIR/step0_timing.csv"
if [[ "$DRY_RUN" -eq 0 && ! -f "$TIMING_CSV" ]]; then
  echo "stage,config,dataset,seed,seconds" > "$TIMING_CSV"
fi

run_cmd() {
  local stage="$1"
  local cfg="$2"
  local ds="$3"
  shift 3
  local cmd=("$@")
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN][$stage] CUDA_VISIBLE_DEVICES=$GPU_ID ${cmd[*]}"
    return 0
  fi
  local t0 t1 dt
  t0=$(date +%s)
  CUDA_VISIBLE_DEVICES="$GPU_ID" "${cmd[@]}"
  t1=$(date +%s)
  dt=$((t1 - t0))
  echo "$stage,$cfg,$ds,$SEED,$dt" >> "$TIMING_CSV"
  echo "[DONE][$stage] $cfg on $ds in ${dt}s"
}

echo "=== COMPASS V4 Step 0 GPU Timing Pilot (DRY_RUN=$DRY_RUN, GPU=$GPU_ID) ==="

# 1. Pretrain + VELOX calibrate SPIDER-Clean (max_seq_len=60) & COMPASS (ProvFrame, max_seq_len=128)
#    Disjoint cross-OS pool: PROVENANCE_BENIGN,TRACE_E3,FIVEDIRECTIONS_E3 (~11.7 GB)
run_cmd "pretrain_plus_velox" "spider_clean" "THEIA_E3" \
  python -m pidsmaker.main spider_clean THEIA_E3 \
    --featurization.seed="$SEED"

run_cmd "pretrain_plus_velox" "compass" "THEIA_E3" \
  python -m pidsmaker.main compass THEIA_E3 \
    --featurization.seed="$SEED"

# 2. 1-seed downstream calibration on THEIA_E3 (Unix) + optc_h501 (Windows)
#    across all 4 orthogonal PIDS paradigms: VELOX, ORTHRUS, FLASH, MAGIC
for DS in THEIA_E3 optc_h501; do
  # VELOX (graph-free linear+MLP)
  run_cmd "downstream_velox" "compass" "$DS" \
    python -m pidsmaker.main compass "$DS" \
      --featurization.seed="$SEED"

  # ORTHRUS (memoryless TGN)
  run_cmd "downstream_orthrus" "pretrained_orthrus+compass" "$DS" \
    python -m pidsmaker.main pretrained_orthrus "$DS" \
      --featurization.seed="$SEED" \
      --featurization.tokenization.bpe.mode=prov_frame \
      --featurization.tokenization.bpe.max_seq_len=128 \
      --featurization.tokenization.bpe.clean_parsing=True \
      --featurization.pretrained.pretrain_datasets=PROVENANCE_BENIGN,TRACE_E3,FIVEDIRECTIONS_E3 \
      --featurization.pretrained.spider.pooling_mode=role_gated \
      --featurization.pretrained.spider.behavior_sig_mode=instance_log_freq \
      --featurization.pretrained.spider.teacher_data=gnn_emb \
      --featurization.pretrained.spider.enforce_pure_gnn_teacher=True \
      --featurization.pretrained.spider.sens_weight=0.2 \
      --featurization.pretrained.spider.equiv_weight=0.2

  # FLASH (node-level GraphSAGE — direct SPIDER NeurIPS'26 Table 2 anchor)
  run_cmd "downstream_flash" "pretrained_flash+compass" "$DS" \
    python -m pidsmaker.main pretrained_flash "$DS" \
      --featurization.seed="$SEED" \
      --featurization.tokenization.bpe.mode=prov_frame \
      --featurization.tokenization.bpe.max_seq_len=128 \
      --featurization.tokenization.bpe.clean_parsing=True \
      --featurization.pretrained.pretrain_datasets=PROVENANCE_BENIGN,TRACE_E3,FIVEDIRECTIONS_E3 \
      --featurization.pretrained.spider.pooling_mode=role_gated \
      --featurization.pretrained.spider.behavior_sig_mode=instance_log_freq \
      --featurization.pretrained.spider.teacher_data=gnn_emb \
      --featurization.pretrained.spider.enforce_pure_gnn_teacher=True \
      --featurization.pretrained.spider.sens_weight=0.2 \
      --featurization.pretrained.spider.equiv_weight=0.2

  # MAGIC (masked graph autoencoder)
  run_cmd "downstream_magic" "pretrained_magic+compass" "$DS" \
    python -m pidsmaker.main pretrained_magic "$DS" \
      --featurization.seed="$SEED" \
      --featurization.tokenization.bpe.mode=prov_frame \
      --featurization.tokenization.bpe.max_seq_len=128 \
      --featurization.tokenization.bpe.clean_parsing=True \
      --featurization.pretrained.pretrain_datasets=PROVENANCE_BENIGN,TRACE_E3,FIVEDIRECTIONS_E3 \
      --featurization.pretrained.spider.pooling_mode=role_gated \
      --featurization.pretrained.spider.behavior_sig_mode=instance_log_freq \
      --featurization.pretrained.spider.teacher_data=gnn_emb \
      --featurization.pretrained.spider.enforce_pure_gnn_teacher=True \
      --featurization.pretrained.spider.sens_weight=0.2 \
      --featurization.pretrained.spider.equiv_weight=0.2
done

echo "=== Step 0 Pilot Completed (timing log: $TIMING_CSV) ==="
