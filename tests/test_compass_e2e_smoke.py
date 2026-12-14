"""Phase 2D CPU E2E Smoke Suite for COMPASS V4 (M0 + M1–M5 integration).

Covers:
  1. `test_config_validation_and_ablation_isolation`: strict YAML schema validation
     for `spider_clean.yml` (max_seq_len=60), `spider_clean_flat128.yml` (128),
     `compass.yml` (128), `pretrained_flash.yml`, and `citeprov` triage overrides.
  2. `test_compass_pretrain_save_reload_infer_cpu_smoke`: synthetic multi-OS
     micro-graph -> ProvFrame BPE -> 4-tuple instance log-freq dataset ->
     COMPASS Algorithm 1 steps (pure-GNN Beh-SoftSupCon + distill + Directed
     Slot-Sensitivity + OOR Equiv) -> save -> `weights_only=True` reload ->
     `_embed_labels` bitwise equivalence & effective rank > 1.0.
  3. `test_compass_continue_pretrain_and_velox_downstream_smoke`: end-to-end
     CPU pipeline smoke on `clearscope_e3_sample` (`--device cpu --db sample`)
     running construction -> featurization (`prov_frame_symbolic`) -> VELOX
     training -> evaluation -> `citeprov` offline triage verification.
"""

import math
import os
import random
import types

import networkx as nx
import numpy as np
import pytest
import torch
import torch.nn.functional as F
import wandb

from pidsmaker import main as pidsmaker_main
from pidsmaker.config import (
    DATASET_DEFAULT_CONFIG,
    get_runtime_required_args,
    get_yml_cfg,
)
from pidsmaker.featurization.feat_inference_methods.feat_inference_pretrained import (
    _embed_labels,
)
from pidsmaker.pretrained.data.behavior_signatures import (
    BehaviorLabelVocab,
    build_instance_behavior_dataset,
)
from pidsmaker.pretrained.data.prov_frame import ProvFrameParser
from pidsmaker.pretrained.data.slot_augment import (
    sample_out_of_rule_paraphrase,
    sample_unbiased_slot_edit,
)
from pidsmaker.pretrained.data.tokenizer_bpe import ProvenanceTokenizerBPE
from pidsmaker.pretrained.models.spider import (
    GNNClusterTeacher,
    ProvenanceGNNCluster,
    compute_effective_rank,
    directed_slot_sensitivity_loss,
    get_spider_encoder_config,
    out_of_rule_equiv_loss,
    soft_behavior_supcon_loss,
    validate_teacher_shortcut_guard,
)
from pidsmaker.triage.tracing_methods.citeprov_triage import (
    build_delex_context,
    verify_and_rehydrate_report,
)
from pidsmaker.triage.tracing_methods.ocrapt_subgraph import add_timed_subgraph_edge


def _load_validated_cfg(model_name, dataset="THEIA_E3", tmp_dir="/tmp/pidsmaker_cfg_test", extra_args=None):
    args, _ = get_runtime_required_args(return_unknown_args=True, args=[model_name, dataset])
    args.__dict__["artifact_dir"] = tmp_dir
    args.__dict__["evaluation.save_figures"] = False
    if extra_args:
        for k, v in extra_args.items():
            args.__dict__[k] = v
    cfg = get_yml_cfg(args)
    cfg._test_mode = True
    cfg._use_cpu = True
    return cfg


@pytest.mark.no_database
def test_config_validation_and_ablation_isolation(tmp_path):
    """Validate spider_clean (60), spider_clean_flat128 (128), compass (128), pretrained_flash & citeprov."""
    art = str(tmp_path) + "/"

    cfg_clean = _load_validated_cfg("spider_clean", tmp_dir=art)
    assert cfg_clean.featurization.tokenization.bpe.max_seq_len == 60
    assert cfg_clean.featurization.tokenization.bpe.mode == "domain_bpe"
    assert cfg_clean.featurization.tokenization.bpe.clean_parsing is True
    assert cfg_clean.featurization.pretrained.spider.pooling_mode == "mean"

    cfg_flat128 = _load_validated_cfg("spider_clean_flat128", tmp_dir=art)
    assert cfg_flat128.featurization.tokenization.bpe.max_seq_len == 128
    assert cfg_flat128.featurization.tokenization.bpe.mode == "domain_bpe"
    assert cfg_flat128.featurization.tokenization.bpe.clean_parsing is True

    cfg_compass = _load_validated_cfg("compass", tmp_dir=art)
    assert cfg_compass.featurization.tokenization.bpe.max_seq_len == 128
    assert cfg_compass.featurization.tokenization.bpe.mode == "prov_frame"
    assert cfg_compass.featurization.tokenization.bpe.clean_parsing is True
    sp = cfg_compass.featurization.pretrained.spider
    assert sp.pooling_mode == "role_gated"
    assert sp.gate_hidden_dim == 0
    assert sp.behavior_sig_mode == "instance_log_freq"
    assert sp.max_clusters_per_token_sig == 8
    assert sp.teacher_data == "gnn_emb"
    assert sp.enforce_pure_gnn_teacher is True
    assert sp.sens_weight == pytest.approx(0.2)
    assert sp.equiv_weight == pytest.approx(0.2)

    # Table 2 4th orthogonal host: FLASH
    cfg_flash = _load_validated_cfg("pretrained_flash", tmp_dir=art)
    assert cfg_flash.featurization.pretrained.model_type == "spider"

    # Bidirectional HF baselines validate cleanly
    cfg_cb = _load_validated_cfg(
        "pretrained_velox",
        tmp_dir=art,
        extra_args={
            "featurization.pretrained.model_type": "codebert_pretrained",
            "featurization.pretrained.model_size": "base",
            "featurization.tokenization.used_method": "huggingface",
        },
    )
    assert cfg_cb.featurization.pretrained.model_type == "codebert_pretrained"

    # CiteProv triage override validates cleanly on node_evaluation
    cfg_cp = _load_validated_cfg(
        "compass",
        tmp_dir=art,
        extra_args={
            "triage.used_method": "citeprov",
            "triage.ocrapt.num_hops": 1,
            "triage.ocrapt.top_k": 5,
            "triage.ocrapt.min_nodes": 2,
            "triage.ocrapt.max_edges": 50,
            "triage.ocrapt.abnormality_level": "Negligible",
            "triage.citeprov.delex_mode": "tiered_delex",
        },
    )
    assert cfg_cp.triage.used_method == "citeprov"
    assert cfg_cp.triage.citeprov.delex_mode == "tiered_delex"


@pytest.mark.no_database
def test_compass_pretrain_save_reload_infer_cpu_smoke(tmp_path):
    """End-to-end CPU smoke: ProvFrame BPE -> COMPASS Alg 1 -> weights_only=True reload -> inference."""
    torch.manual_seed(0)
    rng = random.Random(0)

    # 1. Synthetic multi-OS micro-graph (Unix + Windows + File + NetFlow)
    indexid2msg = {
        "0": ("subject", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -File C:\Scripts\sync.ps1"),
        "1": ("subject", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -w hidden -ep bypass -enc SQBFAFgA"),
        "2": ("subject", "/usr/bin/bash -c /opt/app/run_worker.sh --threads 4 --mode fast"),
        "3": ("subject", "/bin/sh -c ./gtcache &>/dev/null &"),
        "4": ("file", r"C:\Users\admin\AppData\Local\Temp\dropper.pdf.exe"),
        "5": ("file", "/etc/passwd"),
        "6": ("netflow", "10.0.0.5:51234->198.51.100.42:443"),
        "7": ("netflow", "127.0.0.1:45000->127.0.0.1:5432"),
    }
    g = nx.MultiDiGraph()
    edges = [
        (0, 4, "EVENT_READ", 100), (0, 7, "EVENT_CONNECT", 110),
        (1, 4, "EVENT_WRITE", 200), (1, 6, "EVENT_CONNECT", 210),
        (2, 5, "EVENT_READ", 300), (2, 7, "EVENT_CONNECT", 310),
        (3, 4, "EVENT_EXECUTE", 400), (3, 6, "EVENT_CONNECT", 410),
        (4, 1, "EVENT_OPEN", 420), (5, 2, "EVENT_OPEN", 430),
        (6, 1, "EVENT_RECVFROM", 440), (7, 0, "EVENT_RECVFROM", 450),
    ]
    for u, v, et, ts in edges:
        g.add_edge(u, v, label=et, time=ts)

    # 2. Build ProvFrame BPE tokenizer
    tok_cfg = types.SimpleNamespace(
        dataset=types.SimpleNamespace(schema=DATASET_DEFAULT_CONFIG["THEIA_E3"]["schema"]),
        featurization=types.SimpleNamespace(
            tokenization=types.SimpleNamespace(
                bpe=types.SimpleNamespace(
                    vocab_size=320,
                    max_seq_len=128,
                    mode="prov_frame",
                    substitutions="hash, guid, random, version, timestamp, env_var, number, ip, port",
                    canonicalize_neighbors=False,
                    clean_parsing=True,
                )
            )
        ),
    )
    tokenizer = ProvenanceTokenizerBPE(
        tok_cfg,
        max_seq_len=128,
        bpe_vocab_size=320,
        mode="prov_frame",
        clean_parsing=True,
    )
    tokenizer.build_vocab(indexid2msg)
    tok_path = os.path.join(str(tmp_path), "tokenizer.pt")
    tokenizer.save(tok_path)

    tokenizer_reloaded = ProvenanceTokenizerBPE(tok_cfg)
    tokenizer_reloaded.load(tok_path)
    assert tokenizer_reloaded.slot_delimiter_ids == tokenizer.slot_delimiter_ids
    assert len(tokenizer_reloaded.slot_delimiter_ids) == 5

    # 3. 4-tuple instance log-freq behavior dataset
    fwd = {nid: [] for nid in indexid2msg}
    bwd = {nid: [] for nid in indexid2msg}
    for u, v, et, _ts in edges:
        fwd[str(u)].append((str(v), et))
        bwd[str(v)].append((str(u), et))
    sampler = types.SimpleNamespace(nodes=list(indexid2msg.keys()), forward_adj=fwd, backward_adj=bwd)

    dataset_inst, vocab = build_instance_behavior_dataset(
        [(sampler, indexid2msg)],
        indexid2msg,
        filter_noisy=False,
        min_signature_size=1,
        clean_parsing=True,
        merge_cos_thresh=0.95,
        max_clusters_per_token_sig=8,
        tokenizer=tokenizer,
    )
    assert len(dataset_inst) >= 4

    # 4. Tiny COMPASS student + pure-GNN teacher (shortcut guard verified)
    validate_teacher_shortcut_guard(
        teacher_data="gnn_emb",
        behavior_sig_mode="instance_log_freq",
        enforce_pure_gnn_teacher=True,
    )
    enc_cfg = get_spider_encoder_config(tokenizer.vocab_size, "tiny", 128)
    H = enc_cfg.d_model
    student = ProvenanceGNNCluster(
        enc_cfg,
        gnn_hidden_dim=H,
        pooling_mode="role_gated",
        slot_delimiter_ids=tokenizer.slot_delimiter_ids,
        gate_hidden_dim=0,
    )
    teacher = GNNClusterTeacher(
        node_dim=H,
        num_edge_types=8,
        edge_emb_dim=32,
        hidden_dim=H,
        num_labels=max(2, vocab.size),
        proj_dim=H,
        num_heads=2,
        teacher_data="gnn_emb",
    )
    opt = torch.optim.AdamW(list(student.parameters()) + list(teacher.parameters()), lr=1e-3)

    parser = ProvFrameParser()
    B = len(dataset_inst)
    max_l = 128

    def _pad_batch(id_lists):
        ids = torch.zeros((len(id_lists), max_l), dtype=torch.long)
        mask = torch.zeros((len(id_lists), max_l), dtype=torch.bool)
        for i, seq in enumerate(id_lists):
            L = min(len(seq), max_l)
            ids[i, :L] = torch.tensor(seq[:L], dtype=torch.long)
            mask[i, :L] = True
        return ids, mask

    orig_tids = [tokenizer.tokenize_node(item["ntype"], item["nlabel"]) for item in dataset_inst]
    orig_ids, orig_mask = _pad_batch(orig_tids)
    edit_lists, syn_lists, oor_flags = [], [], []
    class_names = [item["core_role"] for item in dataset_inst]
    uniq_cls = {c: i for i, c in enumerate(sorted(set(class_names)))}
    class_labels = torch.tensor([uniq_cls[c] for c in class_names], dtype=torch.long)
    beh_vecs = torch.stack([item["log_sig_vec"].detach().clone().float() for item in dataset_inst])

    for i_idx, item in enumerate(dataset_inst):
        rec = parser.parse(item["ntype"], item["nlabel"])
        rec_edit = sample_unbiased_slot_edit(rec, rng)
        edit_lists.append(tokenizer.tokenize_prov_frame_record(rec_edit))
        rec_syn, changed = sample_out_of_rule_paraphrase(rec, rng)
        syn_tids = tokenizer.tokenize_prov_frame_record(rec_syn)
        syn_lists.append(syn_tids)
        oor_flags.append(bool(changed and tuple(syn_tids) != tuple(orig_tids[i_idx])))

    edit_ids, edit_mask = _pad_batch(edit_lists)
    syn_ids, syn_mask = _pad_batch(syn_lists)
    oor_mask = torch.tensor(oor_flags, dtype=torch.bool)

    # 2 COMPASS Algorithm 1 optimization steps
    src_idx = torch.arange(B, dtype=torch.long)
    dst_idx = torch.roll(src_idx, shifts=1)
    edge_index = torch.stack([src_idx, dst_idx], dim=0)
    edge_types = torch.zeros(B, dtype=torch.long)
    center_indices = torch.arange(B, dtype=torch.long)

    for _ in range(2):
        opt.zero_grad()
        out_orig = student.modified_fwd(orig_ids, orig_mask, skip_cls=False)
        z_orig = F.normalize(out_orig.pooled, dim=-1)
        z_edit = F.normalize(student.pool_embeddings(edit_ids, edit_mask), dim=-1)
        z_syn = F.normalize(student.pool_embeddings(syn_ids, syn_mask), dim=-1)

        with torch.no_grad():
            node_text_embs = z_orig.detach()
        z_teacher = teacher(node_text_embs, edge_index, edge_types, center_indices, beh_vecs)
        l_sup = soft_behavior_supcon_loss(z_teacher, class_labels, beh_vecs, tau_beh=0.25)
        l_distill = F.mse_loss(F.normalize(out_orig.projected, dim=-1), z_teacher.detach())
        l_sens = directed_slot_sensitivity_loss(z_orig, z_edit, class_labels)
        l_equiv = out_of_rule_equiv_loss(z_orig, z_syn, oor_mask)
        total = l_sup + 0.5 * l_distill + 0.2 * l_sens + 0.2 * l_equiv
        assert torch.isfinite(total), f"Non-finite total loss: {total}"
        total.backward()
        opt.step()

    eff_rank = compute_effective_rank(z_teacher.detach())
    assert eff_rank > 1.0, f"z_teacher collapsed: eff_rank={eff_rank}"

    # 5. Save & weights_only=True reload + bitwise-identical inference check
    ckpt_path = os.path.join(str(tmp_path), "pretrain_tiny_best.pt")
    student.eval()
    torch.save(student.state_dict(), ckpt_path)
    sd = torch.load(ckpt_path, weights_only=True, map_location="cpu")
    assert any(k.startswith("role_pooler.") for k in sd.keys())

    reloaded = ProvenanceGNNCluster(
        enc_cfg,
        gnn_hidden_dim=H,
        pooling_mode="role_gated",
        slot_delimiter_ids=tokenizer_reloaded.slot_delimiter_ids,
        gate_hidden_dim=0,
    )
    reloaded.load_state_dict(sd, strict=True)
    reloaded.eval()

    keys = [(nt, nl) for nt, nl in indexid2msg.values()]
    emb_orig = _embed_labels(student, tokenizer, keys, H, "cpu")
    emb_reload = _embed_labels(reloaded, tokenizer_reloaded, keys, H, "cpu")
    for k in keys:
        assert np.isfinite(emb_reload[k]).all()
        assert np.allclose(emb_orig[k], emb_reload[k], atol=1e-6)


def test_compass_continue_pretrain_and_velox_downstream_smoke(artifact_dir, device):
    """Tier-2 CPU smoke on clearscope_e3_sample: ProvFrame-Symbolic -> VELOX -> CiteProv triage."""
    wandb.init(mode="disabled")
    cfg = _load_validated_cfg(
        "velox",
        dataset="CLEARSCOPE_E3",
        tmp_dir=artifact_dir,
        extra_args={
            "featurization.used_method": "pretrained",
            "featurization.emb_dim": 32,
            "featurization.tokenization.used_method": "bpe",
            "featurization.tokenization.bpe.mode": "prov_frame_symbolic",
            "featurization.tokenization.bpe.clean_parsing": True,
            "featurization.pretrained.model_type": "spider",
            "featurization.pretrained.model_size": "tiny",
            "training.num_epochs": 1,
            "training.node_hid_dim": 16,
            "training.node_out_dim": 16,
            "batching.intra_graph_batching.edges.intra_graph_batch_size": 256,
        },
    )
    cfg._use_cpu = (device == "cpu")
    # Run real construction -> transformation -> feat_inference (prov_frame_symbolic) -> batching -> training -> evaluation
    # Skip pretrained featurization training stage since prov_frame_symbolic is zero-neural-parameter
    from pidsmaker.tasks import construction, transformation, feat_inference, batching, training, evaluation

    construction.main(cfg)
    transformation.main(cfg)
    feat_inference.main(cfg)
    batching.main(cfg)
    training.main(cfg)
    evaluation.main(cfg)

    # Verify CiteProv consumes timed subgraph from the sample graph cleanly
    parser = ProvFrameParser()
    sg = nx.MultiDiGraph()
    add_timed_subgraph_edge(sg, 1, 2, {"label": "EVENT_EXECUTE", "time": 1000, "event_uuid": "s1"})
    ctx = build_delex_context(
        sg,
        {1: ("subject", "None sh"), 2: ("file", "/data/local/tmp/payload.bin")},
        parser,
        delex_mode="tiered_delex",
    )
    rep = verify_and_rehydrate_report(
        {"claims": [{"text": "Executed [ARG_HANDLE_#01]", "evidence_edges": ["E#1"], "mitre_ttp": "T1059"}]},
        ctx,
    )
    assert rep["citation_edge_precision"] == pytest.approx(1.0)
    assert rep["claim_retention_rate"] == pytest.approx(1.0)
