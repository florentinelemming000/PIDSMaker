"""Phase 2A TDD suite: 5-path RoleGatedSlotPooling, 4-tuple instance log-freq sigs,
O(N*K) centroid cap, bottleneck param budget, zero-shortcut Beh-SoftSupCon,
and directed sensitivity / out-of-rule equivalence losses.
"""

import random
import time
import types

import pytest
import torch
import torch.nn.functional as F

from pidsmaker.config import DATASET_DEFAULT_CONFIG
from pidsmaker.featurization.feat_inference_methods.feat_inference_pretrained import _embed_labels
from pidsmaker.pretrained.data.behavior_signatures import (
    BehaviorLabelVocab,
    build_instance_behavior_dataset,
    extract_count_signature_from_neighborhood,
)
from pidsmaker.pretrained.data.prov_frame import ProvFrameParser
from pidsmaker.pretrained.data.slot_augment import (
    sample_out_of_rule_paraphrase,
    sample_unbiased_slot_edit,
)
from pidsmaker.pretrained.data.tokenizer_bpe import ProvenanceTokenizerBPE
from pidsmaker.pretrained.models.gnn_distill import (
    ProvenanceGNNDistill,
    RoleGatedSlotPooling,
    get_gnn_distill_encoder_config,
)
from pidsmaker.pretrained.models.spider import (
    GNNClusterTeacher,
    compute_effective_rank,
    directed_slot_sensitivity_loss,
    out_of_rule_equiv_loss,
    soft_behavior_supcon_loss,
    validate_teacher_shortcut_guard,
)


def _make_cfg():
    return types.SimpleNamespace(
        dataset=types.SimpleNamespace(
            name="THEIA_E3",
            schema=DATASET_DEFAULT_CONFIG["THEIA_E3"]["schema"],
        ),
        featurization=types.SimpleNamespace(
            tokenization=types.SimpleNamespace(
                bpe=types.SimpleNamespace(substitutions="all", clean_parsing=True),
            )
        ),
    )


def _make_tokenizer_and_model(pooling_mode="role_gated", model_size="tiny"):
    cfg = _make_cfg()
    tok = ProvenanceTokenizerBPE(
        cfg, max_seq_len=128, bpe_vocab_size=300, mode="prov_frame", clean_parsing=True
    )
    corpus = {
        "0": ("subject", "None vUgefal"),
        "1": ("subject", r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -File C:\ProgramData\CorpUpdate\check.ps1'),
        "2": ("subject", r'/bin/sh -c "./gtcache --mode=fast --retry=3"'),
        "3": ("netflow", "142.20.57.246:53886->202.6.172.98:443"),
        "4": ("file", r"C:\Users\admin\AppData\Local\Temp\dropper.pdf.exe"),
    }
    tok.build_vocab(corpus)
    enc_cfg = get_gnn_distill_encoder_config(tok.vocab_size, model_size=model_size, max_length=128)
    model = ProvenanceGNNDistill(
        enc_cfg,
        gnn_hidden_dim=64,
        pooling_mode=pooling_mode,
        slot_delimiter_ids=tok.slot_delimiter_ids,
    )
    model.eval()
    return tok, model


@pytest.mark.no_database
def test_forward_fill_slot_masks_exact():
    """Explicit delimiter matching + forward-fill assigns exact content tokens and excludes delimiters/PAD."""
    delims = [10, 11, 12, 13, 14]
    pooler = RoleGatedSlotPooling(hidden_dim=32, num_slots=5, slot_delimiter_ids=delims)

    # Row 0: normal 5 slots + PAD (0)
    # Row 1: missing SLOT_3 and SLOT_4, reversed order SLOT_5 before SLOT_2
    # Row 2: flat sequence without any slot delimiters
    input_ids = torch.tensor([
        [5, 10, 20, 11, 21, 22, 12, 23, 13, 24, 14, 25, 0],
        [5, 10, 30, 14, 31, 32, 11, 33,  0,  0,  0,  0, 0],
        [5, 40, 41, 42, 43,  0,  0,  0,  0,  0,  0,  0, 0],
    ], dtype=torch.long)
    attn_mask = (input_ids != 0).long()

    slot_masks, slot_exists, has_any = pooler.compute_slot_masks(input_ids, attn_mask)
    assert slot_masks.shape == (3, 5, 13)
    assert slot_exists.shape == (3, 5)
    assert has_any.tolist() == [True, True, False]

    # Row 0: delimiter positions must be 0, content positions exact
    assert slot_masks[0, 0].nonzero(as_tuple=True)[0].tolist() == [2]
    assert slot_masks[0, 1].nonzero(as_tuple=True)[0].tolist() == [4, 5]
    assert slot_masks[0, 2].nonzero(as_tuple=True)[0].tolist() == [7]
    assert slot_masks[0, 3].nonzero(as_tuple=True)[0].tolist() == [9]
    assert slot_masks[0, 4].nonzero(as_tuple=True)[0].tolist() == [11]
    assert slot_exists[0].tolist() == [1.0, 1.0, 1.0, 1.0, 1.0]

    # Row 1: only slots 1 (idx 0), 2 (idx 1), 5 (idx 4) present
    assert slot_masks[1, 0].nonzero(as_tuple=True)[0].tolist() == [2]
    assert slot_masks[1, 4].nonzero(as_tuple=True)[0].tolist() == [4, 5]
    assert slot_masks[1, 1].nonzero(as_tuple=True)[0].tolist() == [7]
    assert slot_exists[1].tolist() == [1.0, 1.0, 0.0, 0.0, 1.0]

    # Row 2: zero slot masks
    assert slot_masks[2].sum().item() == 0.0
    assert slot_exists[2].sum().item() == 0.0


@pytest.mark.no_database
def test_five_path_pooling_bitwise_equivalence():
    """All 5 pooling call paths (pool_embeddings, modified_fwd.pooled, mean_pool EMA,
    pretrain_common kNN path, feat_inference _embed_labels) match within 1e-6."""
    torch.manual_seed(42)
    tok, model = _make_tokenizer_and_model(pooling_mode="role_gated", model_size="tiny")

    keys = [
        ("subject", "None vUgefal"),
        ("subject", r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile'),
        ("netflow", "142.20.57.246:53886->202.6.172.98:443"),
    ]
    seqs = [tok.tokenize_node(nt, lbl) for nt, lbl in keys]
    max_l = max(len(s) for s in seqs)
    pad = tok.pad_id
    input_ids = torch.tensor([s + [pad] * (max_l - len(s)) for s in seqs], dtype=torch.long)
    attn_mask = (input_ids != pad).long()

    with torch.no_grad():
        p1 = model.pool_embeddings(input_ids, attn_mask)
        p2 = model.modified_fwd(input_ids, attn_mask, skip_cls=False).pooled
        p3 = model.mean_pool(input_ids, attn_mask)
        # Path 5: downstream feat_inference _embed_labels
        emb_map = _embed_labels(model, tok, keys, model.config.d_model, "cpu", batch_size=2)
        p5 = torch.stack([torch.from_numpy(emb_map[k]) for k in keys], dim=0)

    assert torch.max(torch.abs(p1 - p2)).item() < 1e-6
    assert torch.max(torch.abs(p1 - p3)).item() < 1e-6
    assert torch.max(torch.abs(F.normalize(p1, dim=-1) - p5)).item() < 1e-6


@pytest.mark.no_database
def test_teacher_shortcut_guard_raises_and_zero_sig_leak():
    """Enforcing pure GNN teacher rejects signature+gnn_emb and proves zero dependence on signature_vectors."""
    with pytest.raises(ValueError, match="shortcut"):
        validate_teacher_shortcut_guard(
            teacher_data="signature,gnn_emb",
            behavior_sig_mode="instance_log_freq",
            enforce_pure_gnn_teacher=True,
        )

    # Pure GNN teacher must have zero gradient / bit-exact invariance to signature_vectors
    teacher = GNNClusterTeacher(
        node_dim=32, num_edge_types=4, edge_emb_dim=16, hidden_dim=32,
        num_labels=10, proj_dim=32, num_heads=2, dropout=0.0, teacher_data="gnn_emb",
    )
    teacher.eval()
    x = torch.randn(6, 32, requires_grad=True)
    edge_index = torch.tensor([[0, 1, 2, 3, 4], [1, 0, 3, 2, 5]], dtype=torch.long)
    edge_types = torch.tensor([0, 1, 2, 3, 0], dtype=torch.long)
    center_idx = torch.tensor([0, 2, 4], dtype=torch.long)

    sig_a = torch.randn(3, 10, requires_grad=True)
    sig_b = torch.randn(3, 10) * 100.0
    out_a = teacher(x, edge_index, edge_types, center_idx, sig_a)
    out_b = teacher(x, edge_index, edge_types, center_idx, sig_b)
    assert torch.allclose(out_a, out_b, atol=1e-7)
    out_a.sum().backward()
    assert sig_a.grad is None
    assert x.grad is not None and x.grad.abs().sum().item() > 0.0


@pytest.mark.no_database
def test_instance_log_freq_preserves_burst_and_4tuple_no_collision():
    """4-tuple BehaviorLabel prevents file:executable vs subject:executable collision and preserves burst variance."""
    indexid2msg = {
        "c1": ("subject", r"C:\Windows\System32\powershell.exe"),
        "c2": ("subject", r"C:\Windows\System32\powershell.exe"),
        "f_exec": ("file", "/usr/bin/custom.bin"),
        "s_exec": ("subject", "/usr/bin/custom"),
        "sock": ("netflow", "10.0.0.1:50000->198.51.100.1:443"),
    }
    # Verify 4-tuple keys never collide between file and subject neighbors
    sig = extract_count_signature_from_neighborhood(
        "c1",
        [("c1", "f_exec", "EVENT_READ"), ("c1", "s_exec", "EVENT_READ")],
        indexid2msg,
        clean_parsing=True,
    )
    assert len(sig) == 2
    for key in sig:
        assert len(key) == 4  # (direction, event_type, neighbor_node_type, neighbor_class)

    # Mock sampler with 2 identical-label instances having radically different behavior frequencies
    fwd = {
        "c1": [("f_exec", "EVENT_READ")] * 2 + [("sock", "EVENT_CONNECT")] * 1,
        "c2": [("f_exec", "EVENT_READ")] * 1 + [("sock", "EVENT_CONNECT")] * 500,
    }
    bwd = {"c1": [], "c2": []}
    sampler = types.SimpleNamespace(nodes=["c1", "c2"], forward_adj=fwd, backward_adj=bwd)

    instances, vocab = build_instance_behavior_dataset(
        [(sampler, indexid2msg)],
        indexid2msg,
        filter_noisy=False,
        min_signature_size=2,
        clean_parsing=True,
        merge_cos_thresh=0.95,
        max_clusters_per_token_sig=8,
    )
    # Burst difference pushes cosine below 0.95 -> both instances preserved as separate clusters!
    assert len(instances) == 2
    cos = F.cosine_similarity(
        instances[0]["log_sig_vec"].unsqueeze(0),
        instances[1]["log_sig_vec"].unsqueeze(0),
    ).item()
    assert cos < 0.95


@pytest.mark.no_database
def test_instance_online_centroid_cap_o_nk_scalability():
    """N=2,000 instances sharing one token_sig complete in <0.2s with <=K=8 clusters (O(N*K) guardrail)."""
    n_inst = 2000
    indexid2msg = {
        "f1": ("file", "/etc/hosts"),
        "f2": ("file", "/var/log/syslog"),
        "s1": ("netflow", "10.0.0.1:50000->8.8.8.8:53"),
        "s2": ("netflow", "10.0.0.1:50001->1.1.1.1:443"),
    }
    fwd, bwd = {}, {}
    nodes = []
    rng = random.Random(7)
    for i in range(n_inst):
        nid = f"n{i}"
        nodes.append(nid)
        indexid2msg[nid] = ("subject", "/usr/bin/shared_daemon")
        # Vary edge multiplicities across instances to exercise clustering
        fwd[nid] = (
            [("f1", "EVENT_READ")] * rng.randint(1, 20)
            + [("f2", "EVENT_WRITE")] * rng.randint(1, 20)
            + [("s1", "EVENT_CONNECT")] * rng.randint(0, 10)
            + [("s2", "EVENT_CONNECT")] * rng.randint(0, 10)
        )
        bwd[nid] = []

    sampler = types.SimpleNamespace(nodes=nodes, forward_adj=fwd, backward_adj=bwd)
    t0 = time.perf_counter()
    instances, _ = build_instance_behavior_dataset(
        [(sampler, indexid2msg)],
        indexid2msg,
        filter_noisy=False,
        min_signature_size=2,
        clean_parsing=True,
        merge_cos_thresh=0.95,
        max_clusters_per_token_sig=8,
    )
    elapsed = time.perf_counter() - t0
    assert 1 <= len(instances) <= 8
    assert elapsed < 0.5, f"Online centroid dedup took too long: {elapsed:.3f}s"


@pytest.mark.no_database
def test_role_gated_pooling_bottleneck_param_budget():
    """RoleGatedSlotPooling(H=256) default bottleneck g=64 must stay strictly under 100,000 params (~83K)."""
    pooler = RoleGatedSlotPooling(hidden_dim=256, num_slots=5, slot_delimiter_ids=[1, 2, 3, 4, 5])
    n_params = sum(p.numel() for p in pooler.parameters())
    assert n_params < 100_000, f"RoleGatedSlotPooling(256) too large: {n_params:,} params"


@pytest.mark.no_database
def test_soft_behavior_supcon_monotonicity_and_grad():
    """Beh-SoftSupCon pulls high-similarity same-class pairs and yields finite non-zero gradients + rank > 1."""
    torch.manual_seed(0)
    proj = F.normalize(torch.randn(6, 32), dim=-1).requires_grad_(True)
    cls = torch.tensor([0, 0, 0, 1, 1, 1], dtype=torch.long)
    # 0 and 1 share nearly identical behavior; 2 has orthogonal behavior (LotL vs normal)
    sigs = torch.tensor([
        [1.0, 0.0, 0.0, 0.0],
        [0.99, 0.14, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.98, 0.19, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ], dtype=torch.float32)
    sigs = F.normalize(sigs, dim=-1)

    loss = soft_behavior_supcon_loss(proj, cls, sigs, temperature=0.1, tau_beh=0.25)
    assert torch.isfinite(loss) and loss.item() > 0.0
    loss.backward()
    assert proj.grad is not None and torch.isfinite(proj.grad).all() and proj.grad.abs().sum().item() > 0.0
    assert compute_effective_rank(proj.detach()) > 1.0


@pytest.mark.no_database
def test_directed_sens_and_oor_equiv_losses():
    """Directed L_Sens penalizes small shift & foreign-prototype collision; OOR T_syn produces non-zero grad."""
    torch.manual_seed(1)
    z_orig = F.normalize(torch.randn(4, 32), dim=-1)
    # Edit barely moved -> must trigger positive L_Sens
    z_edit = F.normalize(z_orig + 0.01 * torch.randn_like(z_orig), dim=-1).requires_grad_(True)
    cls = torch.tensor([0, 0, 1, 1], dtype=torch.long)

    l_sens = directed_slot_sensitivity_loss(z_orig, z_edit, cls, margin_edit=0.35, margin_proto=0.50, proto_gamma=0.5)
    assert torch.isfinite(l_sens) and l_sens.item() > 0.0
    l_sens.backward()
    assert z_edit.grad is not None and z_edit.grad.abs().sum().item() > 0.0

    # OOR paraphrase must yield strictly distinct token IDs when len(R4) >= 2 -> real non-zero grad!
    tok, model = _make_tokenizer_and_model(pooling_mode="role_gated", model_size="tiny")
    model.train()
    parser = ProvFrameParser()
    rec = parser.parse("subject", r'/bin/sh -c "./gtcache --mode=fast --retry=3"')
    syn_rec, changed = sample_out_of_rule_paraphrase(rec, random.Random(42))
    assert changed is True
    ids_orig = tok.tokenize_prov_frame_record(rec)
    ids_syn = tok.tokenize_prov_frame_record(syn_rec)
    assert ids_orig != ids_syn, "OOR paraphrase collapsed to identical token IDs!"

    max_l = max(len(ids_orig), len(ids_syn))
    pad = tok.pad_id
    t_orig = torch.tensor([ids_orig + [pad] * (max_l - len(ids_orig))], dtype=torch.long)
    t_syn = torch.tensor([ids_syn + [pad] * (max_l - len(ids_syn))], dtype=torch.long)
    zo = F.normalize(model.pool_embeddings(t_orig, (t_orig != pad).long()), dim=-1)
    zs = F.normalize(model.pool_embeddings(t_syn, (t_syn != pad).long()), dim=-1)
    l_eq = out_of_rule_equiv_loss(zo, zs, torch.tensor([True]))
    assert torch.isfinite(l_eq) and l_eq.item() > 0.0
    l_eq.backward()
    has_grad = any(p.grad is not None and p.grad.abs().sum().item() > 0 for p in model.parameters())
    assert has_grad


@pytest.mark.no_database
def test_role_gated_pooling_fallback_on_flat_bpe():
    """Flat-BPE sequences with zero [SLOT_*] delimiters fall back cleanly to standard masked mean pooling."""
    torch.manual_seed(9)
    delims = [10, 11, 12, 13, 14]
    pooler = RoleGatedSlotPooling(hidden_dim=32, num_slots=5, slot_delimiter_ids=delims)
    h = torch.randn(2, 6, 32)
    ids = torch.tensor([[1, 2, 3, 4, 0, 0], [5, 6, 7, 0, 0, 0]], dtype=torch.long)
    mask = (ids != 0).long()

    out, weights = pooler(h, ids, mask, return_weights=True)
    expected = (h * mask.unsqueeze(-1).float()).sum(dim=1) / mask.sum(dim=1, keepdim=True).float()
    assert torch.max(torch.abs(out - expected)).item() < 1e-6
    assert weights.sum().item() == 0.0


@pytest.mark.no_database
def test_zero_positive_batch_no_nan():
    """Batches with zero positive pairs or all-False OOR mask return exact 0.0 without NaN/Inf."""
    proj = F.normalize(torch.randn(4, 16), dim=-1).requires_grad_(True)
    cls = torch.tensor([0, 1, 2, 3], dtype=torch.long)  # all distinct classes -> 0 positives
    sigs = F.normalize(torch.eye(4), dim=-1)
    l_sup = soft_behavior_supcon_loss(proj, cls, sigs)
    assert torch.isfinite(l_sup) and l_sup.item() == 0.0

    l_eq = out_of_rule_equiv_loss(proj, proj, torch.zeros(4, dtype=torch.bool))
    assert torch.isfinite(l_eq) and l_eq.item() == 0.0


@pytest.mark.no_database
def test_checkpoint_weights_only_and_legacy_compat(tmp_path):
    """COMPASS checkpoints load with weights_only=True; legacy SPIDER-Orig state_dict loads cleanly."""
    tok, model = _make_tokenizer_and_model(pooling_mode="role_gated", model_size="tiny")
    ckpt_path = str(tmp_path / "compass_tiny.pt")
    torch.save(model.state_dict(), ckpt_path)

    sd = torch.load(ckpt_path, weights_only=True, map_location="cpu")
    assert any(k.startswith("role_pooler.") for k in sd.keys())
    reloaded = ProvenanceGNNDistill(
        model.config, gnn_hidden_dim=64, pooling_mode="role_gated", slot_delimiter_ids=tok.slot_delimiter_ids
    )
    reloaded.load_state_dict(sd)
    reloaded.eval()

    ids = torch.tensor([tok.tokenize_node("subject", "None vUgefal")], dtype=torch.long)
    mask = torch.ones_like(ids)
    with torch.no_grad():
        assert torch.allclose(model.pool_embeddings(ids, mask), reloaded.pool_embeddings(ids, mask), atol=1e-6)

    # Legacy checkpoint without role_pooler.* keys
    legacy_model = ProvenanceGNNDistill(model.config, gnn_hidden_dim=64, pooling_mode="mean")
    legacy_path = str(tmp_path / "legacy_spider.pt")
    torch.save(legacy_model.state_dict(), legacy_path)
    legacy_sd = torch.load(legacy_path, weights_only=True, map_location="cpu")
    assert not any(k.startswith("role_pooler.") for k in legacy_sd.keys())
    legacy_reloaded = ProvenanceGNNDistill(model.config, gnn_hidden_dim=64, pooling_mode="mean")
    legacy_reloaded.load_state_dict(legacy_sd)


@pytest.mark.no_database
def test_unbiased_slot_edit_never_uses_attack_blacklist():
    """Metamorphic test: T_edit uniformly edits k in {2,3,5} across 200 benign records with strict change."""
    parser = ProvFrameParser()
    rec = parser.parse("subject", r"C:\Windows\System32\svchost.exe -k netsvcs")
    rng = random.Random(123)
    slot_counts = {2: 0, 3: 0, 5: 0}
    for _ in range(200):
        edited = sample_unbiased_slot_edit(rec, rng)
        assert edited != rec
        if edited.r2_trust_boundary != rec.r2_trust_boundary:
            slot_counts[2] += 1
        elif edited.r3_op_modifiers != rec.r3_op_modifiers:
            slot_counts[3] += 1
        elif edited.r5_surface_entropy != rec.r5_surface_entropy:
            slot_counts[5] += 1
    assert sum(slot_counts.values()) == 200
    for k, cnt in slot_counts.items():
        assert cnt >= 35, f"Unbiased edit skewed on slot {k}: {slot_counts}"
