"""Phase 2B TDD suite: Bidirectional HF baselines (CodeBERT/RoBERTa),
ProvFrame-Symbolic ablation baseline, V1-a/V1-b/V2/V3 adversarial transforms,
and format-matched external probe sanitizer + Dummy Artifact Classifier.
"""

import os
import sys
import types

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

import numpy as np
import pytest
import torch

from pidsmaker.featurization.feat_inference_methods.feat_inference_pretrained import (
    transform_adversarial_label,
)
from pidsmaker.pretrained.data.prov_frame import ProvFrameParser
from pidsmaker.pretrained.data.prov_frame_symbolic import ProvFrameSymbolicFeaturizer
from pidsmaker.pretrained.models.hf_pretrained import (
    HF_MODEL_TYPES,
    embed_nodes_hf,
    get_hf_hidden_size,
    get_hf_model_name,
    is_encoder_only_hf,
)
from scripts.experiments.build_entity_intent_probe import (
    evaluate_dummy_artifact_classifier,
    sanitize_external_command,
)


@pytest.mark.no_database
def test_hf_registry_codebert_and_roberta():
    """Verify CodeBERT and RoBERTa registration and bidirectional AutoModel embedding path."""
    assert "codebert_pretrained" in HF_MODEL_TYPES
    assert "roberta_pretrained" in HF_MODEL_TYPES
    assert get_hf_model_name("codebert_pretrained", "base") == "microsoft/codebert-base"
    assert get_hf_model_name("roberta_pretrained", "base") == "FacebookAI/roberta-base"
    assert get_hf_hidden_size("codebert_pretrained", "base") == 768
    assert get_hf_hidden_size("roberta_pretrained", "base") == 768
    assert is_encoder_only_hf("codebert_pretrained") is True
    assert is_encoder_only_hf("roberta_pretrained") is True
    assert is_encoder_only_hf("gpt2_pretrained") is False

    # Mock bidirectional AutoModel returning last_hidden_state (no hidden_states tuple required)
    class _MockEncoderModel(torch.nn.Module):
        def __init__(self, hidden_dim=16):
            super().__init__()
            self.emb = torch.nn.Embedding(64, hidden_dim)

        def forward(self, input_ids, attention_mask=None, output_hidden_states=False):
            h = self.emb(input_ids)
            return types.SimpleNamespace(last_hidden_state=h)

    class _MockTokenizer:
        def __call__(self, texts, padding=True, truncation=True, max_length=512, return_tensors="pt"):
            seqs = [[(ord(c) % 60) + 1 for c in t[:12]] or [1] for t in texts]
            max_l = max(len(s) for s in seqs)
            ids = torch.tensor([s + [0] * (max_l - len(s)) for s in seqs], dtype=torch.long)
            mask = (ids != 0).long()
            return {"input_ids": ids, "attention_mask": mask}

    model = _MockEncoderModel(hidden_dim=16)
    indexid2msg = {
        "0": ("subject", "/usr/bin/bash -c echo"),
        "1": ("file", "/etc/passwd"),
        "2": ("netflow", "10.0.0.1:50000->8.8.8.8:53"),
    }
    vecs = embed_nodes_hf(model, _MockTokenizer(), indexid2msg, emb_dim=16, device="cpu", batch_size=2)
    assert set(vecs.keys()) == {0, 1, 2}
    for v in vecs.values():
        assert v.shape == (16,)
        assert np.isfinite(v).all()
        assert abs(np.linalg.norm(v) - 1.0) < 1e-5


@pytest.mark.no_database
def test_prov_frame_symbolic_baseline_shape_and_determinism():
    """ProvFrame-Symbolic (Table 5 Ablation 4) produces deterministic fixed-dim L2-normalized vectors."""
    samples = {
        "0": ("subject", "None vUgefal"),
        "1": ("subject", r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -w hidden -ep bypass'),
        "2": ("file", r"C:\Users\admin\AppData\Local\Temp\dropper.pdf.exe"),
        "3": ("netflow", "142.20.57.246:53886->202.6.172.98:443"),
    }
    feat1 = ProvFrameSymbolicFeaturizer(out_dim=64)
    feat1.fit(list(samples.values()))
    v1 = feat1.transform_indexid2msg(samples)

    feat2 = ProvFrameSymbolicFeaturizer(out_dim=64)
    feat2.fit(list(samples.values()))
    v2 = feat2.transform_indexid2msg(samples)

    assert set(v1.keys()) == {0, 1, 2, 3}
    for k in v1:
        assert v1[k].shape == (64,)
        assert np.isfinite(v1[k]).all()
        assert np.allclose(v1[k], v2[k], atol=1e-6)
    # Distinct entities produce distinct embeddings
    assert not np.allclose(v1[0], v1[1])


@pytest.mark.no_database
def test_adversarial_v1a_v1b_v2_v3_transforms():
    """Verify V1-a, V1-b (forces R2=OS_IMMUTABLE_SYS), V2 (5/10/20 flags), and V3 (alias/case)."""
    parser = ProvFrameParser()

    # V1-a: same-dir rename preserves /tmp/ prefix
    orig_unix = "/tmp/XIM"
    v1a = transform_adversarial_label(orig_unix, attack_mode="v1a_rename", target_basename="nginx")
    assert v1a == "/tmp/nginx"
    assert parser.parse("subject", v1a).r2_trust_boundary == "USER_WRITABLE_TMP"

    # V1-b: in-place system-directory LotL MUST yield R2 == OS_IMMUTABLE_SYS
    mal_cmd = r'C:\Users\admin\AppData\Local\Temp\ctfhost2.exe -nop -w hidden -enc SQBFAFgA'
    v1b = transform_adversarial_label(
        mal_cmd, attack_mode="v1b_sys_lotl", sys_lotl_host_binary="powershell.exe"
    )
    rec_v1b = parser.parse("subject", v1b)
    assert rec_v1b.r2_trust_boundary == "OS_IMMUTABLE_SYS"
    assert "STEALTH_BG" in rec_v1b.r3_op_modifiers

    # V2: padding appends exact k in {5, 10, 20} benign flags without dropping payload
    for k in (5, 10, 20):
        v2 = transform_adversarial_label(
            r'C:\Windows\System32\powershell.exe -enc SQBFAFgA',
            attack_mode="v2_padding",
            padding_flags_count=k,
        )
        assert "-enc" in v2 and "SQBFAFgA" in v2
        assert len(v2.split()) >= 3 + k

    # V3: alias & mixed-case obfuscation preserves semantic modifier under ProvFrame
    v3 = transform_adversarial_label(
        r'C:\Windows\System32\powershell.exe -enc SQBFAFgA -nop -w hidden',
        attack_mode="v3_alias_obfusc",
    )
    assert "-enc " not in v3.lower() or "-encodedcommand" in v3.lower()
    rec_v3 = parser.parse("subject", v3)
    assert "ENCODED_INPUT" in rec_v3.r3_op_modifiers
    assert "STEALTH_BG" in rec_v3.r3_op_modifiers


@pytest.mark.no_database
def test_external_probe_artifact_sanitizer():
    """Sanitizer strips AtomicRedTeam / #{...} artifacts and Dummy Length+Stats classifier sits near 0.50."""
    dirty = r'powershell.exe -File C:\AtomicRedTeam\atomics\T1059.001\src\#{script_name}.ps1 -Target #{output_file}'
    clean = sanitize_external_command(dirty, seed=0)
    assert "AtomicRedTeam" not in clean
    assert "#{" not in clean
    assert "}" not in clean

    # Matched-length & matched-style synthetic balanced probe -> Dummy Length+Stats AUROC near 0.50
    stems_pos = ["task", "sync", "prep", "load"]
    stems_neg = ["work", "poll", "init", "read"]
    pos = [
        f"C:\\Windows\\System32\\powershell.exe -NoProfile -File C:\\Users\\svc{i % 9}\\dir{i % 5}\\{stems_pos[i % 4]}_{i:02d}.ps1"
        for i in range(40)
    ]
    neg = [
        f"C:\\Windows\\System32\\powershell.exe -NoProfile -File C:\\Users\\ops{i % 9}\\dir{i % 5}\\{stems_neg[i % 4]}_{i:02d}.ps1"
        for i in range(40)
    ]
    auroc = evaluate_dummy_artifact_classifier(pos, neg, seed=42)
    assert 0.35 <= auroc <= 0.65, f"Dummy artifact classifier AUROC unexpectedly high/low: {auroc:.3f}"
