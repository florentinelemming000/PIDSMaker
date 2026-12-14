"""
SPIDER: class-supervised GNN teacher with T5 student distillation.

Architecture (training):

  Teacher (GNN + signature, trained with SupCon):
    L2_norm(gnn_encoded[center])   [hidden_dim]  ─┐
    L2_norm(signature_vector)      [num_labels]   ─┴─► concat ──► proj_head ──► SupCon
                                                           │
                                                      proj.detach()
                                                           │
  Student (sees only tokens):                              ▼
    Entity tokens ──► T5 Encoder ──► mean_pool ──► proj ──► L_distill (SCE)

  GNN receives EMA T5 embeddings for ALL nodes (center NOT masked).
  Center node identity is available to the GNN — no artificial handicap.

At inference, only the T5 encoder is used (mean-pooled, no heads).

Reuses NeighborhoodGNNEncoder, build_edge_type_encoder,
and build_gnn_distill_batch from model_gnn_distill.
"""

import torch
import torch.nn as nn
import torch.nn.functional as F

from .graphmae import sce_loss  # noqa: F401 — re-exported for training loop
from .gnn_distill import (
    NeighborhoodGNNEncoder,
    build_edge_type_encoder,  # noqa: F401
    build_gnn_distill_batch,  # noqa: F401
    get_gnn_distill_encoder_config as get_spider_encoder_config,  # same T5 config
)


# ── GNN Teacher ──────────────────────────────────────────────────────

class GNNClusterTeacher(nn.Module):
    """GNN teacher: encodes 1-hop neighborhood (center included),
    fuses with behavioral signature, projects for SupCon.

    No center masking — the GNN sees the center node's EMA T5
    embedding directly, giving it both identity and structural context.

    ``teacher_data`` controls which modalities are fused:
      - ``"signature,gnn_emb"`` (default): concatenate GNN center + signature
      - ``"gnn_emb"``: GNN center encoding only (no signature)
      - ``"signature"``: signature vector only (GNN encoder still built but unused)
    """

    def __init__(
        self,
        node_dim: int,
        num_edge_types: int,
        edge_emb_dim: int,
        hidden_dim: int,
        num_labels: int,
        proj_dim: int = 256,
        num_heads: int = 4,
        dropout: float = 0.2,
        teacher_data: str = "signature,gnn_emb",
    ):
        super().__init__()
        self.teacher_data = teacher_data
        self.use_gnn = "gnn_emb" in teacher_data
        self.use_sig = "signature" in teacher_data

        self.edge_embedding = nn.Embedding(num_edge_types, edge_emb_dim)
        nn.init.xavier_uniform_(self.edge_embedding.weight)

        # Single-layer GNN encoder (always built for checkpoint compat)
        self.encoder = NeighborhoodGNNEncoder(
            node_dim, edge_emb_dim, hidden_dim,
            num_layers=1, num_heads=num_heads, dropout=dropout,
        )

        # Projection head dimension depends on active modalities
        fused_dim = 0
        if self.use_gnn:
            fused_dim += hidden_dim
        if self.use_sig:
            fused_dim += num_labels
        self.proj_head = nn.Sequential(
            nn.Linear(fused_dim, hidden_dim),
            nn.GELU(),
            nn.Linear(hidden_dim, proj_dim),
        )

    def forward(self, node_embeddings, edge_index, edge_type_indices,
                center_indices, signature_vectors):
        """Encode neighborhood, fuse with signature, project.

        Args:
            node_embeddings: [N, node_dim] from EMA teacher (center included).
            edge_index: [2, E] graph connectivity.
            edge_type_indices: [E] edge type indices.
            center_indices: [B_valid] flat index of center nodes.
            signature_vectors: [B_valid, num_labels] binary behavior vectors.

        Returns:
            proj: [B_valid, proj_dim] L2-normalized fused projection.
        """
        parts = []
        if self.use_gnn:
            edge_attr = self.edge_embedding(edge_type_indices)
            encoded = self.encoder(node_embeddings, edge_index, edge_attr)
            center_gnn = F.normalize(encoded[center_indices], p=2, dim=-1)
            parts.append(center_gnn)
        if self.use_sig:
            center_sig = F.normalize(signature_vectors.float(), p=2, dim=-1)
            parts.append(center_sig)

        fused = torch.cat(parts, dim=-1)
        return F.normalize(self.proj_head(fused), p=2, dim=-1)


# ── Student: reuse ProvenanceGNNDistill from model_gnn_distill ───────
from .gnn_distill import ProvenanceGNNDistill as ProvenanceGNNCluster  # noqa: F401, E402


# ═══════════════════════════════════════════════════════════════════════
# LOSS FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════

# ── Student-only ablation heads ─────────────────────────────────

class StudentSignatureHead(nn.Module):
    """Student predicts binary behavior signature directly (no teacher)."""

    def __init__(self, input_dim: int, num_labels: int):
        super().__init__()
        self.head = nn.Sequential(
            nn.Linear(input_dim, input_dim),
            nn.GELU(),
            nn.Linear(input_dim, num_labels),
        )

    def forward(self, x):
        return self.head(x)  # [B, num_labels] raw logits


class StudentClassHead(nn.Module):
    """Student predicts entity class directly (no teacher)."""

    def __init__(self, input_dim: int, num_classes: int):
        super().__init__()
        self.head = nn.Sequential(
            nn.Linear(input_dim, input_dim),
            nn.GELU(),
            nn.Linear(input_dim, num_classes),
        )

    def forward(self, x):
        return self.head(x)  # [B, num_classes] raw logits


# ── Teacher classification head (BCE ablation) ─────────────────

class TeacherClassHead(nn.Module):
    """Classifies teacher projection into entity class (replaces SupCon)."""

    def __init__(self, proj_dim: int, num_classes: int):
        super().__init__()
        self.head = nn.Linear(proj_dim, num_classes)

    def forward(self, x):
        return self.head(x)  # [B, num_classes] raw logits


def supervised_contrastive_loss(
    projections: torch.Tensor,
    class_labels: torch.Tensor,
    temperature: float = 0.07,
) -> torch.Tensor:
    """SupCon: pull same-class together, push different-class apart.

    Args:
        projections: [B, D] L2-normalized embeddings.
        class_labels: [B] integer class IDs.
        temperature: cosine similarity scaling.
    """
    B = projections.size(0)
    if B <= 1:
        return torch.tensor(0.0, device=projections.device)

    cos_sim = torch.mm(projections, projections.t()) / temperature
    mask_self = torch.eye(B, dtype=torch.bool, device=projections.device)
    positive_mask = (class_labels.unsqueeze(0) == class_labels.unsqueeze(1)) & ~mask_self

    if not positive_mask.any():
        return torch.tensor(0.0, device=projections.device)

    cos_sim_masked = cos_sim.masked_fill(mask_self, float("-inf"))
    log_denom = torch.logsumexp(cos_sim_masked, dim=1)

    has_positives = positive_mask.any(dim=1)
    if not has_positives.any():
        return torch.tensor(0.0, device=projections.device)

    n_positives = positive_mask.float().sum(dim=1).clamp(min=1)
    loss_per_anchor = -(cos_sim_masked.masked_fill(~positive_mask, 0.0).sum(dim=1) / n_positives - log_denom)

    return loss_per_anchor[has_positives].mean()


def validate_teacher_shortcut_guard(
    teacher_data: str,
    behavior_sig_mode: str = "binary_merged",
    enforce_pure_gnn_teacher: bool = False,
) -> None:
    """Physically block the Input-Target shortcut when Beh-SoftSupCon supervises the teacher."""
    if enforce_pure_gnn_teacher and behavior_sig_mode == "instance_log_freq" and "signature" in teacher_data:
        raise ValueError(
            "Input-Target shortcut detected: teacher_data must be 'gnn_emb' (without 'signature') "
            "when using instance_log_freq Beh-SoftSupCon supervision."
        )


def soft_behavior_supcon_loss(
    projections: torch.Tensor,
    class_labels: torch.Tensor,
    log_sig_vecs: torch.Tensor,
    temperature: float = 0.07,
    tau_beh: float = 0.25,
) -> torch.Tensor:
    """Input-target decoupled Beh-SoftSupCon loss.

    Computes continuous soft positive affinity strictly from external L2-normalized
    instance log-frequency behavior vectors ``log_sig_vecs``:
        W_ij^+ = I[c_i == c_j] * clamp(dot(v_i, v_j) - tau_beh, min=0.0)   (i != j)
    Returns 0.0 safely when no valid positive pairs exist in the batch.
    """
    B = projections.size(0)
    if B <= 1:
        return projections.sum() * 0.0

    proj_norm = F.normalize(projections, p=2, dim=-1)
    sig_norm = F.normalize(log_sig_vecs.float(), p=2, dim=-1)

    mask_self = torch.eye(B, dtype=torch.bool, device=projections.device)
    same_class = (class_labels.unsqueeze(0) == class_labels.unsqueeze(1)) & ~mask_self
    beh_sim = torch.mm(sig_norm, sig_norm.t())
    weights = torch.where(
        same_class,
        (beh_sim - tau_beh).clamp(min=0.0),
        torch.zeros_like(beh_sim),
    )

    weight_sum = weights.sum(dim=1)
    has_positives = weight_sum > 1e-8
    if not has_positives.any():
        return projections.sum() * 0.0

    logits = torch.mm(proj_norm, proj_norm.t()) / temperature
    logits_masked = logits.masked_fill(mask_self, float("-inf"))
    log_denom = torch.logsumexp(logits_masked, dim=1)  # [B]

    weighted_pos = (weights * logits_masked.masked_fill(mask_self, 0.0)).sum(dim=1) / weight_sum.clamp(min=1e-8)
    loss_per_anchor = -(weighted_pos - log_denom)
    return loss_per_anchor[has_positives].mean()


def directed_slot_sensitivity_loss(
    z_orig: torch.Tensor,
    z_edit: torch.Tensor,
    class_labels: torch.Tensor,
    margin_edit: float = 0.35,
    margin_proto: float = 0.50,
    proto_gamma: float = 0.5,
) -> torch.Tensor:
    """Directed unbiased slot-sensitivity loss (prevents prefix dilution & foreign-cluster collision).

    1) Displacement floor: relu(margin_edit - ||z_orig - z_edit||_2)
    2) Foreign CORE_ROLE prototype repulsion: proto_gamma * max_{c' != c_i} relu(dot(z_edit, mu_{c'}) - margin_proto)
    """
    B = z_orig.size(0)
    if B == 0:
        return z_edit.sum() * 0.0

    zo = F.normalize(z_orig.detach(), p=2, dim=-1)
    ze = F.normalize(z_edit, p=2, dim=-1)

    dist = torch.norm(zo - ze, p=2, dim=-1)  # [B]
    disp_loss = F.relu(margin_edit - dist)  # [B]

    # Compute in-batch detached CORE_ROLE prototypes
    unique_cls = torch.unique(class_labels)
    if unique_cls.numel() <= 1 or proto_gamma <= 0.0:
        return disp_loss.mean()

    protos = []
    proto_cls = []
    for c in unique_cls:
        mask_c = class_labels == c
        mu_c = F.normalize(zo[mask_c].mean(dim=0, keepdim=True), p=2, dim=-1)
        protos.append(mu_c)
        proto_cls.append(c)
    proto_mat = torch.cat(protos, dim=0)  # [C, H]
    proto_ids = torch.stack(proto_cls)  # [C]

    # Cosine similarity to all foreign prototypes
    sim_to_protos = torch.mm(ze, proto_mat.t())  # [B, C]
    is_same_proto = class_labels.unsqueeze(1) == proto_ids.unsqueeze(0)  # [B, C]
    foreign_sim = sim_to_protos.masked_fill(is_same_proto, -2.0)
    max_foreign_sim, _ = foreign_sim.max(dim=1)  # [B]
    proto_loss = proto_gamma * F.relu(max_foreign_sim - margin_proto)

    return (disp_loss + proto_loss).mean()


def out_of_rule_equiv_loss(
    z_orig: torch.Tensor,
    z_syn: torch.Tensor,
    valid_mask: torch.Tensor,
) -> torch.Tensor:
    """Invariance loss applied strictly to out-of-rule paraphrases with distinct token IDs."""
    mask = valid_mask.bool()
    if not mask.any():
        return (z_orig.sum() + z_syn.sum()) * 0.0
    zo = F.normalize(z_orig[mask], p=2, dim=-1)
    zs = F.normalize(z_syn[mask], p=2, dim=-1)
    return ((zo - zs) ** 2).sum(dim=-1).mean()


@torch.no_grad()
def compute_effective_rank(embeddings: torch.Tensor, eps: float = 1e-12) -> float:
    """Roy & Vetterli (2007) singular-value entropy effective rank for collapse monitoring."""
    if embeddings.ndim != 2 or embeddings.size(0) < 2:
        return 1.0
    x = embeddings.detach().float()
    x = x - x.mean(dim=0, keepdim=True)
    s = torch.linalg.svdvals(x)
    s_sum = s.sum().item()
    if s_sum <= eps:
        return 1.0
    p = (s / s_sum).clamp(min=eps)
    entropy = -(p * torch.log(p)).sum().item()
    return float(torch.exp(torch.tensor(entropy)).item())
