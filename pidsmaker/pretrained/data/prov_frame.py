"""Schema-Unified Five-Slot Provenance Entity Frame Grammar (`ProvFrame`).

Aligns heterogeneous provenance node labels across the three core schemas shared
by DARPA TC CDM v18/v20 (`Subject`, `FileObject`, `NetFlowObject`) and OCSF v1.3
into a MECE five-slot frame grounded in Fillmore's Frame Semantics and public
system/security standards:

  - R1 (`CORE_ROLE`): DARPA CDM / OCSF functional taxonomy & IANA RFC 6335 ports
  - R2 (`TRUST_BOUNDARY`): POSIX FHS 3.0, Windows MIC/Known Folders & RFC 1918/6890
  - R3 (`OP_MODIFIER`): Value-neutral POSIX/Win32 syntactic modifiers & RFC 6335 direction
  - R4 (`REF_ARGUMENT`): Open-class normalized referential lexemes (post-Substitutor)
  - R5 (`SURFACE_ENTROPY`): Pre-substitution Shannon (1948) entropy & RFC 4648 spans

All slots are 100% single-record statically parsable; multi-event/relational signals
(e.g., port fan-out) are intentionally excluded and delegated to graph distillation.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from pidsmaker.tokenization.substitution import (
    SUBSTITUTION_METHODS,
    WELL_KNOWN_PORTS,
    Substitutor,
    is_random_string,
)

from .canonical_tokens import sanitize_raw_label, split_os_command_tokens
from .entity_classes import _extract_proc_basename, classify_file, classify_proc, classify_sock


SLOT_TOKENS: Tuple[str, ...] = ("[SLOT_1]", "[SLOT_2]", "[SLOT_3]", "[SLOT_4]", "[SLOT_5]")
SLOT_BUDGETS: Dict[int, int] = {1: 6, 2: 6, 3: 20, 4: 84, 5: 6}
MAX_PROV_FRAME_LEN: int = 128

STATIC_NETFLOW_R3_ALLOWED = frozenset({
    "EPH_TO_PRIVILEGED",
    "PRIVILEGED_TO_EPH",
    "EPH_TO_EPH_P2P",
    "NONSTD_HIGH_PORT",
    "CROSS_SUBNET",
    "[BARE_SOCK]",
})

# Standard vocabulary tokens for ProvFrame closed-class slots (R1, R2, R3, R5)
PROV_FRAME_CLOSED_TOKENS: Tuple[str, ...] = (
    # Slot markers & bare placeholders
    "[SLOT_1]", "[SLOT_2]", "[SLOT_3]", "[SLOT_4]", "[SLOT_5]",
    "[BARE_PROC]", "[BARE_FILE]", "[BARE_SOCK]", "[NO_PATH]", "[NO_CMD]", "[NO_ARG]",
    # R2 Trust Boundaries (POSIX FHS 3.0 / Windows MIC / RFC 1918 & 6890)
    "OS_IMMUTABLE_SYS", "APP_INSTALL_DIR", "USER_WRITABLE_TMP", "USER_PERSIST_ZONE",
    "WEB_ROOT", "PROGDATA_ZONE", "USER_HOME_DATA", "CRED_SYS_STORE", "NO_PATH",
    "LOOPBACK", "RFC1918_LAN", "LINK_LOCAL_MCAST", "PUBLIC_WAN",
    "LAN_TO_WAN_EGRESS", "WAN_TO_LAN_INGRESS", "UNIX_LOCAL_SOCK",
    # R3 Subject value-neutral operational modifiers
    "INLINE_EVAL", "ENCODED_INPUT", "STEALTH_BG", "NET_TRANSFER_ARG",
    "EXEC_POLICY_BYPASS", "SENSITIVE_ARG", "PIPE_CHAIN", "EXEC_IN_DATA_ZONE",
    # R3 File structural modifiers
    "DOUBLE_EXTENSION", "HIDDEN_DOTFILE", "SYSTEM_BINARY_IMPERSONATION",
    # R3 NetFlow static single-record modifiers (zero MULTI_PORT_FANOUT)
    "EPH_TO_PRIVILEGED", "PRIVILEGED_TO_EPH", "EPH_TO_EPH_P2P",
    "NONSTD_HIGH_PORT", "CROSS_SUBNET",
    # R5 Surface entropy & RFC 4648 buckets
    "ENT_LOW", "ENT_MED", "ENT_HIGH", "ENT_EXTREME",
    "RAND_NAME", "RAND_ARG", "RAND_FILENAME",
    "ENC_SHORT", "ENC_MED", "ENC_LONG",
    "PORT_COMMON", "PORT_RARE",
)

# IANA RFC 6335 service port buckets -> R1 CORE_ROLE for NetFlowObject
_IANA_PORT_GROUPS: Dict[int, str] = {
    80: "port_http_s", 443: "port_http_s", 8080: "port_http_s", 8443: "port_http_s", 8000: "port_http_s",
    22: "port_remote_admin", 23: "port_remote_admin", 3389: "port_remote_admin",
    5985: "port_remote_admin", 5986: "port_remote_admin", 5900: "port_remote_admin",
    88: "port_directory_auth", 389: "port_directory_auth", 636: "port_directory_auth",
    3268: "port_directory_auth", 3269: "port_directory_auth",
    135: "port_fileshare", 137: "port_fileshare", 138: "port_fileshare",
    139: "port_fileshare", 445: "port_fileshare", 2049: "port_fileshare", 20: "port_fileshare", 21: "port_fileshare",
    53: "port_dns_ntp", 123: "port_dns_ntp", 5353: "port_dns_ntp",
    1433: "port_database", 1521: "port_database", 3306: "port_database",
    5432: "port_database", 6379: "port_database", 27017: "port_database", 9200: "port_database",
    25: "port_mail", 110: "port_mail", 143: "port_mail", 465: "port_mail", 587: "port_mail", 993: "port_mail",
}

_SYSTEM_CORE_BINARIES = frozenset({
    "svchost", "csrss", "lsass", "smss", "wininit", "winlogon", "services",
    "explorer", "conhost", "cmd", "powershell", "wscript", "cscript",
    "sshd", "nginx", "httpd", "systemd", "cron", "init", "bash", "sh", "sudo",
})

_EXEC_AND_SCRIPT_EXTS = frozenset({
    ".exe", ".dll", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".hta", ".scr", ".com", ".pif", ".elf", ".so", ".sh", ".py",
})

_DOC_BAIT_EXTS = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".jpg", ".png", ".zip",
})

_SENSITIVE_TARGET_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("/etc/shadow", "/etc/shadow"),
    ("/etc/passwd", "/etc/passwd"),
    ("authorized_keys", "authorized_keys"),
    ("/.ssh/", "ssh_keys"),
    ("system32/config/sam", "SAM"),
    ("\\sam", "SAM"),
    ("ntds.dit", "NTDS"),
    ("currentversion/run", "RunKey"),
    ("system32/tasks", "Tasks"),
    ("/etc/cron", "Cron"),
    ("appdata/roaming", "AppDataRoaming"),
    ("lsass", "LSASS"),
)

_RE_BASE64_SPAN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_RE_HEX_SPAN = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")
_RE_IPV4_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?")
_RE_URL = re.compile(r"(?:https?|ftp|smb|ldap)://", re.IGNORECASE)


@dataclass(frozen=True)
class ProvFrameRecord:
    """Immutable MECE five-slot representation of a single provenance entity."""

    entity_type: str
    r1_core_role: str
    r2_trust_boundary: str
    r3_op_modifiers: Tuple[str, ...]
    r4_ref_tokens: Tuple[str, ...]
    r5_surface_entropy: Tuple[str, ...]
    raw_entropy_score: float
    controlled_obj_meta: Dict[str, str]


# ═══════════════════════════════════════════════════════════════════════════
# R5: INFORMATION-THEORETIC & ORTHOGRAPHIC SIGNALS (PRE-SUBSTITUTION)
# ═══════════════════════════════════════════════════════════════════════════

def compute_shannon_entropy(s: str) -> float:
    """Shannon (1948) entropy H(s) = -sum p_i log2 p_i over characters."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = float(len(s))
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def _char_class(ch: str) -> int:
    if ch.islower():
        return 0
    if ch.isupper():
        return 1
    if ch.isdigit():
        return 2
    return 3


def compute_char_transition_rate(s: str) -> float:
    """Fraction of adjacent character pairs changing character class, in [0.0, 1.0]."""
    if len(s) < 2:
        return 0.0
    transitions = sum(1 for i in range(len(s) - 1) if _char_class(s[i]) != _char_class(s[i + 1]))
    return transitions / float(len(s) - 1)


def detect_rfc4648_encoded_span(s: str) -> str:
    """Detect longest contiguous RFC 4648 Base64 or Hex encoded span."""
    if not s:
        return ""
    max_len = 0
    for m in _RE_BASE64_SPAN.finditer(s):
        tok = m.group(0)
        # Filter out plain English/path-only lowercase words or pure paths with slashes
        if "/" in tok and not tok.endswith("="):
            continue
        if tok.isalpha() and (tok.islower() or tok.isupper()):
            continue
        max_len = max(max_len, len(tok))
    for m in _RE_HEX_SPAN.finditer(s):
        max_len = max(max_len, len(m.group(0)))
    if max_len >= 192:
        return "ENC_LONG"
    if max_len >= 64:
        return "ENC_MED"
    if max_len >= 24:
        return "ENC_SHORT"
    return ""


def _entropy_bucket(ent: float, tr_rate: float, is_rand: bool) -> str:
    if ent >= 4.5:
        return "ENT_EXTREME"
    if ent >= 3.6 or (is_rand and ent >= 2.5) or (ent >= 2.6 and tr_rate >= 0.45):
        return "ENT_HIGH"
    if ent >= 2.7:
        return "ENT_MED"
    return "ENT_LOW"


def _looks_random_name(name: str) -> bool:
    if not name or len(name) < 5:
        return False
    stem = os.path.splitext(name)[0].lstrip(".")
    if len(stem) < 5:
        return False
    if is_random_string(stem):
        return True
    ent = compute_shannon_entropy(stem)
    tr = compute_char_transition_rate(stem)
    has_upper = any(c.isupper() for c in stem)
    has_lower = any(c.islower() for c in stem)
    has_digit = any(c.isdigit() for c in stem)
    # Mixed-case random trojans like 'vUgefal' or 'pEja72mA'
    if has_upper and has_lower and not stem[0].isupper() and tr >= 0.30 and ent >= 2.5:
        return True
    if has_upper and has_lower and has_digit and tr >= 0.40 and ent >= 2.7:
        return True
    return False


# ═══════════════════════════════════════════════════════════════════════════
# INLINE COMMAND UNPACKING & TRUST BOUNDARY CLASSIFICATION
# ═══════════════════════════════════════════════════════════════════════════

def unpack_inline_command(tokens: List[str], max_depth: int = 3) -> Tuple[List[str], List[str]]:
    """Recursively unpack inline shell/script commands (sh -c, cmd /c, powershell -Command)."""
    if not tokens:
        return [], []
    outer = list(tokens)
    inner: List[str] = []
    cur = list(tokens)
    depth = 0
    while depth < max_depth and len(cur) >= 2:
        found_idx = -1
        for i, tok in enumerate(cur[:-1]):
            low = tok.lower()
            if low in ("-c", "/c", "/k", "-command", "-cmd", "-e", "-enc", "-encodedcommand"):
                found_idx = i + 1
                break
        if found_idx < 0 or found_idx >= len(cur):
            break
        payload = " ".join(cur[found_idx:])
        sub = split_os_command_tokens(payload)
        if not sub or sub == cur:
            break
        inner.extend(sub)
        cur = sub
        depth += 1
    return outer, inner


def _normalize_path_lower(raw: str) -> str:
    p = raw.strip().replace('\\"', '"').strip('"').strip("'").replace("\\", "/")
    if p.startswith("//?/"):
        p = p[4:]
    p = re.sub(r"/+", "/", p)
    p = re.sub(r"^/device/harddiskvolume\d+", "", p, flags=re.IGNORECASE)
    if len(p) >= 2 and p[1] == ":" and p[0].isalpha():
        p = p[2:]
    if not p.startswith("/") and "/" in p:
        p = "/" + p
    return p.lower()


def _classify_path_trust_boundary(raw_path: str) -> str:
    """Map a POSIX or Windows path to its standard R2 TRUST_BOUNDARY (FHS 3.0 / Windows MIC)."""
    if not raw_path:
        return "NO_PATH"
    p = _normalize_path_lower(raw_path)
    if "/" not in p:
        return "NO_PATH"

    # High-priority security zones first
    if any(k in p for k in ("/appdata/local/temp/", "/appdata/local/temp", "/windows/temp/", "/tmp/", "/var/tmp/", "/dev/shm/")):
        return "USER_WRITABLE_TMP"
    if any(k in p for k in ("/appdata/roaming/", "/startup/", "/etc/cron", "/var/spool/cron", "/windows/system32/tasks/", "/currentversion/run")):
        return "USER_PERSIST_ZONE"
    if any(k in p for k in ("/etc/shadow", "/etc/passwd", "/.ssh/", "/windows/system32/config/sam", "/windows/ntds/")):
        return "CRED_SYS_STORE"
    if any(k in p for k in ("/var/www/", "/srv/www/", "/inetpub/", "/htdocs/", "/wwwroot/")):
        return "WEB_ROOT"
    if any(k in p for k in ("/programdata/", "/users/public/")):
        return "PROGDATA_ZONE"
    if any(k in p for k in ("/program files/", "/program files (x86)/", "/opt/", "/applications/")):
        return "APP_INSTALL_DIR"
    if any(p.startswith(k) or k in p for k in (
        "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/lib/", "/lib64/",
        "/windows/system32/", "/windows/syswow64/", "/windows/winsxs/", "/winnt/system32/", "/system/bin/",
    )):
        return "OS_IMMUTABLE_SYS"
    if any(k in p for k in ("/users/", "/home/", "/root/", "/sdcard/", "/data/data/")):
        return "USER_HOME_DATA"
    return "OS_IMMUTABLE_SYS" if p.startswith(("/etc/", "/var/", "/proc/", "/sys/", "/dev/")) else "USER_HOME_DATA"


def _classify_ip_scope(ip_str: str) -> str:
    """RFC 1918 / RFC 1122 / RFC 3927 / RFC 6890 IP scope classification."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return "UNKNOWN"
    if ip.is_loopback:
        return "LOOPBACK"
    if ip.is_link_local or ip.is_multicast:
        return "LINK_LOCAL_MCAST"
    if ip.is_private:
        return "RFC1918_LAN"
    return "PUBLIC_WAN"


def _same_slash24(ip1: str, ip2: str) -> bool:
    try:
        a = ipaddress.ip_address(ip1)
        b = ipaddress.ip_address(ip2)
        if a.version == 4 and b.version == 4:
            return ipaddress.IPv4Network(f"{ip1}/24", strict=False) == ipaddress.IPv4Network(f"{ip2}/24", strict=False)
    except ValueError:
        pass
    return False


# ═══════════════════════════════════════════════════════════════════════════
# PROVFRAME PARSER
# ═══════════════════════════════════════════════════════════════════════════

class ProvFrameParser:
    """Deterministic, standard-grounded five-slot parser for Subject/File/NetFlow entities."""

    def __init__(self, substitutor: Optional[Substitutor] = None, max_seq_len: int = MAX_PROV_FRAME_LEN) -> None:
        self.substitutor = substitutor if substitutor is not None else Substitutor(SUBSTITUTION_METHODS)
        self.max_seq_len = max_seq_len

    def parse(self, node_type: str, label_str: str) -> ProvFrameRecord:
        nt = (node_type or "").lower()
        if nt == "subject":
            return self._parse_subject(label_str)
        if nt == "file":
            return self._parse_file(label_str)
        if nt == "netflow":
            return self._parse_netflow(label_str)
        return self._parse_fallback(nt, label_str)

    # ── Subject (Process) ─────────────────────────────────────────────────

    def _parse_subject(self, label_str: str) -> ProvFrameRecord:
        cleaned, _ = sanitize_raw_label(label_str)
        raw_toks = split_os_command_tokens(cleaned)
        if raw_toks and raw_toks[0].lower() == "subject":
            raw_toks = raw_toks[1:]
        while raw_toks and raw_toks[0].lower() == "none":
            raw_toks = raw_toks[1:]

        if not raw_toks:
            return ProvFrameRecord(
                entity_type="subject",
                r1_core_role="unknown",
                r2_trust_boundary="NO_PATH",
                r3_op_modifiers=("[BARE_PROC]",),
                r4_ref_tokens=("[NO_CMD]",),
                r5_surface_entropy=("ENT_LOW",),
                raw_entropy_score=0.0,
                controlled_obj_meta={},
            )

        exe_tok = raw_toks[0]
        arg_toks = raw_toks[1:]
        _, inner_toks = unpack_inline_command(raw_toks, max_depth=3)
        all_arg_toks = arg_toks + [t for t in inner_toks if t not in arg_toks]

        # Step 2 (BEFORE Substitutor): R5 SURFACE_ENTROPY on raw exe name & raw args
        exe_base = _extract_proc_basename(exe_tok, clean_parsing=True)
        raw_arg_str = " ".join(arg_toks)
        name_ent = compute_shannon_entropy(exe_base)
        name_tr = compute_char_transition_rate(exe_base)
        name_rand = _looks_random_name(exe_base)

        arg_ent = compute_shannon_entropy(raw_arg_str) if raw_arg_str else 0.0
        arg_tr = compute_char_transition_rate(raw_arg_str) if raw_arg_str else 0.0
        arg_rand = any(_looks_random_name(os.path.basename(t.replace("\\", "/"))) for t in arg_toks[:8])
        enc_span = detect_rfc4648_encoded_span(raw_arg_str)

        max_ent = max(name_ent, arg_ent)
        r5_list: List[str] = [_entropy_bucket(max_ent, max(name_tr, arg_tr), name_rand or arg_rand)]
        if name_rand:
            r5_list.append("RAND_NAME")
        if arg_rand:
            r5_list.append("RAND_ARG")
        if enc_span:
            r5_list.append(enc_span)

        # Step 3: R1 CORE_ROLE & R2 TRUST_BOUNDARY
        r1 = classify_proc(cleaned, clean_parsing=True)
        r2 = _classify_path_trust_boundary(exe_tok)

        # Step 3b: R3 OP_MODIFIER (value-neutral syntactic modifiers)
        r3_list: List[str] = []
        arg_lower_joined = " " + raw_arg_str.lower() + " "
        arg_lowers = [t.lower() for t in all_arg_toks]

        # INLINE_EVAL (T1059)
        if (
            any(t in ("-c", "/c", "/k", "-command", "-cmd") for t in arg_lowers)
            or "iex(" in arg_lower_joined
            or " iex " in arg_lower_joined
            or "invoke-expression" in arg_lower_joined
        ):
            r3_list.append("INLINE_EVAL")

        # ENCODED_INPUT (T1027)
        if (
            any(t in ("-e", "-enc", "-encodedcommand", "-ec") for t in arg_lowers)
            or "frombase64" in arg_lower_joined
            or "base64" in arg_lower_joined
            or enc_span in ("ENC_MED", "ENC_LONG")
        ):
            r3_list.append("ENCODED_INPUT")

        # STEALTH_BG (T1564.003 - value-neutral visibility/non-interactive flags)
        if (
            any(t in ("-nop", "-noprofile", "-noni", "-noninteractive", "-w", "-windowstyle", "/s", "/q", "/silent", "nohup") for t in arg_lowers)
            or "hidden" in arg_lower_joined
            or "&>/dev/null" in arg_lower_joined
            or ">/dev/null" in arg_lower_joined
            or raw_arg_str.rstrip().endswith("&")
        ):
            r3_list.append("STEALTH_BG")

        # NET_TRANSFER_ARG (T1105)
        if (
            _RE_URL.search(raw_arg_str)
            or "downloadstring" in arg_lower_joined
            or "downloadfile" in arg_lower_joined
            or "webclient" in arg_lower_joined
            or any(t in ("curl", "wget", "bitsadmin", "certutil") for t in arg_lowers)
        ):
            r3_list.append("NET_TRANSFER_ARG")

        # EXEC_POLICY_BYPASS (T1218 / bypass flags)
        if (
            any(t in ("-ep", "-executionpolicy", "/u") for t in arg_lowers)
            or "bypass" in arg_lower_joined
            or "unrestricted" in arg_lower_joined
            or any(t.startswith("/i:") for t in arg_lowers)
        ):
            r3_list.append("EXEC_POLICY_BYPASS")

        # SENSITIVE_ARG & EXEC_IN_DATA_ZONE + controlled_obj_meta for Module C
        controlled_meta: Dict[str, str] = {}
        for tok in all_arg_toks:
            t_norm = _normalize_path_lower(tok)
            _, ext = os.path.splitext(t_norm)
            if ext and len(ext) <= 6 and ext[1:].isalnum():
                if "ext" not in controlled_meta or ext in _EXEC_AND_SCRIPT_EXTS:
                    controlled_meta["ext"] = ext
            t_zone = _classify_path_trust_boundary(tok)
            if t_zone != "NO_PATH" and "target_boundary" not in controlled_meta:
                controlled_meta["target_boundary"] = t_zone
            if t_zone in ("USER_PERSIST_ZONE", "USER_WRITABLE_TMP", "CRED_SYS_STORE", "WEB_ROOT"):
                controlled_meta["target_boundary"] = t_zone
                if "SENSITIVE_ARG" not in r3_list:
                    r3_list.append("SENSITIVE_ARG")
                if ext in _EXEC_AND_SCRIPT_EXTS and "EXEC_IN_DATA_ZONE" not in r3_list:
                    r3_list.append("EXEC_IN_DATA_ZONE")
            for pat, canonical_target in _SENSITIVE_TARGET_PATTERNS:
                if pat in t_norm:
                    controlled_meta["sensitive_target"] = canonical_target
                    if "SENSITIVE_ARG" not in r3_list:
                        r3_list.append("SENSITIVE_ARG")
                    break

        if "|" in raw_arg_str or "&&" in raw_arg_str or ";" in raw_arg_str:
            r3_list.append("PIPE_CHAIN")

        if not r3_list:
            r3_list.append("[BARE_PROC]")

        # Step 4 (AFTER R5): R4 REF_ARGUMENT via Substitutor normalization
        r4_tokens = self._build_r4_tokens("subject", raw_toks)

        return ProvFrameRecord(
            entity_type="subject",
            r1_core_role=r1,
            r2_trust_boundary=r2,
            r3_op_modifiers=tuple(dict.fromkeys(r3_list)),
            r4_ref_tokens=tuple(r4_tokens) if r4_tokens else ("[NO_ARG]",),
            r5_surface_entropy=tuple(dict.fromkeys(r5_list)),
            raw_entropy_score=round(max_ent, 4),
            controlled_obj_meta=controlled_meta,
        )

    # ── FileObject ────────────────────────────────────────────────────────

    def _parse_file(self, label_str: str) -> ProvFrameRecord:
        cleaned, _ = sanitize_raw_label(label_str)
        raw_toks = split_os_command_tokens(cleaned)
        if raw_toks and raw_toks[0].lower() == "file":
            raw_toks = raw_toks[1:]
        while raw_toks and raw_toks[0].lower() == "none":
            raw_toks = raw_toks[1:]

        if not raw_toks:
            return ProvFrameRecord(
                entity_type="file",
                r1_core_role="unknown",
                r2_trust_boundary="NO_PATH",
                r3_op_modifiers=("[BARE_FILE]",),
                r4_ref_tokens=("[NO_PATH]",),
                r5_surface_entropy=("ENT_LOW",),
                raw_entropy_score=0.0,
                controlled_obj_meta={},
            )

        raw_path = raw_toks[0]
        norm_path = _normalize_path_lower(raw_path)
        fname = raw_path.replace("\\", "/").rsplit("/", 1)[-1]
        fname_lower = fname.lower()
        stem, ext = os.path.splitext(fname_lower)

        # R5 BEFORE Substitutor
        f_ent = compute_shannon_entropy(stem.lstrip("."))
        f_tr = compute_char_transition_rate(stem.lstrip("."))
        f_rand = _looks_random_name(fname)
        r5_list = [_entropy_bucket(f_ent, f_tr, f_rand)]
        if f_rand:
            r5_list.append("RAND_FILENAME")

        # R1 & R2
        r1 = classify_file(cleaned, clean_parsing=True)
        r2 = _classify_path_trust_boundary(raw_path)

        # R3 structural file modifiers
        r3_list: List[str] = []
        # DOUBLE_EXTENSION (T1036.007: e.g. invoice.pdf.exe)
        if ext in _EXEC_AND_SCRIPT_EXTS and "." in stem:
            _, inner_ext = os.path.splitext(stem)
            if inner_ext in _DOC_BAIT_EXTS:
                r3_list.append("DOUBLE_EXTENSION")
        if fname.startswith(".") and len(fname) > 1:
            r3_list.append("HIDDEN_DOTFILE")
        if ext in _EXEC_AND_SCRIPT_EXTS and r2 in (
            "USER_WRITABLE_TMP", "USER_PERSIST_ZONE", "USER_HOME_DATA", "WEB_ROOT", "PROGDATA_ZONE"
        ):
            r3_list.append("EXEC_IN_DATA_ZONE")
        if stem in _SYSTEM_CORE_BINARIES and r2 not in ("OS_IMMUTABLE_SYS", "NO_PATH"):
            r3_list.append("SYSTEM_BINARY_IMPERSONATION")
        if not r3_list:
            r3_list.append("[BARE_FILE]")

        controlled_meta: Dict[str, str] = {"target_boundary": r2}
        if ext and len(ext) <= 6:
            controlled_meta["ext"] = ext
        for pat, canonical_target in _SENSITIVE_TARGET_PATTERNS:
            if pat in norm_path:
                controlled_meta["sensitive_target"] = canonical_target
                break

        r4_tokens = self._build_r4_tokens("file", [raw_path])
        return ProvFrameRecord(
            entity_type="file",
            r1_core_role=r1,
            r2_trust_boundary=r2,
            r3_op_modifiers=tuple(dict.fromkeys(r3_list)),
            r4_ref_tokens=tuple(r4_tokens) if r4_tokens else ("[NO_PATH]",),
            r5_surface_entropy=tuple(dict.fromkeys(r5_list)),
            raw_entropy_score=round(f_ent, 4),
            controlled_obj_meta=controlled_meta,
        )

    # ── NetFlowObject (100% single-record statically parsable) ────────────

    def _parse_netflow(self, label_str: str) -> ProvFrameRecord:
        cleaned, _ = sanitize_raw_label(label_str)
        raw_toks = split_os_command_tokens(cleaned)
        if raw_toks and raw_toks[0].lower() == "netflow":
            raw_toks = raw_toks[1:]
        joined = " ".join(raw_toks)

        if not joined:
            return ProvFrameRecord(
                entity_type="netflow",
                r1_core_role="unknown",
                r2_trust_boundary="NO_PATH",
                r3_op_modifiers=("[BARE_SOCK]",),
                r4_ref_tokens=("[NO_IP]",),
                r5_surface_entropy=("ENT_LOW",),
                raw_entropy_score=0.0,
                controlled_obj_meta={},
            )

        # Unix domain socket check
        if "/" in joined and not _RE_IPV4_PORT.search(joined):
            return ProvFrameRecord(
                entity_type="netflow",
                r1_core_role="unix_socket",
                r2_trust_boundary="UNIX_LOCAL_SOCK",
                r3_op_modifiers=("[BARE_SOCK]",),
                r4_ref_tokens=tuple(self._build_r4_tokens("netflow", raw_toks)) or ("unix_socket",),
                r5_surface_entropy=("ENT_LOW",),
                raw_entropy_score=0.0,
                controlled_obj_meta={"target_boundary": "UNIX_LOCAL_SOCK"},
            )

        # Parse src/dst IP & port endpoints
        ips: List[str] = []
        ports: List[int] = []
        for m in _RE_IPV4_PORT.finditer(joined):
            ips.append(m.group(1))
            if m.group(2):
                p = int(m.group(2))
                if 1 <= p <= 65535:
                    ports.append(p)
        # Also catch space-separated ports (e.g. "10.0.0.1 58425 192.168.1.1 443")
        if len(ports) < 2:
            for tok in raw_toks:
                if tok.isdigit():
                    p = int(tok)
                    if 1 <= p <= 65535 and p not in ports:
                        ports.append(p)

        # R1: IANA RFC 6335 service port functional class
        r1 = "unknown"
        for p in sorted(ports):
            if p in _IANA_PORT_GROUPS:
                r1 = _IANA_PORT_GROUPS[p]
                break
        if r1 == "unknown":
            sock_cls = classify_sock(cleaned, clean_parsing=True)
            if sock_cls == "port_low":
                r1 = "port_registered"
            elif sock_cls == "port_reg":
                r1 = "port_registered"
            elif sock_cls == "port_eph":
                r1 = "port_ephemeral"
            else:
                r1 = sock_cls

        # R2: RFC 1918 / 1122 / 3927 / 6890 network trust boundary
        scopes = [_classify_ip_scope(ip) for ip in ips]
        if len(scopes) >= 2:
            s_src, s_dst = scopes[0], scopes[1]
            if s_src == "LOOPBACK" and s_dst == "LOOPBACK":
                r2 = "LOOPBACK"
            elif s_src == "RFC1918_LAN" and s_dst == "PUBLIC_WAN":
                r2 = "LAN_TO_WAN_EGRESS"
            elif s_src == "PUBLIC_WAN" and s_dst == "RFC1918_LAN":
                r2 = "WAN_TO_LAN_INGRESS"
            elif "PUBLIC_WAN" in (s_src, s_dst):
                r2 = "PUBLIC_WAN"
            elif "LINK_LOCAL_MCAST" in (s_src, s_dst):
                r2 = "LINK_LOCAL_MCAST"
            elif s_src == "RFC1918_LAN" and s_dst == "RFC1918_LAN":
                r2 = "RFC1918_LAN"
            else:
                r2 = s_dst if s_dst != "UNKNOWN" else "PUBLIC_WAN"
        elif len(scopes) == 1 and scopes[0] != "UNKNOWN":
            r2 = scopes[0]
        else:
            r2 = "NO_PATH"

        # R3: 100% single-record static direction & port/subnet modifiers (NO MULTI_PORT_FANOUT!)
        r3_list: List[str] = []
        if len(ports) >= 2:
            p_src, p_dst = ports[0], ports[1]
            if p_src >= 49152 and p_dst <= 1023:
                r3_list.append("EPH_TO_PRIVILEGED")
            elif p_src <= 1023 and p_dst >= 49152:
                r3_list.append("PRIVILEGED_TO_EPH")
            elif p_src >= 49152 and p_dst >= 49152:
                r3_list.append("EPH_TO_EPH_P2P")
            elif max(p_src, p_dst) > 1023 and min(p_src, p_dst) > 1023:
                r3_list.append("NONSTD_HIGH_PORT")
        elif len(ports) == 1 and ports[0] > 1023:
            r3_list.append("NONSTD_HIGH_PORT")

        if len(ips) >= 2 and not _same_slash24(ips[0], ips[1]):
            r3_list.append("CROSS_SUBNET")

        if not r3_list:
            r3_list.append("[BARE_SOCK]")

        # R5: RFC 6335 port rarity
        r5_list = ["ENT_LOW"]
        if ports and all(p not in WELL_KNOWN_PORTS and p not in _IANA_PORT_GROUPS for p in ports):
            r5_list.append("PORT_RARE")

        # R4: normalized IP/port class lexemes
        r4_tokens: List[str] = []
        for scope in scopes[:2]:
            if scope == "LOOPBACK":
                r4_tokens.append("[LOCALHOST_IP]")
            elif scope == "RFC1918_LAN":
                r4_tokens.append("[PRIVATE_IP]")
            elif scope == "PUBLIC_WAN":
                r4_tokens.append("[PUBLIC_IP]")
        for p in sorted(ports)[:2]:
            if p in WELL_KNOWN_PORTS:
                r4_tokens.append(WELL_KNOWN_PORTS[p])
            elif p <= 1023:
                r4_tokens.append("[PORT_LOW]")
            elif p <= 49151:
                r4_tokens.append("[PORT_REG]")
            else:
                r4_tokens.append("[PORT_EPH]")

        return ProvFrameRecord(
            entity_type="netflow",
            r1_core_role=r1,
            r2_trust_boundary=r2,
            r3_op_modifiers=tuple(dict.fromkeys(r3_list)),
            r4_ref_tokens=tuple(dict.fromkeys(r4_tokens)) if r4_tokens else ("[NO_IP]",),
            r5_surface_entropy=tuple(dict.fromkeys(r5_list)),
            raw_entropy_score=0.0,
            controlled_obj_meta={"target_boundary": r2, "service_role": r1},
        )

    def _parse_fallback(self, node_type: str, label_str: str) -> ProvFrameRecord:
        cleaned, _ = sanitize_raw_label(label_str)
        r4 = self._build_r4_tokens(node_type or "unknown", split_os_command_tokens(cleaned))
        return ProvFrameRecord(
            entity_type=node_type or "unknown",
            r1_core_role="unknown",
            r2_trust_boundary="NO_PATH",
            r3_op_modifiers=("[BARE_PROC]",),
            r4_ref_tokens=tuple(r4) if r4 else ("[NO_ARG]",),
            r5_surface_entropy=("ENT_LOW",),
            raw_entropy_score=0.0,
            controlled_obj_meta={},
        )

    # ── R4 Normalization (runs AFTER R5 entropy calculation) ──────────────

    def _build_r4_tokens(self, node_type: str, raw_tokens: List[str]) -> List[str]:
        """Normalize dynamic values (GUID/HASH/TIMESTAMP/NUM/RANDOM) while keeping lexical stems & OOR flags."""
        out: List[str] = []
        for idx, tok in enumerate(raw_tokens):
            t_clean = tok.replace("\\", "/")
            # For path-like tokens, keep informative tail components (parent dir + basename stem + ext)
            if "/" in t_clean and not _RE_URL.match(t_clean):
                parts = [p for p in t_clean.split("/") if p and not (len(p) == 2 and p[1] == ":" and p[0].isalpha())]
                tail = parts[-2:] if len(parts) >= 2 else parts
                for seg in tail:
                    self._append_substituted_segment(seg, node_type, out)
            else:
                self._append_substituted_segment(t_clean, node_type, out)
            if len(out) >= SLOT_BUDGETS[4]:
                break
        return out[: SLOT_BUDGETS[4]]

    def _append_substituted_segment(self, seg: str, node_type: str, out: List[str]) -> None:
        if not seg:
            return
        # Handle random filenames/process names explicitly before sub-splitting
        stem, ext = os.path.splitext(seg)
        if _looks_random_name(seg):
            out.append("[RANDOM]")
            if ext and len(ext) <= 6 and ext[1:].isalnum():
                out.append(f"[EXT_{ext[1:].lower()}]")
            return
        # Apply Substitutor first on whole segment
        sub_tok = self.substitutor.substitute_word(seg, node_type)
        if sub_tok is not None:
            out.append(sub_tok)
            return
        # Split stem & extension for executable/script/doc files
        if ext and len(ext) <= 6 and ext[1:].isalnum() and stem and not seg.startswith("-"):
            sub_stem = self.substitutor.substitute_word(stem, node_type)
            if sub_stem is not None:
                out.append(sub_stem)
            else:
                # Split trailing digits (e.g. ctfhost2 -> ctfhost [NUM])
                m_num = re.match(r"^([a-zA-Z_-]+?)(\d+)$", stem)
                if m_num:
                    out.append(m_num.group(1).lower())
                    out.append("[NUM]")
                else:
                    out.append(stem.lower())
            out.append(f"[EXT_{ext[1:].lower()}]")
            return
        # Split key=val arguments so flag & value are both preserved
        if "=" in seg and not seg.endswith("="):
            k, v = seg.split("=", 1)
            if k:
                out.append(k.lower())
            if v:
                self._append_substituted_segment(v, node_type, out)
            return
        out.append(seg.lower())

    # ── Serialization with Hard Per-Slot Token Quota ──────────────────────

    def to_slot_token_lists(self, record: ProvFrameRecord) -> Dict[int, List[str]]:
        return {
            1: [record.r1_core_role],
            2: [record.r2_trust_boundary],
            3: list(record.r3_op_modifiers),
            4: list(record.r4_ref_tokens),
            5: list(record.r5_surface_entropy),
        }

    def serialize_with_quota(
        self,
        record: ProvFrameRecord,
        subword_fn: Optional[Callable[[str], List[str]]] = None,
        max_seq_len: Optional[int] = None,
    ) -> List[str]:
        """Serialize into `[SLOT_1] R1 ... [SLOT_5] R5` with 0% truncation on R1/R2/R3/R5.

        Only R4 (`REF_ARGUMENT`) is ever truncated if the sequence exceeds `max_seq_len`.
        """
        budget_total = max_seq_len if max_seq_len is not None else self.max_seq_len
        slots = self.to_slot_token_lists(record)

        def _expand(slot_idx: int, raw_items: List[str]) -> List[str]:
            expanded: List[str] = []
            for item in raw_items:
                if subword_fn is None or (item.startswith("[") and item.endswith("]")) or slot_idx in (1, 2, 3, 5):
                    expanded.append(item)
                else:
                    expanded.extend(subword_fn(item))
            return expanded[: SLOT_BUDGETS[slot_idx]]

        s1 = _expand(1, slots[1])
        s2 = _expand(2, slots[2])
        s3 = _expand(3, slots[3])
        s5 = _expand(5, slots[5])

        # Fixed cost: 5 slot delimiters + critical slots (R1, R2, R3, R5)
        fixed_cost = 5 + len(s1) + len(s2) + len(s3) + len(s5)
        r4_allowance = max(1, min(SLOT_BUDGETS[4], budget_total - fixed_cost))
        s4 = _expand(4, slots[4])[:r4_allowance]

        return (
            ["[SLOT_1]"] + s1
            + ["[SLOT_2]"] + s2
            + ["[SLOT_3]"] + s3
            + ["[SLOT_4]"] + s4
            + ["[SLOT_5]"] + s5
        )

    def to_symbolic_feature_tokens(self, record: ProvFrameRecord) -> List[str]:
        """Extract symbolic closed-slot + pairwise interaction tokens for ProvFrame-Symbolic baseline."""
        feats = [
            f"TYPE:{record.entity_type}",
            f"R1:{record.r1_core_role}",
            f"R2:{record.r2_trust_boundary}",
            f"R1xR2:{record.r1_core_role}|{record.r2_trust_boundary}",
        ]
        for m in record.r3_op_modifiers:
            feats.append(f"R3:{m}")
            feats.append(f"R1xR3:{record.r1_core_role}|{m}")
        for e in record.r5_surface_entropy:
            feats.append(f"R5:{e}")
            feats.append(f"R2xR5:{record.r2_trust_boundary}|{e}")
        return feats
