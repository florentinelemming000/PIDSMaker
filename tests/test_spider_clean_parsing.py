"""Phase 1A TDD suite: SPIDER-Clean lexical parsing fixes and backward compatibility."""

import ast
import csv
import glob
import os

import pytest

from pidsmaker.pretrained.data.canonical_tokens import (
    match_file_category,
    match_proc_category,
    sanitize_raw_label,
    split_os_command_tokens,
)
from pidsmaker.pretrained.data.entity_classes import (
    _extract_proc_basename,
    classify_entity,
    classify_file,
    classify_proc,
)

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CANONICAL_TOKENS_PATH = os.path.join(
    REPO_ROOT, "pidsmaker", "pretrained", "data", "canonical_tokens.py"
)
GT_ORTHRUS_ROOT = os.path.join(REPO_ROOT, "ground_truth", "orthrus")


@pytest.mark.no_database
def test_no_duplicate_keys_in_proc_categories():
    """AST-level check ensuring PROC_CATEGORIES has zero silent duplicate key overwrites."""
    tree = ast.parse(open(CANONICAL_TOKENS_PATH, encoding="utf-8").read())
    checked = False
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "PROC_CATEGORIES":
                    checked = True
                    seen = {}
                    dups = []
                    for k_node, v_node in zip(node.value.keys, node.value.values):
                        key = ast.literal_eval(k_node)
                        val = ast.literal_eval(v_node)
                        if key in seen:
                            dups.append((key, seen[key], (k_node.lineno, val)))
                        else:
                            seen[key] = (k_node.lineno, val)
                    assert not dups, f"Duplicate keys found in PROC_CATEGORIES: {dups}"
                    assert seen["msiexec"][1] == "[CAT_PKGMGR]"
                    assert seen["logd"][1] == "[CAT_SYSADMIN]"
                    assert seen["installd"][1] == "[CAT_PKGMGR]"
    assert checked, "PROC_CATEGORIES assignment not found"


@pytest.mark.no_database
def test_cadets_none_prefix_fix():
    """All 'None <cmd>' subjects in E3-CADETS must not extract 'None' as basename."""
    cadets_dir = os.path.join(GT_ORTHRUS_ROOT, "E3-CADETS")
    none_subjects = []
    for csv_path in sorted(glob.glob(os.path.join(cadets_dir, "*.csv"))):
        with open(csv_path, errors="ignore") as fh:
            for row in csv.reader(fh):
                if len(row) < 2:
                    continue
                d = ast.literal_eval(row[1])
                if "subject" in d and str(d["subject"]).startswith("None "):
                    none_subjects.append(str(d["subject"]))
    assert len(none_subjects) > 0, "Expected 'None <cmd>' subjects in E3-CADETS"

    for label in none_subjects:
        base = _extract_proc_basename(label, clean_parsing=True)
        assert base.lower() != "none", f"Failed to strip None prefix on {label!r}"

    assert classify_proc("None nginx", clean_parsing=True) == "webserver"
    assert match_proc_category("None nginx", clean_parsing=True) == "[CAT_WEBSERVER]"
    assert classify_proc("None vUgefal", clean_parsing=True) == "untrusted_exec"


@pytest.mark.no_database
def test_windows_exe_fallback_removed():
    """Untrusted Temp/AppData .exe must not collapse to win_system, while System32 csrss stays win_system."""
    trojan = r'None "C:\Users\admin\AppData\Local\Temp\ctfhost2.exe"'
    assert classify_proc(trojan, clean_parsing=True) == "untrusted_exec"
    assert classify_entity("subject", trojan, clean_parsing=True) == "untrusted_exec"

    prog_app = r'"C:\Program Files (x86)\AcmeApp\custom_updater.exe" --check'
    assert classify_proc(prog_app, clean_parsing=True) == "app_binary"

    legit_sys = r'C:\Windows\System32\csrss.exe ObjectDirectory=\Windows'
    assert classify_proc(legit_sys, clean_parsing=True) == "win_system"


@pytest.mark.no_database
def test_win32_quoted_spaces_and_case_insensitive_file_dirs():
    """Quoted Windows paths with spaces and mixed-case sensitive directories parse cleanly."""
    office_cmd = r'"C:\Program Files (x86)\Microsoft Office\Office15\WINWORD.EXE" /n "C:\Users\admin\Desktop\MissleAlert.rtf"'
    toks = split_os_command_tokens(office_cmd)
    assert toks[0].lower().endswith("winword.exe")
    assert "/n" in toks
    assert classify_proc(office_cmd, clean_parsing=True) == "office"

    # Mixed-case AppData\Roaming must resolve as sensitive persistence/user zone rather than missing
    vbs_file = r'C:\USERS\Admin\AppData\Roaming\TransBaseOdbcDriver\starter.vbs'
    cat = match_file_category(vbs_file, clean_parsing=True)
    assert cat is not None
    assert classify_file(vbs_file, clean_parsing=True) in ("user_persist", "appdata", "tmp", "script")

    # Sensitive /tmp dir beats generic extension when clean_parsing=True
    tmp_bin = "/tmp/dropper.bin"
    assert classify_file(tmp_bin, clean_parsing=True) == "tmp"


@pytest.mark.no_database
def test_backward_compat_clean_parsing_false():
    """clean_parsing=False preserves legacy SPIDER-Orig classification behavior."""
    trojan = r'None "C:\Users\admin\AppData\Local\Temp\ctfhost2.exe"'
    assert classify_proc(trojan, clean_parsing=False) == "win_system"
    assert _extract_proc_basename("None vUgefal", clean_parsing=False) == "None"


@pytest.mark.no_database
@pytest.mark.parametrize(
    "weird_label",
    [
        "",
        "   ",
        "None",
        "None None",
        '"C:\\Program Files\\unclosed quote path.exe',
        "subject \x00\x01\x02 /bin/sh -c 'echo hi'",
        "A" * 10000,
    ],
)
def test_malformed_inputs_zero_crash(weird_label):
    """Malformed, empty, unclosed-quote, control-char, and 10KB inputs never raise."""
    cleaned, _ = sanitize_raw_label(weird_label)
    assert isinstance(cleaned, str)
    _ = split_os_command_tokens(weird_label)
    c_proc = classify_proc(weird_label, clean_parsing=True)
    c_file = classify_file(weird_label, clean_parsing=True)
    assert isinstance(c_proc, str) and len(c_proc) > 0
    assert isinstance(c_file, str) and len(c_file) > 0


@pytest.mark.no_database
def test_case_and_slash_invariance():
    """Metamorphic test: case and slash transformations preserve SPIDER-Clean classification."""
    proc_variants = [
        r'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile',
        r'c:/windows/system32/windowspowershell/v1.0/POWERSHELL.EXE -NoProfile',
        r'\\?\C:\WINDOWS\SYSTEM32\WINDOWSPOWERSHELL\V1.0\PowerShell.exe -NoProfile',
    ]
    proc_classes = {classify_proc(v, clean_parsing=True) for v in proc_variants}
    assert len(proc_classes) == 1

    file_variants = [
        r'C:\Users\Admin\AppData\Local\Temp\dropper.exe',
        r'c:/users/admin/appdata/local/temp/DROPPER.EXE',
        r'\\?\C:\USERS\ADMIN\APPDATA\LOCAL\TEMP\Dropper.exe',
    ]
    file_classes = {classify_file(v, clean_parsing=True) for v in file_variants}
    assert len(file_classes) == 1
