#!/usr/bin/env bash
set -euo pipefail

FOLDER_ID="${PIDS_PAPERS_DRIVE_ID:-1guOFAIV1XKoc6nmoLImiHTRF1oC0vGgs}"
DEST_DIR="${PIDS_PAPERS_DIR:-/home/antigravity/PIDS-papers}"

if ! command -v gdrive >/dev/null 2>&1; then
  echo "[sync-pids-papers] gdrive CLI not found on PATH; skipping sync." >&2
  exit 0
fi

if ! gdrive auth status >/dev/null 2>&1; then
  echo "[sync-pids-papers] gdrive is not authenticated yet; skipping sync." >&2
  exit 0
fi

mkdir -p "$DEST_DIR"

python3 - "$FOLDER_ID" "$DEST_DIR" <<'PY'
import json
import os
import subprocess
import sys

root_id, dest_root = sys.argv[1], sys.argv[2]
manifest = []


def sync_folder(folder_id: str, rel_dir: str = "") -> None:
    res = subprocess.run(
        ["gdrive", "readonly", "ls", folder_id, "--max", "500", "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    items = json.loads(res.stdout or "[]")
    for item in sorted(items, key=lambda x: x.get("name", "")):
        file_id = item["id"]
        name = item["name"]
        mime = item.get("mimeType", "")
        rel_path = os.path.join(rel_dir, name) if rel_dir else name
        local_path = os.path.join(dest_root, rel_path)

        if mime == "application/vnd.google-apps.folder":
            os.makedirs(local_path, exist_ok=True)
            sync_folder(file_id, rel_path)
            continue

        os.makedirs(os.path.dirname(local_path), exist_ok=True)
        expected_size = int(item["size"]) if "size" in item and str(item["size"]).isdigit() else None

        if mime.startswith("application/vnd.google-apps."):
            export_map = {
                "application/vnd.google-apps.document": ("md", ".md"),
                "application/vnd.google-apps.spreadsheet": ("csv", ".csv"),
                "application/vnd.google-apps.presentation": ("pdf", ".pdf"),
            }
            if mime in export_map:
                fmt, ext = export_map[mime]
                if not local_path.endswith(ext):
                    local_path += ext
                    rel_path += ext
                print(f"[sync] Exporting {rel_path} ({fmt})...")
                subprocess.run(
                    ["gdrive", "readonly", "export", file_id, local_path, "--format", fmt],
                    check=True,
                )
        else:
            need_download = True
            if os.path.isfile(local_path) and expected_size is not None:
                if os.path.getsize(local_path) == expected_size:
                    need_download = False
            if need_download:
                print(f"[sync] Downloading {rel_path}...")
                subprocess.run(
                    ["gdrive", "readonly", "download", file_id, "--out", local_path],
                    check=True,
                )

        manifest.append(
            {
                "id": file_id,
                "name": name,
                "relpath": rel_path,
                "local_path": local_path,
                "mimeType": mime,
                "size": expected_size,
                "modifiedTime": item.get("modifiedTime"),
                "webViewLink": f"https://drive.google.com/file/d/{file_id}/view",
            }
        )


sync_folder(root_id)
manifest_path = os.path.join(dest_root, "manifest.json")
with open(manifest_path, "w", encoding="utf-8") as f:
    json.dump(
        {
            "drive_folder_name": "PIDS-papers",
            "drive_folder_id": root_id,
            "drive_folder_url": f"https://drive.google.com/drive/folders/{root_id}",
            "local_dir": dest_root,
            "file_count": len(manifest),
            "files": manifest,
        },
        f,
        ensure_ascii=False,
        indent=2,
    )
print(f"[sync] Synced {len(manifest)} files into {dest_root} (manifest: {manifest_path})")
PY
