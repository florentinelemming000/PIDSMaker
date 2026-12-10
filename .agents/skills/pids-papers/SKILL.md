---
name: pids-papers
description: Access, sync, and analyze provenance-based intrusion detection (PIDS) research papers from the linked Google Drive folder "PIDS-papers" alongside the PIDSMaker codebase, and generate structured paper-vs-code breakdown cards under notes/papers/.
---
# PIDS-papers & PIDSMaker Research Workflow

## Linked Resources

- **Google Drive Paper Folder (`PIDS-papers`)**:
  - Folder ID: `1guOFAIV1XKoc6nmoLImiHTRF1oC0vGgs`
  - URL: `https://drive.google.com/drive/folders/1guOFAIV1XKoc6nmoLImiHTRF1oC0vGgs`
- **Local Synced Paper Cache**: `/home/antigravity/PIDS-papers` (tracked metadata snapshot also in repo at `notes/papers/manifest.json`)
- **Sync Command**: `bash scripts/sync-pids-papers.sh` (from repository root)
  - Uses `gdrive readonly ls` and `gdrive readonly download` (read-only; never mutates or deletes Drive files unless explicitly instructed by the user).
  - Run `bash scripts/sync-pids-papers.sh` at the start of paper-reading tasks in a fresh environment or whenever new papers are added to Google Drive.
- **Structured Notes & Proposals Directory**:
  - `notes/README.md` — Master index of all completed deliverables
  - `notes/papers/` — 21 standalone 8-module deep-reading reports (`01_pidsmaker.md` – `21_context_distortion_evasion.md`)
  - `notes/RESEARCH_PROPOSALS_ISSTA_ICML_ACL.md` — Literature-to-code bug mapping & 4 top-venue (ISSTA / ACL / ICML) research proposals
  - `empirical_probe/` — Read-only Python diagnostic probes & quantitative JSON/text results

## Reading PDFs

- Text-based PDFs can be extracted/searched with `pymupdf` (`import pymupdf`) or `pypdf` (`from pypdf import PdfReader`).
- Scanned/JBIG2 PDFs (e.g., `Sometimes Less is More.pdf`) or architecture figures/tables can be rendered per-page via `pymupdf` (`page.get_pixmap(dpi=150).save(...)`) and inspected visually with `view_file`.
