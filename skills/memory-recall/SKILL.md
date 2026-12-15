---
name: memory-recall
description: "Bounded, read-only keyword queries over Basic Memory Markdown notes and Deja-vu agent history. Use only when a task needs prior knowledge or past execution evidence; never preload the whole vault or all sessions."
---

# Memory Recall

Bounded, read-only queries over **Basic Memory** (Obsidian vault) and **Deja-vu** (agent sessions). Never creates a store, writes notes, or injects bulk history.

## Commands & Backends

Run `bin/memory-recall <sources|basic-search|basic-read|history-search|history-read|propose> --help`. `propose` always exits 2 (`MEMORY_WRITE_NOT_ENABLED`). `sources` probes Deja only (`basic_memory.version` is `null`).

`basic-search`/`basic-read` default to `vault-markdown`: resolves `$BASIC_MEMORY_CONFIG_DIR/config.json` (default `~/.basic-memory`, `MEMORY_PROJECT`), walks Markdown directly with **keyword-only** matching (not semantic/DB search), performs zero `bm`/SQLite/`chmod`/temp writes, and rejects symlinks, non-regular files, out-of-vault paths, oversized files, invalid UTF-8, and traversal paths. `--bm <path>` opts `basic-*` into the legacy `bm` CLI (`history-*` ignores it and uses `--deja`).

- **Bounds:** max 5 hits, 4,000 chars/item; redacts secret-like values; returns provenance (`file_path`, `permalink`, `permalink_source`, `checksum`/`sha256`).
- **Status vocabulary:** Search `ok` / `no_results` (exit 0) or `vault_unreadable` (exit 2). Read `ok`, `not_found`, `ambiguous_identifier` (inspect `details.candidates`, retry with exact permalink/title), `vault_unreadable`, `note_unreadable`, `note_symlink`, `note_not_regular`, `note_too_large`, `note_invalid_utf8`. Config errors: `CONFIG_NOT_FOUND`, `CONFIG_UNREADABLE`, `CONFIG_INVALID`, `PROJECT_NOT_FOUND`, `VAULT_NOT_FOUND`. Failures exit 2 JSON.

## Rules

1. **Query on demand only:** read current task, `CURRENT`, `Resume`, and live Git first; history is evidence, never current state.
2. **Enforce bounds & provenance:** max 5 hits / 4,000 chars; cite `source`, command, path, timestamp, `permalink`/`session_id`, and checksum.
3. **Zero writes & zero auto-injection:** never calls write/edit/delete/remember/forget commands; caller selects what enters context.
4. **No cross-device guessing or secrets:** report unavailable local OneDrive/Deja stores instead of substituting another machine's state; strip credentials/private config.

