# AI Coding Agent & Developer Toolchain Footprints

This document consolidates Root's research on filesystem storage patterns, caches, and background processes created by AI coding agents and modern developer toolchains.

> [!IMPORTANT]
> **Privacy Invariant**: Root inspects paths, sizes, timestamps, inodes, and permissions only. It never reads or logs conversation transcripts, session histories, authentication tokens, or private source code.

---

## 1. AI Coding Agents

| Agent | Common Storage Locations | Strictly Protected (Never Touch) | Dormant / Reclaimable Candidates |
|---|---|---|---|
| **Google Antigravity** | `~/.gemini/antigravity/`, `~/.gemini/antigravity-cli/` | `oauth_creds.json`, `transcript*.jsonl`, active `brain/<uuid>/` | Closed `brain/<uuid>/scratch/`, stale `log/cli-*.log`, truncated `.system_generated/steps/*/output.txt` |
| **Claude Code** | `~/.claude/`, `~/.claude.json` | `sessions/*.json`, `sessions/*.key`, `~/.claude.json` | Empty `~/.claude/session-env/<uuid>/` trees, old shell snapshots |
| **OpenAI Codex CLI** | `~/.codex/` | Auth/config files, active session transcripts | Ephemeral sandboxes, rotated diagnostic logs |
| **Gemini CLI** | `~/.gemini/` | `oauth_creds.json`, user settings, checkpoints | Rotated CLI logs, temporary caches |
| **Aider** | `.aider*` in project roots | `.aider.chat.history.md`, `.aider.input.history` | `.aider.tags.cache.v3` (rebuildable AST cache, `UserConfirmRequired`) |

---

## 2. Developer Toolchains & Background Processes

| Toolchain | Typical Artifacts | Protection / Safety Notes |
|---|---|---|
| **Rust / Cargo** | `target/`, `~/.cargo/registry/cache/` | `target/` is `UserConfirmRequired` (upgraded to `StrictlyProtected` if enclosing Git repo is dirty); registry cache tarballs are `SafeRecoverable`. |
| **Node.js / npm** | `node_modules/`, `~/.npm/_cacache/`, `.next/`, `dist/` | Project `node_modules/` and build dirs require Git-clean verification; `_cacache/` is `SafeRecoverable`. |
| **pnpm** | `~/.local/share/pnpm/store/`, `.pnpm-store/` | **Strictly Protected (`ProposedAction::Ignore`)** — content-addressable hard-link store shared across projects (`st_nlink > 1`). |
| **Python** | `.venv/`, `venv/`, `__pycache__/`, `~/.cache/pip/` | Virtual environments require confirmation; `~/.cache/pip/` wheels are `SafeRecoverable`. |
| **Git** | `.git/`, worktrees | Never modify `.git/`. Any dirty working tree (`git status --porcelain` non-empty) upgrades enclosed build artifacts to `StrictlyProtected`. |
| **LSP & Dev Servers** | `rust-analyzer`, `tsserver`, `pyright`, Vite, Next.js | Orphaned detection requires multi-factor corroboration (`PPID == 1`, `tty_nr == 0`, dev signature, no active parent session). Never assume `PPID == 1` alone means abandoned. |
