---
title: "Uninstall contract"
description: "Exactly what Worthless puts on your machine, and exactly how uninstall removes or restores each item — auditable line by line."
---

# Uninstall contract

Worthless asks you to read its installer before you run it. The uninstaller earns the same trust: **everything Worthless puts on your machine is listed here, with exactly how `worthless uninstall` removes or restores it.** Hand this page to your AI alongside the source and ask it to confirm the two match.

## The ordering guarantee

Uninstall always runs in this order:

1. **Restore all** — reconstruct the real key for every locked `.env` and write it back.
2. **Verify** — confirm every recoverable key was actually restored.
3. **Wipe all** — only now delete the local state and keychain entry.

If step 2 finds a recoverable key that didn't restore, uninstall **stops before any deletion** (override with `--force`, which accepts the loss). A wipe can never run ahead of a successful restore, so uninstall cannot shred a key it was able to recover.

## What gets installed, and how it's removed

| Artifact | Created by | Removed / restored by uninstall |
|----------|-----------|----------------------------------|
| Real API key in your project `.env` | `worthless lock` replaces it with shard A (which looks like a real key) | **Restored** — the real key is written back. For keys locked with this version the `.env` is returned to its pre-lock state: the proxy `BASE_URL` line is removed, or gets back the value you had before lock. Keys locked with v0.3.16 or earlier kept no copy, so the line gets the vendor's address where that is safe, or is removed, and uninstall says which |
| Shard B + enrollment rows + spend log | `worthless lock`, stored in `~/.worthless/worthless.db` | **Deleted** — the entire `~/.worthless/` directory is removed |
| Encryption (Fernet) key in your OS keychain | First `worthless lock` | **Deleted** — removed from the keychain |
| `~/.worthless/fernet.key` (legacy file, pre-keyring installs only) | Older installs | **Deleted** — removed with `~/.worthless/` |
| `~/.worthless/.bootstrapped` marker | First run | **Deleted** — removed with `~/.worthless/` |
| OpenClaw provider entries in `openclaw.json` | `worthless lock` rewrites them to route through the proxy | **Restored** — put back to point at the real provider with the real key |
| Running proxy daemon (default port `8787`) | `worthless up` / `worthless wrap` | **Stopped** before the wipe |
| launchd / systemd service unit (auto-start on boot/login) | `worthless service install` | **Removed** (best-effort, before the wipe) so it can't relaunch the proxy and recreate `~/.worthless` |

## What uninstall does NOT do

Honesty matters as much as the removal itself:

- **It does not back up your `.env`.** Restore happens during uninstall, but Worthless keeps no separate copy. If your `.env` was already corrupted or deleted, see [Recovery](/recovery/).
- **It cannot recover keys from a broken install.** If the encryption key or database is already gone, the keys are unreconstructable: rotate them at the provider. With the encryption key gone or the database corrupted, uninstall refuses until you pass `--force`. With the database file missing, it does not refuse: it prints `0 .env file(s) restored` and removes the rest.
- **It does not touch anything it didn't install.** Providers you manage yourself, unrelated files, and other tools' config are left untouched. Uninstall only reverses what `worthless lock` did.
- **It does not remove the `worthless` program itself.** `worthless uninstall` clears Worthless's *state*; the installed binary stays so you can reinstall or re-lock without re-downloading. Remove it separately with `uv tool uninstall worthless` (or `pipx uninstall worthless`). The `curl worthless.sh/uninstall | sh` one-liner does both — state *and* binary — in one shot, since a website-channel user shouldn't need to know about uv. It runs the copy that uv or pipx installed, never one installed with pip, and that copy must be 0.3.19 or newer: older versions delete the key of a project you moved or deleted. `worthless --version` can show a different copy, so check this one with `uv tool list` or `pipx list`. If you have more than one copy, run `worthless uninstall` instead. See [Uninstall](/uninstall/).
- **It does not remove the Worthless MCP server from your editor — unless you ask it to.** By default the `worthless` entry in your editor's MCP config is yours to remove: uninstall never edits editor configs, since they hold your other MCP servers. Pass **`--remove-mcp`** to opt in to surgical removal — only entries declaring `worthless-mcp` are deleted, every other server and key keeps its exact value, the original is backed up as `<config>.worthless.bak`, and the rewrite is atomic (a symlinked or malformed config is refused untouched, byte-for-byte). Editing does re-serialize the file: your indent width is preserved, but compact nested objects expand onto separate lines — the backup holds the original bytes. Either way it **names the file** when it finds one: it scans your Claude Code (`.mcp.json`, `~/.claude.json`) and Cursor (`~/.cursor/mcp.json`) configs — parsing only their `mcpServers` blocks, so nothing else in those files is read. (Windsurf and other editors aren't auto-scanned — check those yourself.) Running the server via `npx worthless-mcp` also leaves a `uv`-cached Python env; `uv` is a shared tool, so uninstall doesn't touch it — reclaim the space with `uv cache clean` if you want it back.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Uninstall completed, there was nothing to uninstall, or you answered no at the prompt. |
| `1` | Refused — a non-interactive shell without `--yes`, a key that could not be restored, or a broken install without `--force`. |
| `73` | Uninstall completed, but reverting the OpenClaw config partially failed — check `openclaw.json`. |
| `103` | Stopped before changing anything — a key could still be rescued. The output names it. Version 0.3.19 and newer. |

## Verify it yourself

```bash
worthless uninstall --help
```

The command is implemented in `src/worthless/cli/commands/uninstall.py` — read it against this table.

## See also

- [Uninstall](/uninstall/) — the step-by-step guide.
- [Recovery](/recovery/) — recovering a `.env` Worthless can't reconstruct.
