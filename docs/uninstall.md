---
title: "Uninstall"
description: "How to remove Worthless cleanly: your keys are restored before anything is deleted."
---

# Uninstall

Removing Worthless is the exact reverse of installing it: **your keys are written back to your `.env` files before anything is deleted.** This page lists the few cases where that can't happen, and what to do.

**First, check that you have version 0.3.19 or newer.** Older versions delete the key of any project you moved or deleted, without stopping.

```bash
worthless --version
```

If it is older, upgrade it the way you installed it:

```bash
uv tool install --upgrade "worthless>=0.3.19"   # worthless.sh installer, or uv
pipx upgrade worthless                          # pipx
pip install --upgrade "worthless>=0.3.19"       # pip, in the same environment
```

Run `worthless --version` again. **Do not continue until it says 0.3.19 or newer.**

Then:

```bash
worthless uninstall
```

That single command:

1. **Restores every locked `.env`** to its real key, undoing the lock (the proxy `BASE_URL` line Worthless added is removed too, and one you already had gets your value back; for keys locked with v0.3.16 or earlier, which kept no copy, it gets the vendor's address where that is safe, or is removed, and uninstall says which).
2. **Reverts your OpenClaw config** — provider entries are restored to point back at the real provider with the real key.
3. **Stops the running proxy daemon** (default port `8787`) if one is up.
4. **Deletes `~/.worthless/`** (the local database and encryption key) and the encryption key held in your OS keychain.

The order matters: Worthless **restores everything first, verifies it succeeded, then wipes.** If any recoverable key cannot be put back, it stops *before* the wipe — so an uninstall never strands a key it was able to recover. Projects it already restored stay restored: their `.env` has the real key back, and their Worthless records are gone.

**Check the count it prints.** `2 .env file(s) restored` should match the number of `.env` files you locked. The count covers this run only: if an earlier run stopped after restoring some files, the retry counts only the rest. If `~/.worthless/worthless.db` was deleted, uninstall finds no keys, prints `0 .env file(s) restored`, and still finishes. Those keys cannot be recovered: rotate them at your provider.

## Flags

| Flag | What it does |
|------|--------------|
| `--yes` | Skip the confirmation prompt. Use this in scripts, CI, and agents. In a non-interactive shell, uninstall refuses without `--yes` rather than guess. |
| `--force` | Proceed even when the install is broken or a key can't be restored. This **widens what gets wiped**: it still restores every key it can, and destroys the ones it can't, including keys of projects you moved or deleted. |

## When the install is broken

If `~/.worthless/` is damaged (the encryption key is gone, or the database is corrupted), the locked keys can no longer be reconstructed. Uninstall refuses and tells you so, instead of crashing:

```bash
$ worthless uninstall
Can't read this Worthless install (WRTLS-118 (ORPHANED_SHARD_DATA)). It looks broken, so keys can't be restored.
Re-run with --force to wipe the remains anyway — your real keys are unrecoverable from here; rotate them at your provider.
```

```bash
$ worthless uninstall --force
--force: could not restore keys (broken install: …); wiping the remains anyway. Rotate your keys at the provider.
Worthless uninstalled. 0 .env file(s) restored to their real keys; keychain entry and ~/.worthless removed.
```

**`--force` on a broken install does not recover your keys.** It cleans the machine; the keys themselves are lost and must be rotated at the provider.

## When a project was moved or deleted

If a locked `.env` is no longer where you locked it, its key may still be rescued. Uninstall stops before changing anything, names each key, and exits `103`:

```bash
$ worthless uninstall
WRTLS-103: uninstall stopped. Nothing was changed.

These keys can still be rescued, and uninstalling now would destroy them:
  openai-f0b59093   its project moved or was deleted: /Users/you/b/.env
```

- **You moved the project:** put it back at that path and run `worthless uninstall` again. You can move it afterwards.
- **You deleted the project and don't need the key:** run `worthless revoke --alias <name>` for that key, then uninstall again. This destroys the stored half for good. It asks first; scripts need `--yes`.

- **You have a key that lost its link** (a bug in v0.3.7 to v0.3.14): uninstall stops for that too. Keep `~/.worthless`. Getting these keys back is being built.

`--force` skips this check and destroys those keys.

**One case does not stop:** the same key is also locked in another project that is still in place. Uninstall restores it there, skips the missing file with a warning, and finishes. If you moved that project, its `.env` keeps a value that no longer works: copy the real key into it.

## Diagnose first

Not sure what state you're in? `worthless doctor` tells you, and points at the fix:

```bash
worthless doctor          # human-readable
worthless doctor --json   # machine-readable, for agents
```

If the encryption key is gone or the database is corrupted, both report the problem. If `worthless.db` is missing, doctor run outside your projects says `No issues found`. Run it inside a locked project and it warns that the key's record is missing.

## Exit codes

For scripts and agents:

| Code | Meaning |
|------|---------|
| `0` | Uninstall completed, there was nothing to uninstall, or you answered no at the prompt. |
| `1` | Refused — a non-interactive shell without `--yes`, a key that could not be restored, or a broken install without `--force`. |
| `73` | Uninstall completed, but reverting the OpenClaw config partially failed — check `openclaw.json`. |
| `103` | Stopped before changing anything — a key could still be rescued. The output names it. Version 0.3.19 and newer. |

## The MCP server is separate

If you added the Worthless MCP server to your editor, that's a `worthless` entry *you* hand-added to its MCP config. Uninstall **auto-detects and names** your Claude Code (`.mcp.json` or `~/.claude.json`) or Cursor (`~/.cursor/mcp.json`) config when it holds one, and **by default never edits it** — that file holds your other MCP servers too.

To have uninstall clean it up for you, opt in:

```bash
worthless uninstall --remove-mcp
```

That deletes **only** the Worthless entry. Your other MCP servers and every other key keep their exact values, the original is saved next to it as `<config>.worthless.bak`, and the rewrite is atomic — a symlinked or unparsable config is refused untouched. Note the file is re-serialized when we edit it: your indent width is preserved, but compact nested objects get expanded onto separate lines. (Nothing is touched at all when there's no Worthless entry to remove.) Without the flag, remove the `worthless` entry yourself. (Windsurf and other editors aren't auto-scanned — remove the entry there by hand.) The [uninstall contract](/uninstall-contract/) has the full accounting.

## See also

- [Recovery](/recovery/) — what to do if your `.env` was corrupted or deleted (Worthless does not back it up).
- [Uninstall contract](/uninstall-contract/) — the line-by-line list of everything Worthless installs and exactly how uninstall removes or restores each item.
