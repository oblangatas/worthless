---
title: "Install — macOS"
description: "Native install on Apple Silicon or Intel Mac, ~90 seconds zero to working proxy."
---

# Install on macOS

Zero to working proxy in ~2 minutes on a fast network. Apple Silicon
(M1/M2/M3/M4) and Intel Macs both supported. macOS 11 (Big Sur) or
newer.

## 0. Prerequisites

```bash
# Confirm macOS version (must be 11+)
sw_vers -productVersion

# Confirm curl + bash present (default on macOS)
command -v curl bash
```

You do NOT need: Homebrew, pyenv, Python pre-installed, Xcode, sudo.
worthless's installer (`uv tool install`) bootstraps everything inside
`~/.local/`.

## 1. Install

```bash
curl -sSL https://worthless.sh | sh
```

The installer drops `uv` and `worthless` into `~/.local/bin/`. **No
keychain popups during install** — the keychain is only touched when
you first lock a key (step 3).

## 2. Verify install

```bash
worthless --version
```

Expected output:

```text
worthless 0.3.8
```

If you see "command not found", `~/.local/bin` isn't on your PATH yet.
The installer printed activation hints for your shell. Either restart
your terminal or run the suggested `export PATH=...` line.

## 3. First lock — expect ONE keychain popup

```bash
cd /path/to/your/project   # one with .env
cat .env
# OPENAI_API_KEY=<your-real-openai-key-here>

worthless
```

What happens:
1. worthless detects the API key in `.env`
2. Prompts: `Lock these keys? [y/N]:` — type `y`
3. **macOS Keychain popup appears once** — it asks whether worthless
   can access "fernet-key" — click **"Always Allow"**
4. Key is split: shard A stays in `.env` (decoy), shard B encrypted in
   `~/.worthless/`
5. `.env` is rewritten (see [README — what `worthless lock` does](/install/#what-worthless-lock-does-to-your-env)) and the proxy spawns on `127.0.0.1:8787`

**Subsequent runs of `worthless` produce zero popups.** The "Always
Allow" you clicked grants the binary permanent ACL trust.

## 4. Point your app at the proxy

If your app already reads `.env` (most do via `dotenv` /
`python-dotenv` / Next.js / etc.), **nothing changes in your code**.
The OpenAI/Anthropic SDK picks up `OPENAI_BASE_URL` automatically and
routes through `127.0.0.1:8787`.

If your app loads env vars another way, point it explicitly:

```python
from openai import OpenAI
client = OpenAI()  # reads OPENAI_API_KEY + OPENAI_BASE_URL from .env
```

## 5. Verify it actually works

See [README — Verify it works](/install/#verify-it-works) for the
SDK snippet. Same on every platform.

## 6. Daily use

| You do | What survives | What you do |
|---|---|---|
| Close terminal | Proxy keeps running (background) | Nothing |
| `worthless down` | Proxy stops | `worthless up` to restart |
| Reboot Mac | **Proxy is gone** unless service installed | `worthless service start` or `worthless up` |
| Wake from sleep | Proxy keeps running | Nothing |
| Switch projects (`cd`) | Each project's `.env` has its own proxy URL | Nothing — same daemon serves all |

### Survive reboot (recommended)

Install a per-user LaunchAgent that runs foreground `worthless up`
(sidecar + proxy) at login and restarts on crash:

```bash
worthless service install    # writes ~/Library/LaunchAgents/sh.worthless.proxy.plist
worthless service status     # running + /healthz ok
```

Requires a readable Fernet key (Keychain **Always Allow** on first
lock, or file-backed `~/.worthless/fernet.key`). If install fails
with `WRTLS-102`, run `worthless doctor` before retrying.

```bash
worthless service stop       # pause without removing the agent
worthless service uninstall  # remove plist + bootout
```

Without `service install`, you must run `worthless up` manually after
every reboot.

## 7. Uninstall

**Use version 0.3.19 or newer.** Older versions delete the key of any project
you moved or deleted.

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

Then put your real keys back in every `.env` and remove Worthless's data:

```bash
worthless uninstall
```

Check that it says `uninstalled`, and that the number of `.env` files restored
matches the number you locked. Then remove the program, with the line that matches how you installed it:

```bash
uv tool uninstall worthless    # worthless.sh installer, or uv
pipx uninstall worthless       # pipx
pip uninstall worthless        # pip
```

Do not delete `~/.worthless` by hand. It holds half of each locked key, and
without it those keys cannot be recovered. If `worthless uninstall` refuses, it
keeps that folder: follow what it prints, and see [Uninstall](/uninstall/).

## Common failures

| Symptom | Cause | Fix |
|---|---|---|
| "command not found: worthless" | `~/.local/bin` not on PATH | `export PATH="$HOME/.local/bin:$PATH"` or restart terminal |
| Multiple popups during step 3 | Bug — should be 1 | File issue with `worthless --version` + `sw_vers -productVersion` |
| App gets `connection refused` on `127.0.0.1:8787` | Proxy not running | `worthless up` |
| App gets `connection refused` after reboot | Proxy died with the boot — see §6 | `worthless service start` or `worthless up` |
| `worthless service install` fails WRTLS-102 | Fernet key not readable by launchd | `worthless doctor`; ensure Keychain Always Allow or file-backed key |
| Proxy started but `/healthz` reports a different PID | Stale orphan proxy on port 8787 | `worthless down` then `worthless up` (tracked as `worthless-6gkb`) |

## What worthless does NOT defend against

- Your laptop being compromised. If an attacker has root/admin on your
  Mac, they can read shard A from `.env` AND extract the keychain
  entry AND query the proxy directly. worthless raises the bar against
  *exfiltrated `.env` files*, not local-attacker scenarios.
- "Always Allow" widens the trust zone. Once you grant it, **any
  process running as your user can read the keychain entry without
  prompting** — including a malicious dev tool you `npm install`.
  worthless is not a sandbox; it's a leak-mitigation layer.
- Non-LLM secrets. `worthless scan` only flags OpenAI / Anthropic /
  Google / xAI / OpenRouter key prefixes. Use `gitleaks` or
  `trufflehog` for general secret scanning.

## For AI agents

> Human readers can stop here — the YAML below is for AI agents.

Schema documented in [agent-schema.md](/install/agent-schema/).

```yaml
schema_version: 1
platform: macos
commands:
  install: "curl -sSL https://worthless.sh | sh"
  verify: "worthless --version"
  first_lock: "worthless"
  proxy_restart: "worthless service start"
  service_install: "worthless service install --yes"
  service_status: "worthless --json service status"
expectations:
  install_succeeds_silently: true
  first_lock_keychain_popups: 1
  first_lock_requires_human_interaction: true   # popup needs "Always Allow" click — agent must hand back to human
  subsequent_command_keychain_popups: 0
  proxy_starts_automatically_on_lock: true
  proxy_survives_reboot: true   # after `worthless service install`; false without it
proxy:
  url_template: "http://127.0.0.1:8787/<alias>/v1"
  port: 8787
service_install:
  command: "worthless service install --yes"
  verify: "worthless --json service status"   # expect state=running, healthy=true
  uninstall: "worthless service uninstall --yes"
limitations:
  - "Without service_install, manual `worthless up` after every reboot"
  - "First-lock popup requires user to click Always Allow"
  - "uv tool uninstall removes only the program. Run `worthless uninstall` (0.3.19 or newer) first: it restores your keys"
```
