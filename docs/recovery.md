---
title: "Recovery"
description: "How to recover when your .env is corrupted, deleted, or overwritten."
---

# Recovery

Worthless does not back up your `.env` file. Locking replaces the real key in `.env` with shard A (which looks like a real key) and stores shard B in the local database; if your `.env` is corrupted, deleted, or overwritten, Worthless cannot reconstruct it for you. Keep your own backup — a password manager, an encrypted secrets vault, or a private file kept outside the repo all work. If you have replacement bytes ready, `worthless restore <path>` reads them from stdin and writes them atomically to the target file (e.g. `cat saved.env | worthless restore .env`); this only restores file contents, it does not regenerate keys.

## If your `.env` may have leaked

This is a different problem than file corruption above — your `.env` is intact, but you're worried a copy of it (git history, a CI log, a shared screenshot) got out. A locked `.env` holds shard A, which is useless without shard B on your machine. But it is the *live* half: anyone who can also reach your proxy can spend through it, up to your spend cap, until you swap it.

**Swap the half: unlock, then lock again.** Run both in the project folder, or pass `--env <path>` to both:

```bash
worthless unlock
worthless lock
```

- `worthless unlock` writes the real key back into `.env`, deletes the stored shard B, and adds the old shard A to the retired list.
- `worthless lock` splits the key again with fresh randomness, so the new shard A in `.env` is different from the leaked one.

After that, the leaked shard A no longer works. It does not match the new shard B, so the proxy refuses it with a 401. Because it is on the retired list, the proxy also logs `decoy bearer token detected for alias '<alias>'` when someone tries it — see the [retired-key tripwire](/security/#retired-key-tripwire-decoy). A running proxy picks up the retired list on its next periodic refresh; you don't need to restart it.

**`worthless lock` on its own does not swap anything.** On a `.env` that is already locked it leaves the key as it is and reports it as still protected, so the leaked shard A stays live.

Before you start:

- **Run the two commands back to back.** Between them your `.env` holds the real key in plain text. Don't commit, copy, or share it in that window.
- **Is the same key locked in more than one `.env`?** Unlock every `.env` that holds it before you lock again. The old shard A is retired only when the last `.env` using it is unlocked; while another copy is still locked, `lock` reuses that same shard A.
- **Anything that copied the old value needs the new one.** A deployed copy of the `.env`, a CI secret, or a running app that read the value at startup still holds the old shard A and will now get 401s. Give it the new value from `.env` and restart it.

What this does not do:

- **It does not change your real provider key.** Worthless cannot revoke or replace a key at OpenAI, Anthropic, or any other provider. If the real key itself may have leaked — it sat in a `.env` before you first locked it, it is in git history from before Worthless, or the `.env` leaked while it was unlocked — rotate it at the provider: create a new key there, run `worthless unlock`, replace the old key in `.env` with the new one, run `worthless lock`, then delete the old key at the provider.
- **It does not undo anything that already happened.** Requests made with the leaked shard A before the swap went through; they were limited by your spend cap and rules, not by the swap.

You don't need to know whether the leak was real. If in doubt, swap — it is two commands, and it stops further use of the leaked half from that point on.
