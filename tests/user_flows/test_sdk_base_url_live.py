"""Real SDK -> ``*_BASE_URL`` -> real proxy on a real port -> billed (WOR-784, WOR-1033).

``tests/test_base_url_transit.py`` proves the SDKs honour ``*_BASE_URL`` in-process:
its own rules engine, no lifespan, no socket. That wiring can write a ``spend_log``
row the real daemon would not (see ``test_requests_proxied_live.py``), so it cannot
prove billing — and it hand-picked the Anthropic base URL, so it never saw what
``lock`` actually writes (WOR-1033: ``/<alias>/v1`` + the SDK's own ``/v1/messages``).

Here everything is real except the provider: the ``worthless`` console script as
its own process on a free port, a real ``lock`` that rewrites the ``.env``, and the
official ``openai`` / ``anthropic`` SDKs configured only by the env vars ``lock``
wrote. The upstream is a local server so the test stays hermetic.

Failure messages report lengths only — never ``.env`` contents, shards or keys.
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest

from tests.user_flows.helpers import free_port, worthless_bin
from tests.user_flows.test_requests_proxied_live import (
    _TIMEOUT_BUDGET,
    _TIMEOUT_S,
    _await_proxied,
    _counters,
    _health,
)

pytestmark = [
    pytest.mark.user_flow,
    pytest.mark.wheel_artifact,
    pytest.mark.timeout(_TIMEOUT_BUDGET),
]

# Obviously fake: must not look like a real provider key to secret scanners.
_REAL_KEYS = {
    "openai": "sk-test-FAKE-wor1033-openai-000111222333444555",
    "anthropic": "sk-test-FAKE-wor1033-anthropic-000111222333444",
}
_UPSTREAM_PATH = {
    "openai": "/openai/v1/chat/completions",
    "anthropic": "/anthropic/v1/messages",
}

_MSG = {
    "id": "msg_test",
    "type": "message",
    "role": "assistant",
    "model": "claude-test",
    "content": [{"type": "text", "text": "ok"}],
    "stop_reason": "end_turn",
    "stop_sequence": None,
    "usage": {"input_tokens": 5, "output_tokens": 2},
}
_CHAT = {
    "id": "chatcmpl-test",
    "object": "chat.completion",
    "created": 0,
    "model": "gpt-4o-mini",
    "choices": [
        {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}
    ],
    "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7},
}


def _anthropic_sse() -> bytes:
    start = {**_MSG, "content": [], "usage": {"input_tokens": 5, "output_tokens": 0}}
    events = [
        {"type": "message_start", "message": start},
        {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "ok"}},
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": None},
            "usage": {"output_tokens": 2},
        },
        {"type": "message_stop"},
    ]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


class _Provider(http.server.BaseHTTPRequestHandler):
    """Answers OpenAI chat and Anthropic messages (incl. SSE) with billable ``usage``."""

    seen: list[tuple[str, str]] = []  # (path, credential header)

    def do_POST(self) -> None:  # noqa: N802 — BaseHTTPRequestHandler API
        length = int(self.headers.get("content-length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        cred = self.headers.get("x-api-key") or self.headers.get("authorization") or ""
        type(self).seen.append((self.path, cred))
        if not self.path.endswith("/messages"):
            payload, ctype = json.dumps(_CHAT).encode(), "application/json"
        elif body.get("stream"):
            payload, ctype = _anthropic_sse(), "text/event-stream"
        else:
            payload, ctype = json.dumps(_MSG).encode(), "application/json"
        self.send_response(200)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args: object) -> None:  # noqa: A003 — silence the test log
        return


def _env_value(body: str, name: str) -> str:
    return next(
        (ln.split("=", 1)[1].strip() for ln in body.splitlines() if ln.startswith(f"{name}=")),
        "",
    )


def _call_sdk(sdk: str, stream: bool) -> str:
    """One call through the official SDK, configured only by the environment."""
    if sdk == "openai":
        import openai

        with openai.OpenAI() as client:
            resp = client.chat.completions.create(
                model="gpt-4o-mini", messages=[{"role": "user", "content": "hi"}]
            )
        return resp.choices[0].message.content or ""
    import anthropic

    with anthropic.Anthropic() as client:
        kwargs = {
            "model": "claude-test",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hi"}],
        }
        if stream:
            with client.messages.stream(**kwargs) as s:
                return s.get_final_text()
        msg = client.messages.create(**kwargs)
    return msg.content[0].text


@pytest.mark.parametrize(
    ("sdk", "stream"),
    [("openai", False), ("anthropic", False), ("anthropic", True)],
    ids=["openai", "anthropic", "anthropic-stream"],
)
def test_sdk_via_base_url_is_proxied_and_billed_by_real_daemon(
    sdk: str, stream: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = worthless_bin()
    if not binary.exists():  # pragma: no cover — depends on how the venv was built
        pytest.skip(f"no worthless console script at {binary}")

    _Provider.seen = []
    upstream_port = free_port()
    proxy_port = free_port()
    upstream = http.server.HTTPServer(("127.0.0.1", upstream_port), _Provider)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    var = sdk.upper()
    upstream_url = f"http://127.0.0.1:{upstream_port}/{sdk}/v1"
    home = tmp_path / "home"
    (home / ".worthless").mkdir(parents=True)
    (home / ".worthless" / "providers.toml").write_text(
        f'[provider.local{sdk}]\nurl = "{upstream_url}"\nprotocol = "{sdk}"\n',
        encoding="utf-8",
    )
    proj = home / "proj"
    proj.mkdir()
    env_file = proj / ".env"
    env_file.write_text(
        f"{var}_API_KEY={_REAL_KEYS[sdk]}\n{var}_BASE_URL={upstream_url}\n", encoding="utf-8"
    )

    env = {k: v for k, v in os.environ.items() if not k.startswith("WORTHLESS_")}
    env.update(
        {
            "HOME": str(home),
            "WORTHLESS_HOME": str(home / ".worthless"),
            "WORTHLESS_KEYRING_BACKEND": "null",
            "WORTHLESS_PORT": str(proxy_port),
            "NO_COLOR": "1",
        }
    )

    proxy = subprocess.Popen(  # noqa: S603
        [str(binary), "up", "--port", str(proxy_port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert _health(proxy_port, time.monotonic() + _TIMEOUT_S), "proxy never came up"

        locked = subprocess.run(  # noqa: S603
            [str(binary), "lock", "--env", str(env_file), "--adopt"],
            env=env,
            capture_output=True,
            text=True,
            timeout=_TIMEOUT_S,
            check=False,
        )
        body = env_file.read_text(encoding="utf-8")
        base_url = _env_value(body, f"{var}_BASE_URL")
        shard_a = _env_value(body, f"{var}_API_KEY")
        assert f"127.0.0.1:{proxy_port}" in base_url, (
            f"lock did not point {var}_BASE_URL at the proxy (rc={locked.returncode}, "
            f"stdout {len(locked.stdout)} chars, stderr {len(locked.stderr)} chars)"
        )
        assert shard_a and shard_a != _REAL_KEYS[sdk], "lock should replace the key with shard-A"
        assert _counters(proxy_port) == (0, 0), "counters should start at zero"

        # Exactly what a user's app sees after `lock`: the two vars from .env.
        monkeypatch.setenv(f"{var}_API_KEY", shard_a)
        monkeypatch.setenv(f"{var}_BASE_URL", base_url)
        assert _call_sdk(sdk, stream) == "ok"
        proxied, billed = _await_proxied(proxy_port, 1)
    finally:
        upstream.shutdown()
        proxy.terminate()
        try:
            proxy.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proxy.kill()

    assert len(_Provider.seen) == 1, f"upstream should see one call, saw {len(_Provider.seen)}"
    path, cred = _Provider.seen[0]
    assert path == _UPSTREAM_PATH[sdk], f"upstream path {path!r} != {_UPSTREAM_PATH[sdk]!r}"
    assert _REAL_KEYS[sdk] in cred, "upstream must receive the reconstructed real key"
    assert shard_a not in cred, "shard-A must never reach the provider"
    assert (proxied, billed) == (1, 1), (
        "one accepted SDK call through the real daemon must be proxied AND billed; "
        f"got requests_proxied={proxied}, requests_billed={billed}"
    )
