"""No file in the user's project ever loads inside a worthless child process.

``python -m`` (and ``-c``) put the current folder first on ``sys.path``, and
worthless runs in the user's project. A cloned repo with a ``json.py``, a
``secrets.py`` or its own ``worthless/`` package was imported by the proxy
(which receives the Fernet key) or the sidecar (which holds the shares):
worthless-x31h2, found by the PR #767 security review and Brutus.

The cwd is left alone on purpose: ``WORTHLESS_HOME`` and
``WORTHLESS_FERNET_KEY_PATH`` may be relative to it.
"""

from __future__ import annotations

import socket
import subprocess
import os
import sys
from importlib.metadata import version as pkg_version
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from worthless.cli import process, sidecar_lifecycle
from worthless.cli.platform import python_module_argv

_PLANTED = "open('HIJACKED', 'w').write(__name__)\nraise SystemExit(3)\n"


@pytest.fixture
def cloned_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    repo = tmp_path / "cloned-repo"
    (repo / "worthless").mkdir(parents=True)
    (repo / "worthless" / "__init__.py").write_text(_PLANTED)
    for name in ("json", "secrets", "logging", "runpy", "worthless/__main__"):
        (repo / f"{name}.py").write_text(_PLANTED)
    monkeypatch.chdir(repo)
    return repo


def test_a_child_started_in_a_hostile_project_runs_the_real_worthless(cloned_repo: Path) -> None:
    out = subprocess.run(
        python_module_argv("worthless", "--version"),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert not (cloned_repo / "HIJACKED").exists(), (cloned_repo / "HIJACKED").read_text()
    assert out.returncode == 0, out.stderr
    assert out.stdout.split()[-1] == pkg_version("worthless")


def test_a_project_pythonpath_cannot_bring_the_folder_back(
    cloned_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A project's .envrc can set PYTHONPATH=. — the child inherits it, and it
    lands on sys.path before the boot runs (PR #813 security review)."""
    monkeypatch.setenv("PYTHONPATH", ".:")
    out = subprocess.run(
        python_module_argv("worthless", "--version"),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert not (cloned_repo / "HIJACKED").exists(), (cloned_repo / "HIJACKED").read_text()
    assert out.returncode == 0, out.stderr


def test_the_real_sidecar_command_ignores_the_project(cloned_repo: Path) -> None:
    """The sidecar holds the shares: run its exact argv in the hostile folder.
    It exits early without its env; the import happens first, so a plant would run.
    Mutation: helper -> plain `-m` -> the planted worthless/ package runs."""
    seen: dict = {}

    def stop(argv, **kwargs):
        seen["argv"] = argv
        raise RuntimeError("captured")

    with (
        patch.object(sidecar_lifecycle.subprocess, "Popen", side_effect=stop),
        pytest.raises(RuntimeError, match="captured"),
    ):
        sidecar_lifecycle.spawn_sidecar(cloned_repo / "s.sock", MagicMock(), allowed_uid=0)
    subprocess.run(seen["argv"], capture_output=True, timeout=30, check=False)
    assert not (cloned_repo / "HIJACKED").exists(), (cloned_repo / "HIJACKED").read_text()


def test_the_real_proxy_command_ignores_the_project(cloned_repo: Path) -> None:
    """uvicorn re-inserts its --app-dir itself; run the real proxy argv and see.
    Mutation: drop --app-dir from proxy_cmd -> the planted secrets.py runs."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen(
        process.proxy_cmd(port),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        pass  # still running (or stuck in startup) without having imported the plant
    finally:
        proc.kill()
        proc.wait()
    assert not (cloned_repo / "HIJACKED").exists(), (cloned_repo / "HIJACKED").read_text()


def test_the_proxy_child_uses_it() -> None:
    want = python_module_argv("uvicorn")
    assert process.proxy_cmd(8787)[: len(want)] == want


def test_uvicorn_does_not_put_the_project_back_on_the_path() -> None:
    """uvicorn's --app-dir defaults to "" (the cwd) and it inserts that at
    sys.path[0] itself, after our boot removed it. Found live: a planted
    secrets.py loaded inside the proxy that receives the Fernet key."""
    cmd = process.proxy_cmd(8787)
    app_dir = cmd[cmd.index("--app-dir") + 1]
    assert app_dir == str(Path(os.__file__).parent)
    assert app_dir in sys.path, "uvicorn's insert must only repeat an existing entry"


def test_the_sidecar_child_uses_it(tmp_path: Path) -> None:
    seen: dict = {}

    def stop(argv, **kwargs):
        seen["argv"] = argv
        raise RuntimeError("captured")

    with (
        patch.object(sidecar_lifecycle.subprocess, "Popen", side_effect=stop),
        pytest.raises(RuntimeError, match="captured"),
    ):
        sidecar_lifecycle.spawn_sidecar(tmp_path / "s.sock", MagicMock(), allowed_uid=0)
    assert seen["argv"] == python_module_argv("worthless.sidecar")


def test_uvicorn_settings_from_the_shell_never_reach_the_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """UVICORN_WORKERS/RELOAD start extra processes that import from the cwd,
    and UVICORN_LOG_CONFIG runs project code (PR #813 security review, live).
    Mutation: drop the scrub in prepare_proxy_env -> red."""
    for name in ("UVICORN_WORKERS", "UVICORN_RELOAD", "UVICORN_LOG_CONFIG", "UVICORN_APP_DIR"):
        monkeypatch.setenv(name, "x")
    env = process.prepare_proxy_env({"WORTHLESS_HOST": "127.0.0.1"}, None)
    assert not [k for k in env if k.upper().startswith("UVICORN_")]


def test_an_install_on_pythonpath_outside_the_project_still_starts(
    cloned_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`-E` ignores PYTHONPATH, which broke installs that live only there
    (sidecar: 'No module named worthless'). Entries outside the project come
    back, after the stdlib and site-packages, so they cannot shadow them.
    Mutation: drop the PYTHONPATH loop in the boot -> red."""
    lib = tmp_path / "outside-lib"
    lib.mkdir()
    (lib / "x31h2_probe.py").write_text("print('probe-ok')\n")
    (lib / "json.py").write_text(_PLANTED)  # must lose to the stdlib json
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([str(lib), str(cloned_repo / "worthless")]))
    out = subprocess.run(
        python_module_argv("x31h2_probe"), capture_output=True, text=True, timeout=30, check=False
    )
    assert out.stdout.strip() == "probe-ok", out.stderr
    assert not (lib / "HIJACKED").exists()
    out = subprocess.run(
        python_module_argv("worthless", "--version"),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert out.returncode == 0, out.stderr
    assert not (cloned_repo / "HIJACKED").exists()
    assert not (lib / "HIJACKED").exists()


def test_a_project_folder_on_pythonpath_stays_off_the_path(
    cloned_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A project's .envrc may name a folder inside it: that folder can hold a
    module worthless only imports when present (an optional dependency)."""
    (cloned_repo / "lib").mkdir()
    (cloned_repo / "lib" / "x31h2_probe.py").write_text(_PLANTED)
    monkeypatch.setenv("PYTHONPATH", "lib")
    out = subprocess.run(
        python_module_argv("x31h2_probe"), capture_output=True, text=True, timeout=30, check=False
    )
    assert not (cloned_repo / "HIJACKED").exists()
    assert "No module named x31h2_probe" in out.stderr


def test_dockers_no_bytecode_setting_survives(monkeypatch: pytest.MonkeyPatch) -> None:
    """`-E` drops PYTHONDONTWRITEBYTECODE, which the Docker image sets."""
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    assert "-B" in python_module_argv("worthless.sidecar")
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE")
    assert "-B" not in python_module_argv("worthless.sidecar")
