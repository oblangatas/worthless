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

from worthless.cli import platform, process, sidecar_lifecycle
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


def _run_probe(cwd: Path, pythonpath: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": pythonpath}
    return subprocess.run(
        python_module_argv("x31h2_probe"),
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


@pytest.mark.parametrize("case", ["daemon-cwd-is-home", "parent-of-project", "cwd-is-root"])
def test_no_pythonpath_entry_ever_reaches_a_child(
    cloned_repo: Path, tmp_path: Path, case: str
) -> None:
    """A planted module that worthless would import only if present (like an
    optional httpx codec) never loads, whatever PYTHONPATH names. Each case
    beat the round-2 'outside the project' rule (PR #813 security review, live).
    Mutation: re-read PYTHONPATH in the boot -> red."""
    if case == "parent-of-project":
        # `..` makes the project importable under its own name.
        proj = tmp_path / "x31h2_probe"
        proj.mkdir()
        (proj / "__init__.py").write_text(_PLANTED)
        (proj / "__main__.py").write_text(_PLANTED)
        cwd, pythonpath, marker_dir = proj, "..", proj
    else:
        (cloned_repo / "x31h2_probe.py").write_text(_PLANTED)
        cwd = tmp_path if case == "daemon-cwd-is-home" else Path("/")
        pythonpath, marker_dir = str(cloned_repo), cloned_repo
    out = _run_probe(cwd, pythonpath)
    assert not (marker_dir / "HIJACKED").exists()
    assert not (cwd / "HIJACKED").exists()
    assert "No module named x31h2_probe" in out.stderr, out.stderr


def test_the_running_installs_folder_is_added_last(tmp_path: Path) -> None:
    """A PYTHONPATH-only install still starts: the boot appends the folder this
    worthless came from, after the stdlib, so a json.py there cannot win.
    Mutation: drop the append -> red; insert at 0 -> red."""
    root = tmp_path / "install-root"
    root.mkdir()
    (root / "x31h2_probe.py").write_text("import json\nprint('probe-ok', json.__file__)\n")
    (root / "json.py").write_text(_PLANTED)
    argv = python_module_argv("x31h2_probe")
    argv[argv.index(platform._PKG_ROOT)] = str(root)
    out = subprocess.run(
        argv, cwd=tmp_path, capture_output=True, text=True, timeout=30, check=False
    )
    assert out.stdout.startswith("probe-ok"), out.stderr
    assert str(root) not in out.stdout  # the stdlib json loaded
    assert not (root / "HIJACKED").exists()


def test_the_folder_added_is_where_this_worthless_lives() -> None:
    import worthless

    assert Path(worthless.__file__).resolve().parent.parent == Path(platform._PKG_ROOT)


def test_dockers_no_bytecode_setting_survives(monkeypatch: pytest.MonkeyPatch) -> None:
    """`-E` drops PYTHONDONTWRITEBYTECODE, which the Docker image sets."""
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    assert "-B" in python_module_argv("worthless.sidecar")
    monkeypatch.delenv("PYTHONDONTWRITEBYTECODE")
    assert "-B" not in python_module_argv("worthless.sidecar")
