"""Cross-platform abstractions for process management.

Centralises all ``sys.platform == "win32"`` checks so that command modules
only import helpers, never branch on platform themselves.

Uses ``psutil`` for reliable cross-platform process management.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import psutil

from worthless.cli.errors import ErrorCode, WorthlessError

IS_WINDOWS: bool = sys.platform == "win32"

# `python -m X` puts the cwd first on sys.path, and worthless runs in the user's
# project: a cloned repo's json.py or worthless/ package would load inside the
# proxy (gets the Fernet key) or the sidecar (holds the shares) — worthless-x31h2.
# Drop that entry before anything is imported. Only `sys` (built in, cannot be
# shadowed) runs first. The cwd itself is kept: WORTHLESS_HOME may be relative.
# `-E` drops PYTHON* env, so a project's `.envrc` PYTHONPATH can't put the
# folder back before the boot runs (PR #813 security review). PYTHONPATH is
# never re-read: any rule for "which entries are outside the project" can be
# fooled (the daemon's cwd is the home, not the project; `..` makes the project
# importable by its own name; cwd `/`). Instead the boot appends ONE folder:
# the one this worthless was imported from, which the parent already trusts.
# A PYTHONPATH-only install still starts; appended last, it cannot shadow the
# stdlib or site-packages. `-B` keeps PYTHONDONTWRITEBYTECODE (the Docker image
# sets it). Not `-I`: that also drops user site-packages and breaks
# `pip install --user`. Known limit: `-E` drops PYTHONUSERBASE too, so a custom
# user base is not seen by children.
# runpy restores the `-c` __main__ after the module returns, so atexit code
# sees `__main__.__spec__ is None` where `-m` would show the module; nothing
# in worthless reads it.
# ponytail: `-P` does this natively; switch when the floor is 3.11 (worthless-56do).
_NO_CWD_BOOT = (
    "import sys\n"
    "if sys.path and sys.path[0] == '':\n"
    "    del sys.path[0]\n"
    "root = sys.argv.pop(1)\n"
    "if root not in sys.path:\n"
    "    sys.path.append(root)\n"
    "import runpy\n"
    "runpy.run_module(sys.argv.pop(1), run_name='__main__', alter_sys=True)\n"
)

# The folder holding the `worthless` package this process imported.
_PKG_ROOT = str(Path(__file__).resolve().parents[2])


def python_module_argv(module: str, *args: str) -> list[str]:
    """argv for ``python -m module args`` that never imports from the cwd."""
    no_pyc = ["-B"] if os.environ.get("PYTHONDONTWRITEBYTECODE") else []
    return [sys.executable, "-E", *no_pyc, "-c", _NO_CWD_BOOT, _PKG_ROOT, module, *args]


# Single source of truth for the "Platforms" section of the README. Referenced
# from the native-Windows error message so a rename or repo move only needs a
# change in one place.
PLATFORMS_URL = "https://github.com/oblangatas/worthless#platforms"

# Windows creation flags (defined here to avoid conditional imports at use sites)
_DETACHED_PROCESS = 0x00000008
_CREATE_NO_WINDOW = 0x08000000
_CREATE_NEW_PROCESS_GROUP = 0x00000200

# Module-level warning state
_warned: bool = False


def _read_kernel_osrelease() -> str:
    """Kernel release string. Separate so tests can inject (cf. fs_check)."""
    with open("/proc/sys/kernel/osrelease") as f:  # noqa: PTH123
        return f.read().strip()


def _in_container() -> bool:
    """Docker / Podman marker files, plus the variables Kubernetes and
    Codespaces set, since pods and some Codespaces images have neither file
    (worthless-g5rw). Separate so tests can inject."""
    if os.environ.get("KUBERNETES_SERVICE_HOST") or os.environ.get("CODESPACES"):
        return True
    return Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def is_wsl() -> bool:
    """True when running under Windows Subsystem for Linux (WSL1 or WSL2).

    Two signals, because either alone is fragile:

    - ``WSL_DISTRO_NAME`` (WSL2) / ``WSL_INTEROP`` (WSL1) are set in a user's
      interactive WSL shell, but a login shell clears them. On a real WSL2
      runner, worthless run via ``runuser -l`` saw neither and reported
      "not WSL" — so the user was never told how to enable systemd. ``sudo -i``,
      ``su -`` and background services lose them the same way, which is
      exactly when a service install is being attempted.
    - The kernel release string carries ``microsoft`` on both WSL1
      (``4.4.0-19041-Microsoft``) and WSL2 (``...-microsoft-standard-WSL2``),
      and no environment reset touches it.

    Docker Desktop runs containers on the WSL2 kernel, so a dev container
    carries the same kernel string without being WSL. A container marker file
    overrides the kernel signal (same rule as npm's ``is-wsl``); otherwise a
    dev-container user would be told to edit wsl.conf and run wsl.exe.

    A ``/mnt/`` prefix check is still avoided: it false-positives on any
    ordinary Linux mount (NFS, USB, EFS).
    """
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        kernel_says_wsl = "microsoft" in _read_kernel_osrelease().lower()
    except OSError:
        return False
    return kernel_says_wsl and not _in_container()


def _read_proc_1_comm() -> str:
    """PID 1's command name. Separate so tests can inject (cf. fs_check)."""
    with open("/proc/1/comm") as f:  # noqa: PTH123
        return f.read().strip()


def systemd_is_running() -> bool:
    """False only when we can positively tell systemd is not PID 1.

    Current Ubuntu and Debian WSL images enable systemd, but older and
    ``wsl --import`` distros do not; there PID 1 is WSL's own ``init`` shim
    and no unit of any kind can run.

    ponytail: an unreadable ``/proc/1/comm`` means not-Linux, where the
    systemd backend never runs in production. That reads as True on purpose —
    this gates an error *message*, not a security boundary, so an
    inconclusive probe must not manufacture a failure.
    """
    try:
        return _read_proc_1_comm() == "systemd"
    except OSError:
        return True


def popen_platform_kwargs(
    *,
    detach: bool = False,
    pass_fds: tuple[int, ...] = (),
) -> dict:
    """Return platform-appropriate kwargs for ``subprocess.Popen``.

    On Unix: ``start_new_session=True`` for detach, ``pass_fds`` forwarded.
    On Windows: ``creationflags`` for detach, ``pass_fds`` dropped (unsupported).
    """
    if IS_WINDOWS:
        if detach:
            return {"creationflags": _DETACHED_PROCESS | _CREATE_NO_WINDOW}
        return {"creationflags": _CREATE_NEW_PROCESS_GROUP}

    kwargs: dict = {}
    if detach:
        kwargs["start_new_session"] = True
    if pass_fds:
        kwargs["pass_fds"] = pass_fds
    return kwargs


def check_pid_alive(pid: int) -> bool:
    """Return True if *pid* is alive. Cross-platform via psutil."""
    return psutil.pid_exists(pid)


def read_process_env(pid: int) -> dict[str, str]:
    """Return the live environment dict of *pid*, or {} on any error."""
    try:
        return psutil.Process(pid).environ()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return {}


def pid_in_tree(root_pid: int, candidate_pid: int) -> bool:
    """Return True if *candidate_pid* is *root_pid* or one of its descendants.

    Conservative on error: if *root_pid* is gone or we lack permission to
    inspect it, returns False so the caller falls back to *root_pid*. We
    never want a transient psutil failure to silently upgrade a foreign
    PID into our pidfile.

    Walks ``children(recursive=True)``; O(N) in descendant count. For the
    current single-process uvicorn launch this is O(1). If ``proxy_cmd``
    ever gains ``--workers`` or ``--reload``, consider walking upward via
    ``psutil.Process(candidate).parents()`` instead (usually 1-2 hops).
    """
    if candidate_pid == root_pid:
        return True
    try:
        descendants = psutil.Process(root_pid).children(recursive=True)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False
    return any(child.pid == candidate_pid for child in descendants)


def kill_tree(pid: int, *, force: bool = False) -> None:
    """Kill a process and all its descendants.

    Uses ``psutil`` for reliable cross-platform tree kill.
    With ``force=False`` (default), sends SIGTERM (graceful).
    With ``force=True``, sends SIGKILL (immediate).

    Raises ``PermissionError`` if access is denied on the parent process.
    """
    try:
        parent = psutil.Process(pid)
        children = parent.children(recursive=True)
    except psutil.NoSuchProcess:
        return  # Already dead
    except psutil.AccessDenied:
        raise PermissionError(f"access denied for PID {pid}") from None

    method = "kill" if force else "terminate"

    for child in children:
        try:
            getattr(child, method)()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    try:
        getattr(parent, method)()
    except psutil.NoSuchProcess:
        pass
    except psutil.AccessDenied:
        raise PermissionError(f"access denied for PID {pid}") from None


def warn_windows_once(*, quiet: bool = False) -> None:
    """Print a one-shot experimental warning on Windows.

    Used by commands that are allowed to run on Windows (currently only
    ``down``). Commands that rely on POSIX process semantics should call
    :func:`fail_if_windows` instead.

    The ``down`` exemption is narrow: a user who ran a pre-guard version
    of worthless on native Windows can have a stale pidfile in
    ``%USERPROFILE%\\.worthless\\`` that needs cleaning up. ``down`` is
    still useful there. A daemon started from WSL, on the other hand,
    lives in WSL's namespace and native ``down`` cannot touch it —
    that's out of scope by design.

    Suppressed by ``--quiet`` or ``WORTHLESS_WINDOWS_ACK=1``.
    """
    global _warned  # noqa: PLW0603
    if _warned or not IS_WINDOWS or quiet:
        return
    if os.environ.get("WORTHLESS_WINDOWS_ACK"):
        return
    _warned = True
    sys.stderr.write(
        "worthless: On Windows, key material may persist in memory "
        "after forced process termination.\n"
        "Set WORTHLESS_WINDOWS_ACK=1 to suppress this message.\n"
    )
    sys.stderr.flush()


def fail_if_windows() -> None:
    """Raise ``WorthlessError`` on native Windows.

    The proxy (``up``), ``wrap``, and default-command pipelines all rely
    on POSIX-specific primitives — ``setsid``, ``os.killpg``, fd
    inheritance for fernet-key transport, and signal-group shutdown.
    On native Windows they degrade in subtle and unsafe ways, so we
    refuse to start and point users at WSL or Docker.

    ``worthless down`` stays on :func:`warn_windows_once` so a Windows
    user who somehow already has a running daemon can still clean it
    up.
    """
    if not IS_WINDOWS:
        return
    raise WorthlessError(
        ErrorCode.PLATFORM_UNSUPPORTED,
        "Native Windows is not supported. Please use WSL or run via Docker.\n"
        f"See: {PLATFORMS_URL}\n"
        "(This check does not honor WORTHLESS_WINDOWS_ACK — that variable only "
        "silences the soft warning on 'worthless down'.)",
    )
