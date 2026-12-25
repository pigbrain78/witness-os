"""Re-runner: execute a project's own test harness, capture everything.

Runs code only inside the project's own test harness (pytest, node:test,
tsx, verify.sh) and never runs an artifact it has not hashed first —
callers hash at intake (see intake.py) before calling run_command.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


class RunnerMissingError(Exception):
    """The requested test runner is not installed / not on PATH."""


@dataclass
class RunResult:
    command: List[str]
    cwd: str
    exit_code: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def output(self) -> str:
        """Combined stdout + stderr, in order of capture."""
        return self.stdout + ("\n" + self.stderr if self.stderr else "")

    def excerpt(self, limit: int = 2000) -> str:
        """One evidence line: command, exit code, tail of output."""
        out = self.output
        if len(out) > limit:
            out = "...[truncated]...\n" + out[-limit:]
        cmd = " ".join(self.command)
        if self.timed_out:
            return f"cmd: {cmd} (timed out after {self.timeout_s}s)\n{out}"
        return f"cmd: {cmd} (exit {self.exit_code})\n{out}"

    # timeout_s is set by run_command; kept out of the dataclass fields
    # so tests can build RunResult without it.
    timeout_s: int = field(default=0, repr=False)


# Cap on captured stdout/stderr per stream. Evidence is tail-only
# anyway (see RunResult.excerpt), so a runaway harness cannot grow
# memory without bound; the tail is what a verdict reasons about.
_MAX_OUTPUT = 2_000_000


def _cap(text: str) -> str:
    """Keep at most the last _MAX_OUTPUT chars of captured output."""
    if text is None:
        return ""
    return text if len(text) <= _MAX_OUTPUT else text[-_MAX_OUTPUT:]


def isolation_available() -> bool:
    """True when bubblewrap (bwrap) is on PATH for --isolated runs."""
    return shutil.which("bwrap") is not None


# Bubblewrap sandbox for --isolated re-runs (SEC-004). Unshares the
# user, net, pid, ipc and uts namespaces and bind-mounts ONLY:
#   * /usr read-only (system interpreter/libraries) + /bin, /lib,
#     /lib64 symlinks, and a short allowlist of /etc files;
#   * the run directory, read-write (the harness's own tree — the
#     one subtree deliberately exposed, so point --cwd at the
#     project, not at a parent full of other projects);
#   * the harness executable's runtime root read-only, when it
#     lives outside /usr (e.g. a venv: <venv>/bin/python binds
#     <venv> only, for pyvenv.cfg + site-packages).
# The user's real home is NOT mounted: /home is a fresh tmpfs and
# HOME is an empty synthetic /home/sandbox on it, so ~/.ssh, other
# projects and documents are simply absent inside. (When the run
# dir or venv sits under the real home, bwrap creates the empty
# parent chain to reach it; siblings stay absent.) /opt as a whole
# is likewise not mounted. The environment is cleared except for
# HOME/PATH/TMPDIR/LANG/PYTHONNOUSERSITE, so host env secrets do
# not leak in either. There is deliberately no --proc: mounting
# /proc is refused on this host (Operation not permitted).
_SANDBOX_HOME = "/home/sandbox"
# Already covered by the /usr bind + symlinks below.
_SYSTEM_ROOTS = (Path("/usr"), Path("/bin"), Path("/lib"),
                 Path("/lib64"), Path("/sbin"))
# /etc files runtimes actually need (passwd/group for uid lookup,
# ld cache, CA certs, timezone). Not the whole of /etc.
_ETC_ALLOWLIST = ("/etc/passwd", "/etc/group", "/etc/nsswitch.conf",
                  "/etc/ld.so.cache", "/etc/localtime",
                  "/etc/ssl/certs", "/etc/ca-certificates")


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


def _runtime_bind(exe_path: Path, cwd: Optional[Path]) -> List[str]:
    """Read-only bind for a non-system executable's runtime, or [].

    A ``<root>/bin/<tool>`` layout whose root carries a pyvenv.cfg
    or a lib/ dir (venv, pyenv/nvm-style install, /opt/<tool>)
    binds that root only. Anything else binds the executable file
    alone. Never binds the real home, an ancestor of it, /, /home
    or /opt itself — a tool that only works with the whole home
    mounted fails inside the sandbox instead of widening it.
    """
    if not exe_path.is_absolute():
        return []  # relative to the run dir, which is bound already
    if any(_is_within(exe_path, root) for root in _SYSTEM_ROOTS):
        return []
    if cwd is not None and _is_within(exe_path, cwd):
        return []  # inside the run dir, bound read-write already
    home = Path.home()
    forbidden = {Path("/"), Path("/home"), Path("/opt"), home, *home.parents}
    parent = exe_path.parent
    if parent.name in ("bin", "sbin"):
        root = parent.parent
        if root not in forbidden and (
            (root / "pyvenv.cfg").exists() or (root / "lib").is_dir()
        ):
            return ["--ro-bind", str(root), str(root)]
    return ["--ro-bind", str(exe_path), str(exe_path)]


def _bwrap_prefix(cwd: Optional[Path], exe_path: Optional[Path] = None) -> List[str]:
    if cwd is not None:
        cwd = Path(cwd).absolute()
        home = Path.home()
        if _is_within(home, cwd):
            raise ValueError(
                f"isolated run directory {cwd} is the home directory "
                "or an ancestor of it; binding it would expose the "
                "whole home — point --cwd at the project directory"
            )
    path_dirs = ["/usr/local/bin", "/usr/bin", "/bin"]
    runtime: List[str] = []
    if exe_path is not None:
        runtime = _runtime_bind(Path(exe_path), cwd)
        if runtime and str(Path(exe_path).parent) not in path_dirs:
            path_dirs.insert(0, str(Path(exe_path).parent))
    prefix = [
        "bwrap",
        "--unshare-user",
        "--unshare-net",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv", "HOME", _SANDBOX_HOME,
        "--setenv", "PATH", ":".join(path_dirs),
        "--setenv", "TMPDIR", "/tmp",
        "--setenv", "LANG", "C.UTF-8",
        "--setenv", "PYTHONNOUSERSITE", "1",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
    ]
    for etc_path in _ETC_ALLOWLIST:
        prefix += ["--ro-bind-try", etc_path, etc_path]
    prefix += [
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        # Empty synthetic home; real /home contents are not mounted.
        "--tmpfs", "/home",
        "--dir", _SANDBOX_HOME,
    ]
    prefix += runtime
    if cwd is not None:
        prefix += ["--bind", str(cwd), str(cwd), "--chdir", str(cwd)]
    return prefix + ["--"]


def run_command(
    command: List[str],
    cwd: Optional[str | Path] = None,
    timeout: int = 300,
    isolated: bool = False,
) -> RunResult:
    """Run a test-harness command and capture its output.

    Raises RunnerMissingError if the executable is not found.
    Raises ValueError for a non-integer or non-positive timeout,
    FileNotFoundError for a missing cwd, NotADirectoryError for a
    cwd that is not a directory.
    A nonzero exit code is NOT an exception: a failing suite is a
    fact to report (its output is still parsed), not a witness error.
    Captured stdout/stderr are capped at _MAX_OUTPUT chars, tail-only.

    isolated=True runs the command under bubblewrap with no network
    and no access to the real home directory (user/net/pid/ipc/uts
    namespaces, /usr + allowlisted runtime read-only, empty
    synthetic HOME, cleared environment, run dir read-write).
    Raises RunnerMissingError when bwrap is not on PATH — the CLI
    pre-checks this and exits 2 with the honest message; this is
    the backstop for direct callers. A flag that claimed isolation
    it does not enforce would be worse than no flag at all.
    """
    if not command:
        raise ValueError("no command to run")
    try:
        timeout = int(timeout)
    except Exception:
        raise ValueError(f"timeout must be an integer, got {timeout!r}")
    if timeout <= 0:
        raise ValueError(f"timeout must be positive, got {timeout}")
    if cwd is not None:
        cwd = Path(cwd)
        if not cwd.exists():
            raise FileNotFoundError(f"cwd does not exist: {cwd}")
        if not cwd.is_dir():
            raise NotADirectoryError(f"cwd is not a directory: {cwd}")
    exe = command[0]
    exe_found = shutil.which(exe)
    if exe_found is None:
        raise RunnerMissingError(f"runner not found on PATH: {exe}")
    if isolated:
        if not isolation_available():
            raise RunnerMissingError(
                "network isolation requested (--isolated) but bubblewrap "
                "(bwrap) is not available on this host — isolation is "
                "unavailable, not silently skipped"
            )
        # Bind the working directory even when the caller left cwd
        # unset: the sandbox inherits the process cwd, so it must
        # exist inside the sandbox.
        bind_cwd = Path(cwd) if cwd is not None else Path.cwd()
        # Resolve the executable to the absolute path found on the
        # host so the sandbox can allowlist exactly its runtime
        # (e.g. a venv) instead of mounting the home it lives in.
        # Unresolved on purpose: a venv python is a symlink to the
        # system interpreter, and CPython finds pyvenv.cfg via the
        # venv path, so that path must exist inside the sandbox.
        exe_path = Path(exe_found)
        inner = list(command)
        if exe_path.is_absolute():
            inner[0] = str(exe_path)
        command = _bwrap_prefix(bind_cwd, exe_path) + inner
    try:
        proc = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return RunResult(
            command=list(command),
            cwd=str(cwd) if cwd else "",
            exit_code=proc.returncode,
            stdout=_cap(proc.stdout),
            stderr=_cap(proc.stderr),
            timed_out=False,
            timeout_s=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        return RunResult(
            command=list(command),
            cwd=str(cwd) if cwd else "",
            exit_code=None,
            stdout=_cap(exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")),
            stderr=_cap(exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")),
            timed_out=True,
            timeout_s=timeout,
        )


def detect_command(cwd: str | Path, python: str = "python") -> Optional[List[str]]:
    """Best-effort auto-detect of a project's test command.

    Order: verify.sh, pytest config, package.json test script.
    Returns None when nothing is recognised — the caller must then
    require an explicit --command instead of guessing.
    """
    d = Path(cwd)
    if (d / "verify.sh").exists():
        return ["bash", "verify.sh"]
    for name in ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini", "setup.py"):
        if (d / name).exists():
            return [python, "-m", "pytest", "-q"]
    if (d / "tests").is_dir():
        return [python, "-m", "pytest", "-q"]
    if (d / "package.json").exists():
        return ["npm", "test"]
    return None
