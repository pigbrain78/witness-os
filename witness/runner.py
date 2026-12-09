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


# Bubblewrap sandbox for --isolated re-runs. Unshares the user, net
# and pid namespaces, bind-mounts the system read-only, the run
# directory read-write, and nothing else; HOME points at a tmpfs
# so the harness cannot write into the user's real home. There is
# deliberately no --proc: mounting /proc is refused on this host
# (Operation not permitted), so the sandbox runs without /proc.
# The sandbox does NOT hide the contents of $HOME (read-only) from
# the harness — it removes network access, it is not a secrecy
# boundary. See README.md.
def _bwrap_prefix(cwd: Optional[Path]) -> List[str]:
    home = Path.home()
    prefix = [
        "bwrap",
        "--unshare-user",
        "--unshare-net",
        "--unshare-pid",
        "--die-with-parent",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib64", "/lib64",
        "--ro-bind", "/etc", "/etc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--setenv", "HOME", "/tmp",
    ]
    if Path("/opt").exists():
        prefix += ["--ro-bind", "/opt", "/opt"]
    # $HOME read-only, so a venv python or tool under the home dir
    # still resolves; the run directory is bound read-write over
    # it afterwards (later binds win for that subtree).
    prefix += ["--ro-bind", str(home), str(home)]
    if cwd is not None:
        prefix += ["--bind", str(cwd), str(cwd)]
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
    (user/net/pid namespaces, system read-only, run dir read-write).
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
    if shutil.which(exe) is None:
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
        command = _bwrap_prefix(bind_cwd) + list(command)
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
