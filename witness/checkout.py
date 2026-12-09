"""Clean-checkout mode: verify in a fresh checkout, not the live directory.

Design section 5 step 2 says the re-run happens "in a clean
checkout, with the project's own runners" — v1 ran in the provided
directory instead. This module implements the clean checkout:

- If the re-run directory is inside a git repo with a HEAD commit,
  ``git worktree add --detach`` checks that HEAD out into a temp
  dir (the worktree is removed afterwards; the repo is untouched).
- Otherwise the re-run directory is copied to a temp dir
  (also when git is missing, or the repo has no HEAD commit yet —
  the describe() string says which fallback ran, so a copy is
  never silently presented as a worktree).

The checkout is a temp dir in both cases and is removed by
Checkout.cleanup() after the run. The worktree/copy path is
therefore ephemeral: the durable record is the mode and the HEAD
hash (in the verdict's observed numbers and the ledger
provenance), plus the path as used, in the provenance.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


class CheckoutError(Exception):
    """Preparing the clean checkout failed (fail-closed: unknown)."""


@dataclass
class Checkout:
    """One prepared checkout: where the re-run runs, and what it is."""

    mode: str  # "clean-checkout" | "in-place"
    path: Path  # directory the re-run runs in
    head: Optional[str] = None  # git HEAD sha, when from a repo
    source: Optional[Path] = None  # original re-run directory
    worktree: bool = False
    note: str = ""  # e.g. which fallback ran, when not a worktree
    _tmpdir: Optional[Path] = field(default=None, repr=False)
    _repo_root: Optional[Path] = field(default=None, repr=False)

    def describe(self) -> str:
        """One line for the report / ledger provenance."""
        if self.mode == "in-place":
            return f"checkout: mode=in-place, path={self.path}"
        if self.worktree:
            return (
                f"checkout: mode=clean-checkout, worktree={self.path}, "
                f"head={self.head}"
            )
        return (
            f"checkout: mode=clean-checkout, temp-copy={self.path}"
            + (f", head={self.head}" if self.head else "")
            + (f" ({self.note})" if self.note else "")
        )

    def record(self) -> dict:
        """Structured record for the ledger provenance."""
        rec = {"mode": self.mode, "path": str(self.path)}
        if self.head:
            rec["head"] = self.head
        if self.source is not None:
            rec["source"] = str(self.source)
        if self.worktree:
            rec["worktree"] = True
        if self.note:
            rec["note"] = self.note
        return rec

    def cleanup(self) -> None:
        """Remove the temp checkout (worktree first, then the temp dir).

        Best-effort: a cleanup failure never raises — the verdict
        is already decided by then. The original directory is never
        touched: only the temp worktree/copy is removed.
        """
        if self._tmpdir is None:
            return
        if self.worktree and self._repo_root is not None:
            try:
                subprocess.run(
                    ["git", "-C", str(self._repo_root), "worktree", "remove",
                     "--force", str(self.path)],
                    capture_output=True,
                    timeout=60,
                )
            except Exception:
                pass
        try:
            shutil.rmtree(self._tmpdir, ignore_errors=True)
        except Exception:
            pass
        self._tmpdir = None


def _git_output(args: list, timeout: int = 30) -> Optional[str]:
    """Run a git command, returning stdout or None on any failure."""
    if shutil.which("git") is None:
        return None
    try:
        proc = subprocess.run(
            ["git"] + args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def prepare_checkout(run_dir: str | Path, artifact: str | Path) -> Checkout:
    """Prepare a clean checkout of the re-run directory.

    run_dir is the directory the re-run command runs in (claim.cwd
    or the artifact's parent); artifact is only used for the
    in-place fallback path when no checkout is prepared. Raises
    CheckoutError only when a worktree was attempted and git
    failed part-way; a repo without a HEAD, or no git at all,
    falls back to a temp copy and says so.
    """
    run_dir = Path(run_dir).resolve()
    if not run_dir.is_dir():
        raise CheckoutError(f"re-run directory is not a directory: {run_dir}")

    root = _git_output(["-C", str(run_dir), "rev-parse", "--show-toplevel"])
    head = _git_output(["-C", str(run_dir), "rev-parse", "HEAD"]) if root else None
    if root and head:
        repo_root = Path(root)
        tmpdir = Path(tempfile.mkdtemp(prefix="witness-checkout-"))
        worktree_path = tmpdir / "checkout"
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "worktree", "add", "--detach",
                 str(worktree_path), "HEAD"],
                capture_output=True,
                text=True,
                timeout=120,
            )
        except Exception as exc:
            shutil.rmtree(tmpdir, ignore_errors=True)
            raise CheckoutError(f"git worktree add failed: {exc}")
        if proc.returncode != 0:
            shutil.rmtree(tmpdir, ignore_errors=True)
            raise CheckoutError(
                f"git worktree add failed: {proc.stderr.strip() or proc.stdout.strip()}"
            )
        try:
            rel = run_dir.relative_to(repo_root)
        except ValueError:
            rel = Path(".")
        run_path = worktree_path / rel if str(rel) != "." else worktree_path
        return Checkout(
            mode="clean-checkout",
            path=run_path,
            head=head,
            source=run_dir,
            worktree=True,
            _tmpdir=tmpdir,
            _repo_root=repo_root,
        )

    # No usable git repo: temp copy of the re-run directory.
    note = ""
    if root and not head:
        note = "git repo has no HEAD commit yet; copied instead"
    elif shutil.which("git") is None:
        note = "git not available; copied instead"
    else:
        note = "not inside a git repo; copied instead"
    tmpdir = Path(tempfile.mkdtemp(prefix="witness-checkout-"))
    dest = tmpdir / "checkout"
    try:
        shutil.copytree(run_dir, dest, symlinks=True)
    except Exception as exc:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise CheckoutError(f"temp copy failed: {exc}")
    return Checkout(
        mode="clean-checkout",
        path=dest,
        head=None,
        source=run_dir,
        worktree=False,
        note=note,
        _tmpdir=tmpdir,
    )


def in_place(run_dir: str | Path) -> Checkout:
    """The default: run in the provided directory, after hashing."""
    return Checkout(mode="in-place", path=Path(run_dir), source=Path(run_dir))
