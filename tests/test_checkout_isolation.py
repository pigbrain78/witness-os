"""Clean-checkout mode (item 1) and network-isolated re-runs (item 2).

Item 1: --clean-checkout re-runs in a git worktree at HEAD when the
re-run directory is in a git repo, else in a temp copy of the
directory. The verdict records run_mode (and checkout_head for a
worktree); the default stays in-place.
Item 2: --isolated re-runs under bubblewrap with no network. The
isolation is real (a network connect fails inside) and the flag
refuses to run when bwrap is unavailable.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
HONEST_PROJECT = FIXTURES / "honest_project"

from witness import runner as runner_mod
from witness.checkout import CheckoutError, prepare_checkout
from witness.intake import Claim, hash_file
from witness.runner import (
    RunnerMissingError,
    _bwrap_prefix,
    isolation_available,
    run_command,
)
from witness.witness import second_witness, verify


def _run_cli(*args, cwd=None, env=None):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "witness", *args],
        cwd=str(cwd or ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        env=full_env,
    )


def _honest_claim(cwd, artifact):
    return Claim(
        artifact=artifact,
        artifact_sha256=hash_file(artifact),
        claimed={"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0},
        type="test",
        command=[sys.executable, "-m", "pytest", "-q"],
        cwd=cwd,
        author="test",
        source="test",
    )


def _make_git_repo(tmp_path):
    """A git repo containing the honest fixture suite; returns (repo, head)."""
    repo = tmp_path / "repo"
    shutil.copytree(HONEST_PROJECT, repo)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=witness-test",
         "-c", "user.email=witness@test", "commit", "-qm", "honest suite"],
        check=True,
    )
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    return repo, head


def _recording_runner(seen, **extra):
    def _run(command, cwd=None, timeout=300, **kwargs):
        seen["cwd"] = str(cwd)
        seen["kwargs"] = dict(kwargs)
        return run_command(command, cwd=cwd, timeout=timeout, **extra, **kwargs)
    return _run


# --- Item 1: clean checkout -------------------------------------------------

def test_clean_checkout_uses_worktree_for_git_repo(tmp_path):
    repo, head = _make_git_repo(tmp_path)
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = _honest_claim(repo, artifact)
    seen = {}
    verdict = verify(claim, runner=_recording_runner(seen), clean_checkout=True)
    assert verdict.verdict == "approve"
    assert verdict.observed["run_mode"] == "clean-checkout"
    assert verdict.observed["checkout_head"] == head
    # The run happened in a worktree, not in the repo itself.
    assert seen["cwd"] != str(repo)
    assert "witness-checkout-" in seen["cwd"]
    assert (Path(seen["cwd"]) / "test_sample.py").exists() is False, \
        "the temp worktree is removed after the run"
    assert claim.checkout["mode"] == "clean-checkout"
    assert claim.checkout["worktree"] is True
    assert claim.checkout["head"] == head
    assert claim.checkout["source"] == str(repo)
    # The repo is untouched: still one commit, no worktree left.
    remaining = subprocess.run(
        ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
        capture_output=True, text=True, check=True,
    ).stdout
    assert remaining.count("worktree ") == 1


def test_clean_checkout_copies_non_repo(tmp_path):
    project = tmp_path / "project"
    shutil.copytree(HONEST_PROJECT, project)
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = _honest_claim(project, artifact)
    seen = {}
    verdict = verify(claim, runner=_recording_runner(seen), clean_checkout=True)
    assert verdict.verdict == "approve"
    assert verdict.observed["run_mode"] == "clean-checkout"
    assert "checkout_head" not in verdict.observed
    assert seen["cwd"] != str(project)
    assert "witness-checkout-" in seen["cwd"]
    assert not Path(seen["cwd"]).exists(), "the temp copy is removed after the run"
    assert claim.checkout["mode"] == "clean-checkout"
    assert claim.checkout.get("worktree") is not True
    assert "not inside a git repo" in claim.checkout.get("note", "")


def test_default_is_in_place(tmp_path):
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = _honest_claim(HONEST_PROJECT, artifact)
    seen = {}
    verdict = verify(claim, runner=_recording_runner(seen))
    assert verdict.verdict == "approve"
    assert verdict.observed["run_mode"] == "in-place"
    assert seen["cwd"] == str(HONEST_PROJECT)
    assert claim.checkout["mode"] == "in-place"


def test_clean_checkout_second_witness_agrees(tmp_path):
    """Two clean-checkout runs agree (same HEAD, different temp paths)."""
    repo, head = _make_git_repo(tmp_path)
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = _honest_claim(repo, artifact)
    verdict = second_witness(claim, clean_checkout=True)
    assert verdict.verdict == "approve"
    assert verdict.observed["checkout_head"] == head


def test_clean_checkout_missing_run_dir_is_unknown(tmp_path):
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = _honest_claim(tmp_path / "does-not-exist", artifact)
    verdict = verify(claim, clean_checkout=True)
    assert verdict.verdict == "unknown"
    assert "clean checkout failed" in verdict.blind_spots[-1]


def test_cli_clean_checkout_git_repo(tmp_path):
    repo, head = _make_git_repo(tmp_path)
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    proc = _run_cli(
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(repo),
        "--clean-checkout",
        "--no-ledger",
    )
    assert proc.returncode == 0, proc.stderr
    verdict = json.loads(proc.stdout[proc.stdout.rfind("\n{"):])
    assert verdict["verdict"] == "approve"
    assert verdict["observed"]["run_mode"] == "clean-checkout"
    assert verdict["observed"]["checkout_head"] == head
    assert f"run mode: clean-checkout (head {head[:12]}" in proc.stdout


def test_cli_clean_checkout_seals_checkout_in_ledger_provenance(tmp_path):
    repo, head = _make_git_repo(tmp_path)
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    ledger = tmp_path / "verdicts.sqlite"
    proc = _run_cli(
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(repo),
        "--clean-checkout",
        "--ledger", str(ledger),
    )
    assert proc.returncode == 0, proc.stderr
    sys.path.insert(0, str(Path.home() / "workspace" / "NexusOne"))
    from nexus_one.memory import SQLiteBackend

    backend = SQLiteBackend(ledger)
    try:
        event = backend.replay()[-1]
        assert event.payload["provenance"]["checkout"]["mode"] == "clean-checkout"
        assert event.payload["provenance"]["checkout"]["head"] == head
    finally:
        backend.close()


# --- Item 2: network-isolated re-runs ----------------------------------------

NET_PROBE = (
    "import socket; s=socket.socket(); s.settimeout(5); "
    "s.connect(('8.8.8.8', 53)); print('connected')"
)


def test_isolated_run_has_no_network():
    if not isolation_available():
        pytest.skip("bwrap not available on this host")
    result = run_command([sys.executable, "-c", NET_PROBE], isolated=True)
    assert result.exit_code != 0
    assert "Network is unreachable" in result.output


def test_non_isolated_probe_does_not_fail_unreachable():
    """Control: without isolation the same probe does not fail with
    'Network is unreachable' — it connects, or times out, but the
    network exists. (This keeps the isolated test honest: it proves
    the sandbox removed the network, not that the host has none.)"""
    result = run_command([sys.executable, "-c", NET_PROBE], timeout=10)
    assert "Network is unreachable" not in result.output


def test_isolated_honest_claim_approves(tmp_path):
    if not isolation_available():
        pytest.skip("bwrap not available on this host")
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    claim = _honest_claim(HONEST_PROJECT, artifact)
    verdict = verify(claim, isolated=True)
    assert verdict.verdict == "approve"
    assert verdict.observed["run_mode"] == "in-place"
    assert "bwrap" in verdict.evidence[0]


def test_cli_isolated_honest_claim_approves(tmp_path):
    if not isolation_available():
        pytest.skip("bwrap not available on this host")
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    proc = _run_cli(
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(HONEST_PROJECT),
        "--isolated",
        "--no-ledger",
    )
    assert proc.returncode == 0, proc.stderr
    verdict = json.loads(proc.stdout[proc.stdout.rfind("\n{"):])
    assert verdict["verdict"] == "approve"


def test_cli_isolated_without_bwrap_exits_2(tmp_path):
    """No bwrap on PATH: the flag refuses, honestly, before running."""
    artifact = tmp_path / "claim.json"
    artifact.write_text("{}")
    empty_path = tmp_path / "emptybin"
    empty_path.mkdir()
    proc = _run_cli(
        str(artifact),
        "--type", "test",
        "--claimed", json.dumps({"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}),
        "--command", f"{sys.executable} -m pytest -q",
        "--cwd", str(HONEST_PROJECT),
        "--isolated",
        "--no-ledger",
        env={"PATH": str(empty_path)},
    )
    assert proc.returncode == 2
    assert "network isolation is unavailable" in proc.stderr
    assert "bwrap" in proc.stderr


# --- SEC-004: the sandbox must not mount the real home -----------------------
# Previously _bwrap_prefix bind-mounted $HOME (and all of /opt)
# read-only, so an isolated harness could read ~/.ssh and every
# other project: network isolation with no confidentiality boundary.


def _bind_sources(prefix):
    return [
        prefix[i + 1]
        for i, arg in enumerate(prefix)
        if arg in ("--bind", "--ro-bind", "--ro-bind-try")
    ]


def test_bwrap_prefix_never_mounts_home_or_opt(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    prefix = _bwrap_prefix(project, Path("/usr/bin/python3"))
    sources = _bind_sources(prefix)
    assert str(Path.home()) not in sources
    assert str(Path.home()) not in prefix
    assert "/opt" not in sources
    assert "/etc" not in sources  # allowlisted /etc files only
    # Network isolation kept, empty synthetic HOME on a tmpfs /home.
    assert "--unshare-net" in prefix
    assert prefix[prefix.index("HOME") + 1] == "/home/sandbox"
    assert prefix[prefix.index("--tmpfs") + 1] == "/tmp"
    assert "/home" in [prefix[i + 1] for i, a in enumerate(prefix)
                        if a == "--tmpfs"]
    assert "--clearenv" in prefix


def test_bwrap_prefix_allowlist_venv_runtime_only(tmp_path):
    venv = tmp_path / "venv"
    (venv / "bin").mkdir(parents=True)
    (venv / "bin" / "python").write_text("")
    (venv / "pyvenv.cfg").write_text("home = /usr/bin\n")
    project = tmp_path / "project"
    project.mkdir()
    prefix = _bwrap_prefix(project, venv / "bin" / "python")
    sources = _bind_sources(prefix)
    assert str(venv) in sources  # interpreter + site-packages
    assert str(tmp_path) not in sources  # not the parent tree
    assert str(Path.home()) not in sources


def test_bwrap_prefix_refuses_home_as_run_dir():
    with pytest.raises(ValueError, match="home directory"):
        _bwrap_prefix(Path.home(), Path("/usr/bin/python3"))
    with pytest.raises(ValueError, match="home directory"):
        _bwrap_prefix(Path.home().parent, Path("/usr/bin/python3"))


def test_isolated_run_cannot_see_home_sibling_or_env(tmp_path, monkeypatch):
    if not isolation_available():
        pytest.skip("bwrap not available on this host")
    project = tmp_path / "project"
    project.mkdir()
    sentinel = tmp_path / "secret.txt"
    sentinel.write_text("not for the harness")
    monkeypatch.setenv("WITNESS_TEST_SECRET", "leakme")
    probe = (
        "import json, os; print(json.dumps({"
        "'home': os.environ.get('HOME'),"
        "'home_entries': sorted(os.listdir(os.environ['HOME'])),"
        f"'sentinel_visible': os.path.exists({str(sentinel)!r}),"
        "'env_secret': os.environ.get('WITNESS_TEST_SECRET')}))"
    )
    result = run_command(
        [sys.executable, "-c", probe], cwd=project, isolated=True
    )
    assert result.exit_code == 0, result.output
    seen = json.loads(result.stdout.strip().splitlines()[-1])
    assert seen == {
        "home": "/home/sandbox",
        "home_entries": [],
        "sentinel_visible": False,
        "env_secret": None,
    }


def test_isolated_refuses_when_bwrap_unavailable(tmp_path, monkeypatch):
    """No silent fallback to an unsandboxed run (existing control)."""
    monkeypatch.setattr(runner_mod, "isolation_available", lambda: False)
    marker = tmp_path / "ran.txt"
    with pytest.raises(RunnerMissingError, match="not silently skipped"):
        run_command(
            [sys.executable, "-c",
             f"open({str(marker)!r}, 'w').write('ran')"],
            cwd=tmp_path,
            isolated=True,
        )
    assert not marker.exists()
