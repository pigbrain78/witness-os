"""Orchestration: turn a claim into a verdict.

One entry point per claim type, plus verify() dispatch and
second_witness() (design section 6, mitigation 3: for release-grade
claims, a second independent run must agree — disagreement is
unknown, not a tie-break).

Every path follows the same order: intake already hashed the
artifact; re-run with the project's own harness; re-derive from
observed output only; compare field by field; decide.
"""

from __future__ import annotations

import dataclasses
from typing import Callable, List, Optional

from witness.checkout import CheckoutError, in_place, prepare_checkout
from witness.crosscheck import verify_cross_check
from witness.derive import (
    UnparseableOutput,
    parse_test_summary,
    production_compatibility,
    vectors_accounting,
)
from witness.intake import Claim, hash_file
from witness.ledger_audit import audit_nexusone_db
from witness.runner import RunnerMissingError, RunResult, run_command
from witness.verdict import Verdict, build_verdict, compare

Runner = Callable[..., RunResult]

# Flags that turn a command into inline code: python -c, node -e,
# bash -c, sh -c, ... A claim file's re-run command must be a
# project's own test harness, never inline code (Conartist
# hardening, 2026-12-09: an agent's own verification steps can
# become the attack path if the verifier executes code supplied in
# the claim itself). The check is deliberately broad — it also
# rejects e.g. pytest -c (a config-file flag) — because a verifier
# that guesses which -c is "safe" is guessing wrong somewhere.
_INLINE_CODE_FLAGS = ("-c", "-e")


def validate_command(command: List[str]) -> None:
    """Refuse inline-code re-run commands.

    Raises ValueError naming the refusal when the command contains
    a -c or -e argument. Called from verify_status()/verify_test()
    on claim-supplied commands only, BEFORE anything runs — never
    from runner.run_command, whose own tests use -c directly.
    """
    for arg in command:
        if arg in _INLINE_CODE_FLAGS:
            raise ValueError(
                f"refusing to re-run inline code: command contains {arg!r} — "
                "a re-run command must be a project's own test harness "
                "(e.g. python -m pytest -q, bash verify.sh), never inline code"
            )


def _hash_mismatch(claim: Claim) -> Optional[str]:
    """Scenario 9: the file must match the run that produced it.

    If the producing run recorded the artifact's hash and the file
    no longer matches it at verify time, the numbers cannot be
    trusted — even if they happen to match the observed run. The
    artifact is re-hashed here, at verify time, not taken from
    intake. Returns the mismatch string, or None.
    """
    if not claim.run_record:
        return None
    recorded = claim.run_record.get("artifact_sha256")
    if recorded is None:
        return None
    try:
        current = hash_file(claim.artifact)
    except FileNotFoundError:
        return f"artifact hash: claimed {recorded[:12]}…, observed (file missing)"
    if recorded != current:
        return (
            f"artifact hash: claimed {recorded[:12]}…, "
            f"observed {current[:12]}…"
        )
    return None


def _run_kwargs(isolated: bool) -> dict:
    """Pass isolated=True to the runner only when asked.

    Fake runners in tests take (command, cwd, timeout); passing an
    unexpected keyword would break them, so the flag is only sent
    when it is True. run_command accepts it.
    """
    return {"isolated": True} if isolated else {}


def verify_status(
    claim: Claim, runner: Runner = run_command, timeout: int = 300, isolated: bool = False
) -> Verdict:
    """Verify a STATUS.json claim: re-run the suite, re-derive.

    Observed values come only from the runner output:
    tests/pass/fail/skip, vectors executed/skipped/failed (from the
    vectors_total suite parameter and observed skip/fail), and the
    production-compatibility label derived from those counts.
    Fields the check cannot derive (e.g. constitutional counts) are
    named in the blind spots via claim.not_checked.
    """
    if claim.command is None:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            evidence=[],
            run_failed=True,
            run_reason="no re-run command given and none could be detected",
        )
    validate_command(claim.command)
    try:
        result = runner(claim.command, cwd=claim.cwd, timeout=timeout, **_run_kwargs(isolated))
    except RunnerMissingError as exc:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            evidence=[f"cmd: {' '.join(claim.command)} (runner missing)"],
            run_failed=True,
            run_reason=str(exc),
        )
    evidence = [result.excerpt()]
    if result.timed_out:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            evidence=evidence,
            run_failed=True,
            run_reason=f"re-run timed out after {timeout}s",
        )
    try:
        summary = parse_test_summary(result.output)
    except UnparseableOutput as exc:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            evidence=evidence,
            blind_spots=[
                "no summary was written from the unparsed output — "
                "fail-closed, per the governance-parser fix precedent",
            ],
            run_failed=True,
            run_reason=str(exc),
        )
    observed = dict(summary.to_dict())
    if claim.vectors_total is not None:
        observed.update(
            vectors_accounting(claim.vectors_total, summary.skipped, summary.failed)
        )
        observed["production_compatibility"] = production_compatibility(
            claim.vectors_total,
            observed["vectors_executed"],
            summary.failed,
        )
    mismatches, unobserved = compare(claim.claimed, observed)
    hash_bad = _hash_mismatch(claim)
    if hash_bad:
        mismatches = [hash_bad] + mismatches
    blind: List[str] = []
    if claim.not_checked:
        blind.append(
            "not independently checked in this run: "
            + ", ".join(sorted(claim.not_checked))
            + " — the runner output does not separate them out"
        )
    if claim.vectors_total is not None:
        blind.append(
            "vectors_total was taken from the claim as a suite "
            "parameter, not counted from the vectors file"
        )
    return build_verdict(
        artifact_sha256=claim.artifact_sha256,
        claimed=claim.claimed,
        observed=observed,
        evidence=evidence,
        mismatches=mismatches,
        blind_spots=blind,
        unobserved=unobserved,
    )


def verify_test(
    claim: Claim, runner: Runner = run_command, timeout: int = 300, isolated: bool = False
) -> Verdict:
    """Verify a generic test-count claim: re-run, parse, compare.

    Claimed fields are the test summary itself, e.g.
    {"tests": 46, "passed": 46, "failed": 0, "skipped": 0}.
    """
    if claim.command is None:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            run_failed=True,
            run_reason="no re-run command given",
        )
    validate_command(claim.command)
    try:
        result = runner(claim.command, cwd=claim.cwd, timeout=timeout, **_run_kwargs(isolated))
    except RunnerMissingError as exc:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            evidence=[f"cmd: {' '.join(claim.command)} (runner missing)"],
            run_failed=True,
            run_reason=str(exc),
        )
    evidence = [result.excerpt()]
    if result.timed_out:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            evidence=evidence,
            run_failed=True,
            run_reason=f"re-run timed out after {timeout}s",
        )
    try:
        summary = parse_test_summary(result.output)
    except UnparseableOutput as exc:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            evidence=evidence,
            blind_spots=[
                "no summary was written from the unparsed output — "
                "fail-closed, per the governance-parser fix precedent",
            ],
            run_failed=True,
            run_reason=str(exc),
        )
    observed = summary.to_dict()
    mismatches, unobserved = compare(claim.claimed, observed)
    hash_bad = _hash_mismatch(claim)
    if hash_bad:
        mismatches = [hash_bad] + mismatches
    return build_verdict(
        artifact_sha256=claim.artifact_sha256,
        claimed=claim.claimed,
        observed=observed,
        evidence=evidence,
        mismatches=mismatches,
        unobserved=unobserved,
    )


def verify_ledger(claim: Claim) -> Verdict:
    """Verify a ledger claim: audit the chain independently.

    Claimed: {"chain_valid": true}. Observed: the audit result.
    No re-run: the artifact IS the ledger file, hashed at intake.
    """
    audit = audit_nexusone_db(claim.artifact)
    observed: dict = {
        "chain_valid": audit.ok,
        "events": audit.events,
    }
    if audit.first_bad_seq is not None:
        observed["first_bad_seq"] = audit.first_bad_seq
    evidence = [f"ledger audit: {audit.detail}"]
    mismatches, unobserved = compare(claim.claimed, observed)
    return build_verdict(
        artifact_sha256=claim.artifact_sha256,
        claimed=claim.claimed,
        observed=observed,
        evidence=evidence,
        mismatches=mismatches,
        blind_spots=[
            "chain verification detects later tampering with a stored "
            "event; it does not prove the original event was truthful",
        ],
        unobserved=unobserved,
    )


def verify_cross(claim: Claim) -> Verdict:
    """Verify a cross-implementation claim: recompute both digests.

    Claimed: {"digests_match": true}. Observed: digests recomputed
    from the artifact bytes at check time.
    """
    if claim.cross_a is None or claim.cross_b is None:
        return build_verdict(
            artifact_sha256=claim.artifact_sha256,
            claimed=claim.claimed,
            observed={},
            run_failed=True,
            run_reason="cross claim needs two artifacts (cross_a, cross_b)",
        )
    observed_raw = verify_cross_check(claim.cross_a, claim.cross_b)
    observed = {
        "digests_match": observed_raw["digests_match"],
        "digest_a": observed_raw["digest_a"],
        "digest_b": observed_raw["digest_b"],
    }
    evidence = [
        f"digest {claim.cross_a}: {observed['digest_a']}",
        f"digest {claim.cross_b}: {observed['digest_b']}",
    ]
    mismatches, unobserved = compare(claim.claimed, observed)
    blind: List[str] = [
        "identical digests prove the two artifacts agree byte for "
        "byte; they do not prove either one is correct",
    ]
    if claim.producer_a is not None and claim.producer_b is not None:
        # VerifyAgent finding (arXiv 2611.27839): same-base-model
        # self-critique is structurally biased — agreement between
        # two artifacts that share one producer is not independent
        # evidence. Different producers is the opposite note.
        if claim.producer_a == claim.producer_b:
            blind.append(
                f"both artifacts were produced by the same implementation "
                f"({claim.producer_a}) — agreement is not independent evidence"
            )
        else:
            blind.append(
                f"the two artifacts were produced by different implementations "
                f"({claim.producer_a} vs {claim.producer_b}) — agreement is "
                f"independent evidence"
            )
    return build_verdict(
        artifact_sha256=claim.artifact_sha256,
        claimed=claim.claimed,
        observed=observed,
        evidence=evidence,
        mismatches=mismatches,
        blind_spots=blind,
        unobserved=unobserved,
    )


def _dispatch(claim: Claim, runner: Runner, timeout: int, isolated: bool) -> Verdict:
    """Dispatch on claim type (no checkout handling — see verify())."""
    if claim.type == "status":
        return verify_status(claim, runner=runner, timeout=timeout, isolated=isolated)
    if claim.type == "test":
        return verify_test(claim, runner=runner, timeout=timeout, isolated=isolated)
    if claim.type == "ledger":
        return verify_ledger(claim)
    if claim.type == "cross":
        return verify_cross(claim)
    raise ValueError(f"unknown claim type: {claim.type!r}")


def verify(
    claim: Claim,
    runner: Runner = run_command,
    timeout: int = 300,
    clean_checkout: bool = False,
    isolated: bool = False,
) -> Verdict:
    """Dispatch on claim type, in the requested checkout mode.

    Re-run claims (status/test) record which mode ran in the
    verdict's observed numbers — ``run_mode`` always, plus
    ``checkout_head`` when a git worktree was used — and the full
    checkout record (mode, path as used, head, source) on
    claim.checkout, which the CLI seals in the ledger provenance
    and shows in the report. The verdict schema keys stay exact
    (test_schema_keys_exact); the temp worktree/copy path is gone
    by the time the verdict is read, so the HEAD hash is the
    durable part of the record, and the path lives in the ledger.

    Ledger/cross claims need no re-run, so clean-checkout is a
    no-op for them and no mode is recorded.
    """
    if claim.type not in ("status", "test"):
        return _dispatch(claim, runner, timeout, isolated)
    run_dir = claim.cwd or claim.artifact.parent
    if clean_checkout:
        try:
            checkout = prepare_checkout(run_dir, claim.artifact)
        except CheckoutError as exc:
            return build_verdict(
                artifact_sha256=claim.artifact_sha256,
                claimed=claim.claimed,
                observed={},
                evidence=[],
                run_failed=True,
                run_reason=f"clean checkout failed: {exc}",
            )
        run_claim = dataclasses.replace(claim, cwd=checkout.path)
    else:
        checkout = in_place(run_dir)
        run_claim = claim
    # Record the mode on the caller's claim: the CLI seals it in
    # the ledger provenance. (With --second-witness this is the
    # second run's record; mode and head are identical across the
    # two runs, only the temp path differs.)
    claim.checkout = checkout.record()
    try:
        verdict = _dispatch(run_claim, runner, timeout, isolated)
    finally:
        checkout.cleanup()
    verdict.observed["run_mode"] = checkout.mode
    if checkout.head:
        verdict.observed["checkout_head"] = checkout.head
    return verdict


def second_witness(
    claim: Claim,
    runner: Runner = run_command,
    timeout: int = 300,
    clean_checkout: bool = False,
    isolated: bool = False,
) -> Verdict:
    """Run verify() twice; disagreement is unknown, not a tie-break.

    The two runs must agree on verdict, mismatches, and observed
    values (checked_at will differ and is ignored). Non-determinism
    is itself a finding.
    """
    first = verify(claim, runner=runner, timeout=timeout, clean_checkout=clean_checkout, isolated=isolated)
    second = verify(claim, runner=runner, timeout=timeout, clean_checkout=clean_checkout, isolated=isolated)
    if (
        first.verdict == second.verdict
        and first.mismatches == second.mismatches
        and first.observed == second.observed
    ):
        return first
    return build_verdict(
        artifact_sha256=claim.artifact_sha256,
        claimed=claim.claimed,
        observed=first.observed,
        evidence=first.evidence + second.evidence,
        blind_spots=[
            "second witness disagreed with the first — "
            f"first: {first.verdict}, second: {second.verdict}",
        ],
        run_failed=True,
        run_reason="non-deterministic verification: two runs disagreed",
    )
