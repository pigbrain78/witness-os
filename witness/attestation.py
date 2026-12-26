"""Offline attestation export: Witness verdict + Release check + approval.

The export is shaped like an in-toto Statement with an SLSA-flavoured
predicate, so other tools can read it without learning Witness OS's
private ledger format. Unsigned v1 remains the default and is
unchanged: verification proves internal consistency and binding, not
authorship. Signed v2 adds an Ed25519 signature
block (``witness.local_identity``, distinct witness-os key outside
any repo, SEC-025) over the
canonical attestation bytes. Verification modes are distinct and
never silently upgraded: ``unsigned``, ``signed-untrusted-key``
(signature valid, key not in the caller's registry),
``signed-trusted`` (valid + fingerprint registered), and
``signed-invalid`` (tampered/wrong key; fails closed). A signature
proves the holder of that key exported these exact bytes — not legal
identity, and not that the underlying verdict is correct. No
transparency log, no network.

Releasable means all of:
- the Witness verdict is ``approve`` and fresh at export time;
- the Release OS check outcome is ``cleared``, every gate cleared,
  every check passed, and the check is fresh at export time;
- the human approval names the exact same config hash as the check
  and the attestation subject, and rests on that check event when
  event sequence numbers are present.

``deny``, ``unknown``, stale, blocked, or mismatched evidence can be
exported only as explicitly non-releasable, never as releasable.
"""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://witness-os.local/attestation/witness-release/v1"
PREDICATE_TYPE_V2 = "https://witness-os.local/attestation/witness-release/v2"
SIGNATURE_DOMAIN = "witness-release-attestation-v2"

from .local_identity import (  # noqa: E402
    SIGNED_WARNING,
    IdentityError,
    load_registry,
    verify_signature_block,
)
DEFAULT_MAX_AGE_SECONDS = 3600
_FUTURE_SKEW_SECONDS = 300

UNSIGNED_WARNING = (
    "unsigned attestation: verification proves internal consistency and "
    "binding only, not authorship; anchor the attestation digest in a "
    "trusted ledger or commit to detect wholesale replacement"
)


class AttestationError(ValueError):
    """The evidence cannot be exported as requested (fail closed)."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_canonical(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _is_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value.lower())
    )


def _freshness_errors(
    label: str,
    checked_at: Any,
    exported_at: datetime,
    max_age_seconds: float,
) -> List[str]:
    observed = _parse_time(checked_at)
    if observed is None:
        return [f"{label} timestamp missing or unparseable: {checked_at!r}"]
    age = (exported_at - observed).total_seconds()
    if age < -_FUTURE_SKEW_SECONDS:
        return [f"{label} timestamp is {-age:.0f}s in the future at export"]
    if age > max_age_seconds:
        return [
            f"stale {label}: checked_at {checked_at} is {age:.0f}s old "
            f"at export, max age {max_age_seconds:.0f}s"
        ]
    return []


def releasable_errors(
    verdict: Dict[str, Any],
    release_check: Dict[str, Any],
    approval: Dict[str, Any],
    config_sha256: str,
    *,
    exported_at: datetime,
    max_age_seconds: float = DEFAULT_MAX_AGE_SECONDS,
) -> List[str]:
    """Every reason this evidence is not releasable; empty means releasable."""
    errors: List[str] = []
    if not _is_sha256(config_sha256):
        errors.append("config_sha256 is not a sha-256 hex digest")
    if not isinstance(verdict, dict):
        return errors + ["witness verdict is not a JSON object"]
    if not isinstance(release_check, dict):
        return errors + ["release check is not a JSON object"]
    if not isinstance(approval, dict):
        return errors + ["human approval is not a JSON object"]

    if verdict.get("verdict") != "approve":
        errors.append(
            f"witness verdict is {verdict.get('verdict')!r}, not 'approve'"
        )
    errors.extend(
        _freshness_errors(
            "witness verdict", verdict.get("checked_at"), exported_at, max_age_seconds
        )
    )
    nested = verdict.get("verdicts")
    if nested is not None:
        if not isinstance(nested, list) or not nested:
            errors.append("witness verdicts list is empty or malformed")
        else:
            for index, item in enumerate(nested):
                if not isinstance(item, dict) or item.get("verdict") != "approve":
                    errors.append(f"witness verdicts[{index}] is not 'approve'")
                elif item.get("checked_at"):
                    errors.extend(
                        _freshness_errors(
                            f"witness verdicts[{index}]",
                            item.get("checked_at"),
                            exported_at,
                            max_age_seconds,
                        )
                    )

    if release_check.get("outcome") != "cleared":
        errors.append(
            f"release check outcome is {release_check.get('outcome')!r}, not 'cleared'"
        )
    if release_check.get("config_sha256") != config_sha256:
        errors.append("release check config_sha256 does not match attestation subject")
    gates = release_check.get("gates")
    if not isinstance(gates, list) or not gates:
        errors.append("release check has no gates")
    else:
        for gate in gates:
            if not isinstance(gate, dict) or gate.get("outcome") != "cleared":
                errors.append(f"gate {gate.get('gate') if isinstance(gate, dict) else gate!r} is not cleared")
                continue
            checks = gate.get("checks")
            if not isinstance(checks, list) or not checks:
                errors.append(f"gate {gate.get('gate')!r} has no checks")
                continue
            for check in checks:
                if not isinstance(check, dict) or check.get("outcome") != "pass":
                    errors.append(
                        f"check {check.get('check') if isinstance(check, dict) else check!r} did not pass"
                    )
                elif check.get("verdict") != "approve":
                    errors.append(
                        f"check {check.get('check')!r} passed without a witness approve"
                    )
    errors.extend(
        _freshness_errors(
            "release check", release_check.get("checked_at"), exported_at, max_age_seconds
        )
    )

    if approval.get("config_sha256") != config_sha256:
        errors.append("human approval config_sha256 does not match attestation subject")
    if not approval.get("approver"):
        errors.append("human approval names no approver")
    check_seq = None
    ledger = release_check.get("ledger")
    if isinstance(ledger, dict):
        check_seq = ledger.get("event_seq")
    if check_seq is None:
        check_seq = release_check.get("event_seq")
    approval_check_seq = approval.get("check_event_seq")
    if check_seq is not None and approval_check_seq is not None:
        if approval_check_seq != check_seq:
            errors.append(
                "human approval rests on a different release check event "
                f"({approval_check_seq!r} != {check_seq!r})"
            )
    elif approval_check_seq is None:
        errors.append("human approval does not name the release check event it rests on")
    return errors


def build_attestation(
    verdict: Dict[str, Any],
    release_check: Dict[str, Any],
    approval: Dict[str, Any],
    *,
    config_sha256: str,
    exported_at: Optional[str] = None,
    max_age_seconds: float = DEFAULT_MAX_AGE_SECONDS,
    require_releasable: bool = True,
    signer: Any = None,
    signed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an in-toto/SLSA-shaped attestation (unsigned v1 default).

    With ``require_releasable`` (the default) deny/unknown/stale/
    blocked/mismatched evidence raises instead of exporting. Without
    it, such evidence exports only with ``releasable: false`` and the
    reasons named — signing never launders it into releasable.
    ``signer`` is a ``local_identity.LocalIdentity``; when given, the
    export is signed v2.
    """
    exported_dt = _parse_time(exported_at) if exported_at else datetime.now(timezone.utc)
    if exported_dt is None:
        raise AttestationError(f"exported_at is unparseable: {exported_at!r}")
    exported_iso = exported_dt.astimezone(timezone.utc).isoformat()
    errors = releasable_errors(
        verdict,
        release_check,
        approval,
        config_sha256,
        exported_at=exported_dt,
        max_age_seconds=max_age_seconds,
    )
    releasable = not errors
    if require_releasable and not releasable:
        raise AttestationError(
            "refusing to export as releasable: " + "; ".join(errors)
        )
    subject_name = (
        release_check.get("release")
        or approval.get("release")
        or "release-config"
    )
    statement: Dict[str, Any] = {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": str(subject_name),
                "digest": {"sha256": config_sha256},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "releasable": releasable,
            "releasableErrors": errors,
            "exportedAt": exported_iso,
            "maxAgeSeconds": max_age_seconds,
            "configSha256": config_sha256,
            "witnessVerdict": copy.deepcopy(verdict),
            "releaseCheck": copy.deepcopy(release_check),
            "humanApproval": copy.deepcopy(approval),
            "bindings": {
                "verdictSha256": sha256_canonical(verdict),
                "releaseCheckSha256": sha256_canonical(release_check),
                "approvalSha256": sha256_canonical(approval),
                "configSha256": config_sha256,
            },
            "unsigned": signer is None,
            "warning": UNSIGNED_WARNING if signer is None else SIGNED_WARNING,
        },
    }
    if signer is not None:
        statement["predicateType"] = PREDICATE_TYPE_V2
    statement["predicate"]["attestationDigest"] = {
        "sha256": sha256_canonical(_statement_core(statement))
    }
    if signer is not None:
        statement["predicate"]["signature"] = signer.signature_block(
            SIGNATURE_DOMAIN, _statement_core(statement), signed_at=signed_at)
    return statement


def _statement_core(attestation: Dict[str, Any]) -> Dict[str, Any]:
    """Canonical signed/digested bytes' value: all but digest+signature."""
    core = copy.deepcopy(attestation)
    predicate = core.get("predicate")
    if isinstance(predicate, dict):
        predicate.pop("attestationDigest", None)
        predicate.pop("signature", None)
    return core


def sign_attestation(attestation: Dict[str, Any], signer: Any, *,
                     signed_at: Optional[str] = None) -> Dict[str, Any]:
    """Return a signed-v2 copy of an (unsigned or signed) attestation.

    The evidence, releasable flag, and timestamps are untouched; only
    predicateType/unsigned/warning/digest/signature change. Signing a
    non-releasable attestation keeps it non-releasable.
    """
    if not isinstance(attestation, dict) or not isinstance(
            attestation.get("predicate"), dict):
        raise AttestationError("attestation is not a JSON object with predicate")
    signed = copy.deepcopy(attestation)
    signed["predicateType"] = PREDICATE_TYPE_V2
    signed["predicate"]["unsigned"] = False
    signed["predicate"]["warning"] = SIGNED_WARNING
    signed["predicate"].pop("signature", None)
    signed["predicate"]["attestationDigest"] = {
        "sha256": sha256_canonical(_statement_core(signed))}
    signed["predicate"]["signature"] = signer.signature_block(
        SIGNATURE_DOMAIN, _statement_core(signed), signed_at=signed_at)
    return signed


def verify_attestation(
    attestation: Dict[str, Any],
    *,
    expected_config_sha256: Optional[str] = None,
    now: Optional[datetime] = None,
    max_age_seconds: Optional[float] = None,
    trusted_registry: Any = None,
    require_trusted_signature: bool = False,
) -> Dict[str, Any]:
    """Verify an attestation offline.

    Returns {valid, releasable, errors, signatureMode,
    signerFingerprint, ...}. ``valid`` means internally consistent
    (subject, bindings, digest, timestamps, releasable flag agree
    with embedded evidence) and, when signed, the signature verifies.
    ``trusted_registry`` is a registry dict or path (see
    ``local_identity``); without it a valid signature is labelled
    ``signed-untrusted-key``, never trusted. With
    ``require_trusted_signature`` anything but ``signed-trusted``
    fails closed. Raises IdentityUnavailableError when a signed
    attestation is verified without ``cryptography`` installed.
    """
    errors: List[str] = []
    if not isinstance(attestation, dict):
        return {"valid": False, "releasable": False, "errors": ["attestation is not a JSON object"],
                "signatureMode": "unsigned", "signerFingerprint": None}
    if attestation.get("_type") != STATEMENT_TYPE:
        errors.append(f"_type is not {STATEMENT_TYPE}")
    predicate_type = attestation.get("predicateType")
    if predicate_type not in (PREDICATE_TYPE, PREDICATE_TYPE_V2):
        errors.append(f"predicateType is not {PREDICATE_TYPE} or {PREDICATE_TYPE_V2}")
    predicate = attestation.get("predicate")
    if not isinstance(predicate, dict):
        return {"valid": False, "releasable": False, "errors": errors + ["predicate missing"],
                "signatureMode": "unsigned", "signerFingerprint": None}
    subject = attestation.get("subject")
    subject_digest = None
    if isinstance(subject, list) and len(subject) == 1 and isinstance(subject[0], dict):
        digest = subject[0].get("digest")
        if isinstance(digest, dict):
            subject_digest = digest.get("sha256")
    if not _is_sha256(subject_digest):
        errors.append("subject digest sha256 missing or malformed")
    config_sha256 = predicate.get("configSha256")
    if config_sha256 != subject_digest:
        errors.append("predicate configSha256 does not match subject digest")
    if expected_config_sha256 is not None and subject_digest != expected_config_sha256:
        errors.append("subject digest does not match expected config sha256")

    verdict = predicate.get("witnessVerdict")
    release_check = predicate.get("releaseCheck")
    approval = predicate.get("humanApproval")
    bindings = predicate.get("bindings")
    if not isinstance(bindings, dict):
        errors.append("bindings missing")
        bindings = {}
    for label, value, key in (
        ("verdict", verdict, "verdictSha256"),
        ("release check", release_check, "releaseCheckSha256"),
        ("approval", approval, "approvalSha256"),
    ):
        if not isinstance(value, dict):
            errors.append(f"{label} missing from predicate")
        elif bindings.get(key) != sha256_canonical(value):
            errors.append(f"{label} binding hash mismatch — evidence was altered")
    if bindings.get("configSha256") != subject_digest:
        errors.append("config binding does not match subject digest")

    exported_dt = _parse_time(predicate.get("exportedAt"))
    if exported_dt is None:
        errors.append("exportedAt missing or unparseable")
        exported_dt = now or datetime.now(timezone.utc)
    effective_max_age = (
        max_age_seconds
        if max_age_seconds is not None
        else predicate.get("maxAgeSeconds", DEFAULT_MAX_AGE_SECONDS)
    )
    try:
        effective_max_age = float(effective_max_age)
    except (TypeError, ValueError):
        errors.append("maxAgeSeconds is not a number")
        effective_max_age = DEFAULT_MAX_AGE_SECONDS

    semantic_errors: List[str] = []
    if all(isinstance(v, dict) for v in (verdict, release_check, approval)) and _is_sha256(subject_digest):
        semantic_errors = releasable_errors(
            verdict,
            release_check,
            approval,
            subject_digest,
            exported_at=exported_dt,
            max_age_seconds=effective_max_age,
        )
    claimed_releasable = predicate.get("releasable")
    if claimed_releasable is True and semantic_errors:
        errors.append(
            "attestation claims releasable but evidence says: "
            + "; ".join(semantic_errors)
        )
    if claimed_releasable is False and not semantic_errors and not errors:
        errors.append("attestation claims non-releasable but evidence is releasable")
    if predicate.get("releasableErrors") != semantic_errors:
        # Only meaningful when the embedded evidence itself is intact;
        # binding/digest errors above already cover altered evidence.
        if not any("binding hash mismatch" in e for e in errors):
            errors.append("releasableErrors do not match recomputed evidence")

    digest_field = predicate.get("attestationDigest")
    claimed_digest = digest_field.get("sha256") if isinstance(digest_field, dict) else None
    if claimed_digest != sha256_canonical(_statement_core(attestation)):
        errors.append("attestation digest mismatch — document was altered after export")

    signature = predicate.get("signature")
    signature_mode = "unsigned"
    signer_fingerprint = None
    if predicate_type == PREDICATE_TYPE:
        if signature is not None:
            errors.append("v1 attestation carries a signature block")
            signature_mode = "signed-invalid"
        if predicate.get("unsigned") is not True:
            errors.append("v1 attestation does not declare unsigned: true")
    elif predicate_type == PREDICATE_TYPE_V2:
        if predicate.get("unsigned") is not False:
            errors.append("v2 attestation does not declare unsigned: false")
        if signature is None:
            errors.append("v2 attestation has no signature block")
            signature_mode = "signed-invalid"
        else:
            registry = trusted_registry
            if registry is not None and not isinstance(registry, dict):
                try:
                    registry = load_registry(registry)
                except IdentityError as exc:
                    errors.append(str(exc))
                    registry = {}
            outcome = verify_signature_block(
                signature, SIGNATURE_DOMAIN, _statement_core(attestation),
                registry=registry)
            signature_mode = outcome["mode"]
            signer_fingerprint = outcome["fingerprint"]
            errors.extend(outcome["errors"])
    if require_trusted_signature and signature_mode != "signed-trusted":
        errors.append(
            f"trusted signature required but signatureMode is {signature_mode}")

    valid = not errors
    return {
        "valid": valid,
        "releasable": bool(valid and claimed_releasable is True and not semantic_errors),
        "errors": errors,
        "semanticErrors": semantic_errors,
        "unsigned": signature_mode == "unsigned",
        "signatureMode": signature_mode,
        "signerFingerprint": signer_fingerprint,
        "warning": UNSIGNED_WARNING if signature_mode == "unsigned" else SIGNED_WARNING,
    }
