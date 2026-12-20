"""Spike D: local Ed25519 identity + signed attestation v2."""

import copy
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_attestation import CONFIG_SHA, NOW, approval, release_check, verdict  # noqa: E402
from witness.attestation import (  # noqa: E402
    PREDICATE_TYPE,
    PREDICATE_TYPE_V2,
    build_attestation,
    sign_attestation,
    verify_attestation,
)
from witness.local_identity import (  # noqa: E402
    IdentityError,
    ensure_local_identity,
    fingerprint,
    generate_identity,
    load_identity,
    load_registry,
    register_public_key,
    verify_signature_block,
)

pytest.importorskip("cryptography", reason="optional identity extra not installed")


def signed(signer=None, **overrides):
    kwargs = dict(verdict=verdict(), release_check=release_check(),
                  approval=approval(), config_sha256=CONFIG_SHA,
                  exported_at=NOW.isoformat(),
                  signer=signer or generate_identity("tester"))
    kwargs.update(overrides)
    return build_attestation(**kwargs)


def registry_for(identity, tmp_path, label="tester"):
    path = tmp_path / "registry.json"
    register_public_key(identity.public_key, label, registry_path=path)
    return load_registry(path)


def test_sign_verify_round_trip_trusted(tmp_path):
    identity = generate_identity("tester")
    att = signed(identity)
    assert att["predicateType"] == PREDICATE_TYPE_V2
    assert att["predicate"]["unsigned"] is False
    result = verify_attestation(att, trusted_registry=registry_for(identity, tmp_path))
    assert result["valid"] is True and result["releasable"] is True
    assert result["signatureMode"] == "signed-trusted"
    assert result["signerFingerprint"] == identity.fingerprint
    assert result["unsigned"] is False


def test_unsigned_v1_unchanged_and_labelled():
    att = build_attestation(verdict(), release_check(), approval(),
                            config_sha256=CONFIG_SHA, exported_at=NOW.isoformat())
    assert att["predicateType"] == PREDICATE_TYPE
    result = verify_attestation(att)
    assert result["valid"] is True
    assert result["signatureMode"] == "unsigned"
    assert result["signerFingerprint"] is None


def test_untrusted_key_labelled_and_require_trusted_fails(tmp_path):
    signer, other = generate_identity("a"), generate_identity("b")
    att = signed(signer)
    # No registry at all, and a registry holding a different key.
    assert verify_attestation(att)["signatureMode"] == "signed-untrusted-key"
    result = verify_attestation(att, trusted_registry=registry_for(other, tmp_path))
    assert result["valid"] is True  # labelled, not silently trusted
    assert result["signatureMode"] == "signed-untrusted-key"
    strict = verify_attestation(att, trusted_registry=registry_for(other, tmp_path),
                                require_trusted_signature=True)
    assert strict["valid"] is False and strict["releasable"] is False


def test_tamper_after_signing_fails_closed(tmp_path):
    identity = generate_identity("tester")
    att = signed(identity)
    att["predicate"]["humanApproval"]["approver"] = "Mallory"
    result = verify_attestation(att, trusted_registry=registry_for(identity, tmp_path))
    assert result["valid"] is False and result["releasable"] is False
    assert result["signatureMode"] == "signed-invalid"


def test_wrong_key_claim_fails_closed():
    signer, impostor = generate_identity("a"), generate_identity("b")
    att = signed(signer)
    # Claim the impostor's key/fingerprint over the signer's signature.
    att["predicate"]["signature"]["publicKey"] = impostor.public_key.hex()
    att["predicate"]["signature"]["fingerprint"] = impostor.fingerprint
    result = verify_attestation(att)
    assert result["valid"] is False
    assert result["signatureMode"] == "signed-invalid"
    # Fingerprint that does not match its own public key also fails.
    att2 = signed(signer)
    att2["predicate"]["signature"]["fingerprint"] = "0" * 64
    assert verify_attestation(att2)["signatureMode"] == "signed-invalid"


def test_signed_deny_stays_non_releasable(tmp_path):
    identity = generate_identity("tester")
    att = signed(identity, verdict=verdict("deny"), require_releasable=False)
    result = verify_attestation(att, trusted_registry=registry_for(identity, tmp_path))
    assert result["signatureMode"] == "signed-trusted"
    assert result["valid"] is True and result["releasable"] is False


def test_sign_existing_unsigned_export(tmp_path):
    identity = generate_identity("tester")
    unsigned = build_attestation(verdict(), release_check(), approval(),
                                 config_sha256=CONFIG_SHA,
                                 exported_at=NOW.isoformat())
    att = sign_attestation(unsigned, identity)
    assert unsigned["predicateType"] == PREDICATE_TYPE  # original untouched
    result = verify_attestation(att, trusted_registry=registry_for(identity, tmp_path))
    assert result["valid"] is True and result["signatureMode"] == "signed-trusted"


def test_key_ceremony_permissions_and_idempotence(tmp_path, monkeypatch):
    key_path = tmp_path / "spike-d" / "identity.key"
    registry_path = tmp_path / "spike-d" / "registry.json"
    identity = ensure_local_identity("tester", key_path=key_path,
                                     registry_path=registry_path)
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(key_path.parent.stat().st_mode) == 0o700
    again = ensure_local_identity("tester", key_path=key_path,
                                  registry_path=registry_path)
    assert again.fingerprint == identity.fingerprint  # never overwritten
    registry = load_registry(registry_path)
    assert registry[identity.fingerprint]["publicKeyHex"] == identity.public_key.hex()
    # Private seed is not in the registry.
    assert key_path.read_text().strip() not in registry_path.read_text()
    monkeypatch.setenv("SPIKE_D_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.delenv("SPIKE_D_PRIVATE_KEY_HEX", raising=False)
    assert load_identity().fingerprint == identity.fingerprint
    os.chmod(key_path, 0o644)
    with pytest.raises(IdentityError, match="chmod 600"):
        load_identity()


def test_missing_key_fails_honestly(tmp_path, monkeypatch):
    monkeypatch.delenv("SPIKE_D_PRIVATE_KEY_HEX", raising=False)
    monkeypatch.setenv("SPIKE_D_PRIVATE_KEY_FILE", str(tmp_path / "nope.key"))
    with pytest.raises(IdentityError, match="key ceremony"):
        load_identity()


def test_signature_block_domain_separation():
    identity = generate_identity("tester")
    block = identity.signature_block("domain-a", {"x": 1})
    assert verify_signature_block(block, "domain-a", {"x": 1})["mode"] == \
        "signed-untrusted-key"
    assert verify_signature_block(block, "domain-b", {"x": 1})["mode"] == \
        "signed-invalid"
    assert fingerprint(identity.public_key) == identity.fingerprint
    tampered = copy.deepcopy(block)
    tampered["signature"] = "00" * 64
    assert verify_signature_block(tampered, "domain-a", {"x": 1})["mode"] == \
        "signed-invalid"
