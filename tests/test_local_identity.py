"""Local Ed25519 identity + signed attestation v2 (SEC-025)."""

import copy
import json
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
from witness import local_identity  # noqa: E402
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
    key_path = tmp_path / "witness-os" / "identity.key"
    registry_path = tmp_path / "witness-os" / "registry.json"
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
    monkeypatch.setenv("WITNESS_OS_PRIVATE_KEY_FILE", str(key_path))
    monkeypatch.delenv("WITNESS_OS_PRIVATE_KEY_HEX", raising=False)
    assert load_identity().fingerprint == identity.fingerprint
    os.chmod(key_path, 0o644)
    with pytest.raises(IdentityError, match="chmod 600"):
        load_identity()


def test_missing_key_fails_honestly(tmp_path, monkeypatch):
    monkeypatch.delenv("WITNESS_OS_PRIVATE_KEY_HEX", raising=False)
    monkeypatch.setenv("WITNESS_OS_PRIVATE_KEY_FILE", str(tmp_path / "nope.key"))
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


# --- SEC-025: distinct witness-os identity, legacy spike-d refused ---

def _sec025_dirs(tmp_path, monkeypatch):
    """Point default/legacy dirs at tmp; legacy holds unreadable
    sentinels, so any read of them would fail differently (hex/JSON
    parse) than the SEC-025 refusal."""
    default_dir = tmp_path / "witness-os"
    legacy_dir = tmp_path / "spike-d"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "identity.key").write_text("not-a-hex-seed\n")
    os.chmod(legacy_dir / "identity.key", 0o600)
    (legacy_dir / "registry.json").write_text("not json\n")
    monkeypatch.setattr(local_identity, "DEFAULT_DIR", default_dir)
    monkeypatch.setattr(local_identity, "LEGACY_SHARED_DIR", legacy_dir)
    for var in ("WITNESS_OS_PRIVATE_KEY_HEX", "WITNESS_OS_PRIVATE_KEY_FILE",
                "WITNESS_OS_REGISTRY_FILE"):
        monkeypatch.delenv(var, raising=False)
    return default_dir, legacy_dir


def test_sec025_defaults_are_distinct_and_legacy_env_ignored(tmp_path, monkeypatch):
    default_dir, legacy_dir = _sec025_dirs(tmp_path, monkeypatch)
    monkeypatch.setenv("SPIKE_D_PRIVATE_KEY_FILE", str(legacy_dir / "identity.key"))
    monkeypatch.setenv("SPIKE_D_REGISTRY_FILE", str(legacy_dir / "registry.json"))
    monkeypatch.setenv("SPIKE_D_PRIVATE_KEY_HEX", "00" * 32)
    assert local_identity.default_key_path() == default_dir / "identity.key"
    assert local_identity.default_registry_path() == default_dir / "registry.json"
    # No witness-os key yet: honest ceremony error, not the legacy
    # sentinel parsed, not the legacy env seed used.
    with pytest.raises(IdentityError, match="key ceremony"):
        load_identity()
    assert load_registry() == {}


def test_sec025_legacy_dir_refused_before_read(tmp_path, monkeypatch):
    default_dir, legacy_dir = _sec025_dirs(tmp_path, monkeypatch)
    legacy_key = legacy_dir / "identity.key"
    legacy_registry = legacy_dir / "registry.json"
    # Env-named legacy key/registry.
    monkeypatch.setenv("WITNESS_OS_PRIVATE_KEY_FILE", str(legacy_key))
    with pytest.raises(IdentityError, match="SEC-025"):
        load_identity()
    monkeypatch.delenv("WITNESS_OS_PRIVATE_KEY_FILE")
    monkeypatch.setenv("WITNESS_OS_REGISTRY_FILE", str(legacy_registry))
    with pytest.raises(IdentityError, match="SEC-025"):
        load_registry()
    monkeypatch.delenv("WITNESS_OS_REGISTRY_FILE")
    # Explicit legacy registry, and registration into it.
    with pytest.raises(IdentityError, match="SEC-025"):
        load_registry(legacy_registry)
    with pytest.raises(IdentityError, match="SEC-025"):
        register_public_key(generate_identity("x").public_key, "x",
                            registry_path=legacy_registry)
    # Ceremony aimed at the legacy key mints/overwrites nothing there.
    with pytest.raises(IdentityError, match="SEC-025"):
        ensure_local_identity("tester", key_path=legacy_key,
                              registry_path=default_dir / "registry.json")
    assert legacy_key.read_text() == "not-a-hex-seed\n"
    # Ceremony with a legacy registry refuses before minting the key.
    with pytest.raises(IdentityError, match="SEC-025"):
        ensure_local_identity("tester", registry_path=legacy_registry)
    assert not (default_dir / "identity.key").exists()
    assert legacy_registry.read_text() == "not json\n"


def test_sec025_symlink_into_legacy_dir_refused(tmp_path, monkeypatch):
    default_dir, legacy_dir = _sec025_dirs(tmp_path, monkeypatch)
    default_dir.mkdir(parents=True)
    link = default_dir / "identity.key"
    try:
        link.symlink_to(legacy_dir / "identity.key")
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(IdentityError, match="SEC-025"):
        load_identity()
    with pytest.raises(IdentityError, match="SEC-025"):
        ensure_local_identity("tester")


def test_sec025_identity_init_mints_fresh_distinct_key(tmp_path, monkeypatch, capsys):
    default_dir, legacy_dir = _sec025_dirs(tmp_path, monkeypatch)
    from witness import cli
    assert cli.main(["identity-init", "--label", "tester"]) == 0
    out = capsys.readouterr().out
    report = json.loads(out)
    key_path = default_dir / "identity.key"
    registry_path = default_dir / "registry.json"
    assert key_path.exists() and registry_path.exists()
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(default_dir.stat().st_mode) == 0o700
    assert report["registry"] == str(registry_path)
    assert report["fingerprint"] in load_registry(registry_path)
    # Fresh mint, not a copy: legacy sentinel untouched, key material
    # never printed.
    assert (legacy_dir / "identity.key").read_text() == "not-a-hex-seed\n"
    assert key_path.read_text().strip() not in out
    # Idempotent: second ceremony loads the same witness-os key.
    assert cli.main(["identity-init", "--label", "tester"]) == 0
    assert json.loads(capsys.readouterr().out)["fingerprint"] == \
        report["fingerprint"]
    assert load_identity().fingerprint == report["fingerprint"]


def test_sec025_ceremony_refuses_env_seed_shadowing(tmp_path, monkeypatch):
    _sec025_dirs(tmp_path, monkeypatch)
    monkeypatch.setenv("WITNESS_OS_PRIVATE_KEY_HEX", "00" * 32)
    with pytest.raises(IdentityError, match="shadows"):
        ensure_local_identity("tester")
