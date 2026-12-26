"""Witness OS local identity: one Ed25519 key, local only, no network.

SEC-025 role separation: Witness OS has its OWN signer identity,
distinct from the Release OS and SkillGate identities. This copy
therefore deliberately diverges from the formerly byte-identical
vendored Spike D copies: the default key is
``~/.config/witness-os/identity.key`` and the default registry is
``~/.config/witness-os/registry.json``. The legacy shared
``~/.config/spike-d/`` directory is refused before any read (key or
registry, default, env-named, explicit, or via symlink), and the
legacy ``SPIKE_D_*`` environment variables are ignored — copying or
reusing that key would keep one identity able to act in every role.
Migration: run ``witness identity-init --label <name>`` to mint a
fresh distinct key + registry entry (never overwrites); do NOT copy
the spike-d key. Attestations signed by the old shared key verify as
``signed-untrusted-key`` against the witness-os registry; trusting
them again would require deliberately enrolling that public key in
the witness-os registry, which re-shares the identity and is not
the migration path.

The private key never lives in a repo. It is loaded from, in order:
``WITNESS_OS_PRIVATE_KEY_HEX`` (32-byte Ed25519 seed, hex), the file
named by ``WITNESS_OS_PRIVATE_KEY_FILE``, or
``~/.config/witness-os/identity.key`` (hex seed, mode 600 inside a
mode-700 directory). The public-key registry is
``~/.config/witness-os/registry.json`` (or
``WITNESS_OS_REGISTRY_FILE``): fingerprint -> {label, publicKeyHex,
status, createdAt}. A fingerprint is the full sha256 hex of the raw
32-byte public key.

Honest limit: a signature proves the holder of this key approved or
exported the signed bytes. It does not prove legal identity, that the
holder is any named person, or that an underlying verdict is correct.
No transparency log, no network calls, ever.

``cryptography`` is an optional dependency, imported lazily; without
it every operation here raises :class:`IdentityUnavailableError`
rather than silently skipping signing or verification.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Union

ALGORITHM = "ed25519"
DEFAULT_DIR = Path.home() / ".config" / "witness-os"
LEGACY_SHARED_DIR = Path.home() / ".config" / "spike-d"
ENV_KEY_HEX = "WITNESS_OS_PRIVATE_KEY_HEX"
ENV_KEY_FILE = "WITNESS_OS_PRIVATE_KEY_FILE"
ENV_REGISTRY_FILE = "WITNESS_OS_REGISTRY_FILE"

SIGNED_WARNING = (
    "signed attestation: signature proves the holder of the named key "
    "exported these exact bytes, not legal identity and not that the "
    "underlying verdict is correct"
)


class IdentityError(ValueError):
    """Bad key material, registry, or signature block (fail closed)."""


class IdentityUnavailableError(RuntimeError):
    """cryptography is not installed; signing/verify has NOT happened."""


def _ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:
        raise IdentityUnavailableError(
            "cryptography is not installed; local identity signing/"
            "verification cannot run and has NOT passed. Install the "
            "optional 'identity' extra (cryptography) to use signed "
            "Witness OS attestations."
        ) from exc
    return ed25519, serialization


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def canonical_bytes(domain: str, value: Any) -> bytes:
    """Domain-separated canonical bytes: what signatures actually cover."""
    return (domain + "\n" + canonical_json(value)).encode("utf-8")


def fingerprint(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise IdentityError("Ed25519 public key must be 32 raw bytes")
    return hashlib.sha256(public_key).hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class LocalIdentity:
    """An Ed25519 private key held in memory; never serialized here."""

    def __init__(self, private_key: Any, label: Optional[str] = None):
        _, serialization = _ed25519()
        self._private_key = private_key
        self.label = label
        self.public_key = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public_key)

    def sign(self, payload: bytes) -> bytes:
        return self._private_key.sign(payload)

    def signature_block(self, domain: str, value: Any, *,
                        signed_at: Optional[str] = None) -> Dict[str, Any]:
        payload = canonical_bytes(domain, value)
        block: Dict[str, Any] = {
            "version": 2,
            "algorithm": ALGORITHM,
            "domain": domain,
            "publicKey": self.public_key.hex(),
            "fingerprint": self.fingerprint,
            "signature": self.sign(payload).hex(),
            "signedPayloadSha256": hashlib.sha256(payload).hexdigest(),
            "signedAt": signed_at or _now_iso(),
        }
        if self.label:
            block["signerLabel"] = self.label
        return block


def identity_from_seed(seed: bytes, label: Optional[str] = None) -> LocalIdentity:
    ed25519, _ = _ed25519()
    if len(seed) != 32:
        raise IdentityError("Ed25519 private seed must be 32 bytes")
    return LocalIdentity(ed25519.Ed25519PrivateKey.from_private_bytes(seed),
                         label=label)


def generate_identity(label: Optional[str] = None) -> LocalIdentity:
    ed25519, _ = _ed25519()
    return LocalIdentity(ed25519.Ed25519PrivateKey.generate(), label=label)


def _seed_bytes(identity: LocalIdentity) -> bytes:
    _, serialization = _ed25519()
    return identity._private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption())


def default_key_path() -> Path:
    env = os.environ.get(ENV_KEY_FILE)
    return Path(env).expanduser() if env else DEFAULT_DIR / "identity.key"


def default_registry_path() -> Path:
    env = os.environ.get(ENV_REGISTRY_FILE)
    return Path(env).expanduser() if env else DEFAULT_DIR / "registry.json"


def _resolved(path: Path) -> Path:
    try:
        return path.expanduser().resolve()
    except OSError:
        return path.expanduser().absolute()


def _refuse_legacy_shared_path(path: Path, kind: str) -> None:
    """SEC-025: refuse the legacy shared spike-d directory before
    any read or write. Resolving first means a symlink into it is
    refused too; the shared key must not become the Witness OS
    signer (or its registry the trust root) by pointing a path at
    it. A fresh distinct key (``witness identity-init``) is the
    only migration."""
    resolved = _resolved(path)
    legacy = _resolved(LEGACY_SHARED_DIR)
    if resolved == legacy or legacy in resolved.parents:
        raise IdentityError(
            f"refusing to use the legacy shared spike-d {kind} at "
            f"{path} as the Witness OS {kind} (SEC-025 role "
            "separation); run `witness identity-init --label <name>` "
            "to mint a distinct ~/.config/witness-os/ identity — "
            "do not copy the old key")


def _load_identity_from_path(path: Path,
                             label: Optional[str] = None) -> LocalIdentity:
    _refuse_legacy_shared_path(path, "identity key")
    if not path.exists():
        raise IdentityError(
            f"no Witness OS identity key at {path} and {ENV_KEY_HEX} "
            "unset; run the explicit key ceremony "
            "(`witness identity-init --label <name>`) first — it "
            "mints a distinct witness-os key, never the shared "
            "spike-d key")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise IdentityError(
            f"identity key file {path} is mode {mode:o}; refusing to use "
            "a key readable by group/other (chmod 600 it)")
    try:
        seed = bytes.fromhex(path.read_text().strip())
    except ValueError as exc:
        raise IdentityError(f"identity key file {path} is not hex seed") from exc
    return identity_from_seed(seed, label)


def load_identity(label: Optional[str] = None) -> LocalIdentity:
    """Load from env hex, env file, or ~/.config/witness-os/identity.key.

    Raises IdentityError when no key exists; never generates one
    implicitly, so signing can never silently mint a fresh identity,
    and never falls back to the legacy shared spike-d key (SEC-025).
    The legacy ``SPIKE_D_*`` variables are ignored.
    """
    hex_seed = os.environ.get(ENV_KEY_HEX)
    if hex_seed:
        try:
            return identity_from_seed(bytes.fromhex(hex_seed.strip()), label)
        except ValueError as exc:
            raise IdentityError(f"{ENV_KEY_HEX} is not valid hex seed") from exc
    return _load_identity_from_path(default_key_path(), label)


def load_registry(path: Optional[Union[str, Path]] = None) -> Dict[str, Any]:
    """Registry dict fingerprint -> entry; {} when no registry file.

    A registry inside the legacy shared spike-d directory is
    refused before it is read (SEC-025).
    """
    registry_path = Path(path).expanduser() if path else default_registry_path()
    _refuse_legacy_shared_path(registry_path, "registry")
    if not registry_path.exists():
        return {}
    try:
        data = json.loads(registry_path.read_text())
    except (OSError, ValueError) as exc:
        raise IdentityError(f"registry {registry_path} unreadable: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("keys", {}), dict):
        raise IdentityError(f"registry {registry_path} is malformed")
    return data.get("keys", {})


def _write_registry(keys: Dict[str, Any], path: Path) -> None:
    _refuse_legacy_shared_path(path, "registry")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"version": 1, "keys": keys},
                              indent=2, sort_keys=True) + "\n")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def register_public_key(public_key: bytes, label: str, *,
                        registry_path: Optional[Union[str, Path]] = None,
                        status: str = "active") -> str:
    """Add/refresh a public key in the registry; returns fingerprint."""
    fp = fingerprint(public_key)
    path = (Path(registry_path).expanduser() if registry_path
            else default_registry_path())
    _refuse_legacy_shared_path(path, "registry")
    keys = load_registry(path)
    existing = keys.get(fp, {})
    keys[fp] = {
        "label": label,
        "publicKeyHex": public_key.hex(),
        "fingerprint": fp,
        "status": status,
        "createdAt": existing.get("createdAt") or _now_iso(),
    }
    _write_registry(keys, path)
    return fp


def ensure_local_identity(label: str = "local-operator", *,
                          key_path: Optional[Union[str, Path]] = None,
                          registry_path: Optional[Union[str, Path]] = None,
                          ) -> LocalIdentity:
    """Explicit key ceremony: create key+registry entry if absent.

    Mints a fresh distinct witness-os key when none exists at the
    (default ``~/.config/witness-os/``) key path. Idempotent: an
    existing key file is loaded (mode-checked), never overwritten,
    and its public half is (re-)registered under ``label`` — unless
    that fingerprint is already registered under a different label,
    which refuses rather than silently renaming a signer. Refuses
    the legacy shared spike-d directory for key and registry before
    reading or minting anything (SEC-025).
    """
    if key_path is None and os.environ.get(ENV_KEY_HEX):
        raise IdentityError(
            f"{ENV_KEY_HEX} is set; the file key ceremony would mint a "
            "key the env seed then shadows — unset it and re-run "
            "identity-init")
    path = Path(key_path).expanduser() if key_path else default_key_path()
    _refuse_legacy_shared_path(path, "identity key")
    reg_path = (Path(registry_path).expanduser() if registry_path
                else default_registry_path())
    _refuse_legacy_shared_path(reg_path, "registry")
    load_registry(reg_path)  # fail before minting if registry is malformed
    if path.exists():
        identity = _load_identity_from_path(path, label)
    else:
        identity = generate_identity(label)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(path.parent, 0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, (_seed_bytes(identity).hex() + "\n").encode())
        finally:
            os.close(fd)
        os.chmod(path, 0o600)
    existing = load_registry(reg_path).get(identity.fingerprint)
    if isinstance(existing, dict) and existing.get("label") not in (None, label):
        raise IdentityError(
            f"key {identity.fingerprint[:16]}… is already registered "
            f"as {existing.get('label')!r}; refusing to re-register it "
            f"as {label!r}")
    register_public_key(identity.public_key, label,
                        registry_path=reg_path)
    return identity


def registry_trusts(registry: Dict[str, Any], public_key: bytes) -> bool:
    """True only when the registry holds this exact key, status active."""
    entry = registry.get(fingerprint(public_key))
    return bool(
        isinstance(entry, dict)
        and entry.get("status", "active") == "active"
        and entry.get("publicKeyHex") == public_key.hex()
        and entry.get("fingerprint") == fingerprint(public_key)
    )


def verify_signature_block(block: Any, domain: str, value: Any, *,
                           registry: Optional[Dict[str, Any]] = None,
                           ) -> Dict[str, Any]:
    """Verify a signature block over canonical_bytes(domain, value).

    Returns {mode, fingerprint, errors} where mode is one of
    ``signed-trusted`` (valid + registry holds the key),
    ``signed-untrusted-key`` (valid, key not registered / no registry),
    or ``signed-invalid`` (malformed, tampered, or wrong key).
    """
    def invalid(msg: str, fp: Optional[str] = None) -> Dict[str, Any]:
        return {"mode": "signed-invalid", "fingerprint": fp, "errors": [msg]}

    if not isinstance(block, dict):
        return invalid("signature block is not a JSON object")
    if block.get("algorithm") != ALGORITHM or block.get("version") != 2:
        return invalid("signature block algorithm/version not ed25519 v2")
    if block.get("domain") != domain:
        return invalid(f"signature domain {block.get('domain')!r} != {domain!r}")
    try:
        public_key = bytes.fromhex(str(block.get("publicKey", "")))
        signature = bytes.fromhex(str(block.get("signature", "")))
    except ValueError:
        return invalid("signature block publicKey/signature is not hex")
    if len(public_key) != 32 or len(signature) != 64:
        return invalid("signature block key/signature has wrong length")
    fp = fingerprint(public_key)
    if block.get("fingerprint") != fp:
        return invalid("signature fingerprint does not match its public key", fp)
    payload = canonical_bytes(domain, value)
    if block.get("signedPayloadSha256") != hashlib.sha256(payload).hexdigest():
        return invalid("signed payload hash mismatch — content was altered", fp)
    ed25519, _ = _ed25519()
    from cryptography.exceptions import InvalidSignature
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(public_key).verify(
            signature, payload)
    except InvalidSignature:
        return invalid("signature does not verify for this key/content", fp)
    trusted = bool(registry) and registry_trusts(registry, public_key)
    return {
        "mode": "signed-trusted" if trusted else "signed-untrusted-key",
        "fingerprint": fp,
        "errors": [],
    }
