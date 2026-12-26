# Witness OS v1 — Independent Verification Agent

**Re-run the work, re-derive every count from observed output, and
report approve / deny / unknown with evidence.** It never trusts a
STATUS file, a test count, or a "verified" label it didn't observe
itself, and it never writes code, never approves anything, and never
deploys. Design: [DESIGN.md](DESIGN.md).

## Honest limits — read this first

- A clean verdict says **"no violation found in the claimed numbers"**
  and lists what it could not see. It never says "proven safe".
  Static checks prove the presence of a mismatch, never the absence
  of all problems.
- It verifies **numbers**, not meaning: a passing suite can still
  test the wrong thing, and identical digests prove two artifacts
  agree byte for byte, not that either one is correct.
- Chain verification detects **later tampering** with a stored event;
  it does not prove the original event was truthful.
- The re-runner executes a project's own test harness in the
  directory you point it at, after hashing the artifact. That is
  the default (**in-place**). `--clean-checkout` re-runs in a
  fresh checkout instead: a `git worktree` at the repo's HEAD when
  the run directory is inside a git repo, else a temp copy of the
  directory. The verdict records which mode ran
  (`observed.run_mode`, plus `observed.checkout_head` for a
  worktree); the full record (mode, head, path as used) is sealed
  in the ledger provenance and shown in the report. The temp
  checkout is removed after the run, so the HEAD hash is the
  durable part of the record — the path alone proves nothing once
  the temp dir is gone.
- Network-isolated re-runs (`--isolated`) run the harness under
  bubblewrap (`bwrap`, present on this Linux host): user/net/pid/
  ipc/uts namespaces, no network, `/usr` plus an allowlist of
  `/etc` files read-only, the run directory read-write, and —
  when the harness executable lives outside `/usr`, e.g. a venv
  python — only that runtime root read-only. The real `$HOME` is
  **not mounted** (nor is `/opt` as a whole): `/home` is a fresh
  tmpfs and `HOME` is an empty synthetic `/home/sandbox`, and the
  environment is cleared except for HOME/PATH/TMPDIR/LANG/
  PYTHONNOUSERSITE, so `~/.ssh`, other projects and host env
  secrets are absent inside. The run directory itself is exposed
  read-write by design — point `--cwd` at the project, not a
  parent tree; a run dir that is `$HOME` or an ancestor of it is
  refused. `/proc` is not mounted — this host refuses the mount —
  so the sandbox runs without it. When `bwrap` is not available
  the flag exits 2 and runs nothing, rather than claiming
  isolation it cannot enforce.
- Every verdict is sealed in a **standing ledger** at
  `~/.local/share/witness-os/verdicts.sqlite` (NexusOne
  hash-chained SQLite), readable any time with
  `witness verdicts` or one `sqlite3` line (see below).
  `--ledger PATH` overrides it (e.g. the approval-gate ledger);
  `--no-standing-ledger` / `--no-ledger` skips the append.
- `vectors_total` (status claims) is a **suite parameter** — the
  number of production vectors the suite defines — taken from the
  claim, not counted from the vectors file. That is named as a
  blind spot on every status verdict.
- Constitutional counts in a STATUS.json are **not independently
  checked**: the runner output does not separate constitutional from
  production tests. They are named in the blind spots, never
  silently assumed.
- Witness OS is a **single point of trust** by design. Mitigations
  (DESIGN.md §6): deterministic re-runs, drift detection over its
  own verdict history (`witness.drift`), and `--second-witness`.
- Re-runs time out after **300s by default**; pass `--timeout
  SECONDS` for long suites (e.g. `--timeout 2100` for a ~34 min
  run). A timed-out re-run is **unknown**, and the reason names the
  timeout. The MambaBench 32K claim returned UNKNOWN under v1
  because the 300s cap was never plumbed through — it is now
  verifiable with `--timeout 2100`, and it **was** re-run that way
  on 2026-12-09/10 (~33 min): verdict **approve**, see below.
- A claim file's re-run command must be a project's own test
  harness, **never inline code**: `python -c`, `node -e`,
  `bash -c`, `sh -c` and any other `-c`/`-e` argument are refused
  before anything runs (CLI exit 2). See the Access model below.
- No single "trust score" exists anywhere in this package, on
  purpose. A score would launder uncertainty into false precision.

## Usage

```bash
# Verify a STATUS.json claim (re-runs the suite, re-derives counts)
python -m witness path/to/STATUS.json --command "bash verify.sh"

# Verify a test-count claim
python -m witness claim.json --type test \
    --claimed '{"tests": 46, "passed": 46, "failed": 0, "skipped": 0, "errors": 0}' \
    --command "python -m pytest -q" --cwd path/to/project

# Verify a NexusOne ledger file
python -m witness chain.sqlite --type ledger --claimed '{"chain_valid": true}'

# Verify two implementations agree (digests recomputed at check time)
python -m witness sealed.bin --type cross --a sealed-by-ts.bin --b verified-by-py.bin \
    --claimed '{"digests_match": true}'

# Second witness: run verify() twice; disagreement is unknown
python -m witness STATUS.json --command "bash verify.sh" --second-witness

# Long suite: raise the re-run timeout (default 300s)
python -m witness claim.json --type test \
    --claimed '{"tests": 2, "passed": 2, "failed": 0, "skipped": 0, "errors": 0}' \
    --command "python bench.py" --cwd path/to/project --timeout 2100

# Clean checkout: re-run in a git worktree at HEAD (or a temp copy)
python -m witness claim.json --type test \
    --claimed '{"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}' \
    --command "python -m pytest -q" --cwd path/to/project --clean-checkout

# Network-isolated re-run (bubblewrap; exits 2 when bwrap is missing)
python -m witness claim.json --type test \
    --claimed '{"tests": 4, "passed": 4, "failed": 0, "skipped": 0, "errors": 0}' \
    --command "python -m pytest -q" --cwd path/to/project --isolated

# Read the standing verdict ledger any time
python -m witness verdicts
python -m witness verdicts --verdict deny --limit 10
python -m witness verdicts --json

# JSON only / no ledger append
python -m witness STATUS.json --command "bash verify.sh" --json --no-ledger
```

Exit code: **0** = a verdict was produced (approve, deny, or
unknown — a deny is a finding for a human, not a failure).
**2** = the witness itself errored (artifact missing, claim
malformed, no re-run command, isolation requested but unavailable).
By default every verdict is appended as a `witness_verdict` event
to the standing ledger `~/.local/share/witness-os/verdicts.sqlite`;
`--ledger PATH` overrides, `--no-ledger` / `--no-standing-ledger`
skips. Ledger append is fail-soft: if the ledger is unavailable
the verdict is still reported and the failure is named. The ledger
backend is the NexusOne `SQLiteBackend` (primary, imported read-only
from `~/workspace/NexusOne`); only if that import fails does the
vendored stdlib-only copy in `witness/sqlite_backend.py` engage
(same events schema and hash recipe, so either backend's chain
verifies under `ledger_audit`). Default behavior is unchanged.

## Reading the standing ledger

```bash
# The usable one: newest first, with the hash-chain check
python -m witness verdicts
python -m witness verdicts --verdict deny --limit 10
python -m witness verdicts --ledger path/to/other.sqlite

# Or one sqlite3 line (the payload is JSON; the verdict lives at $.verdict.verdict)
sqlite3 ~/.local/share/witness-os/verdicts.sqlite \
  "SELECT seq, timestamp, json_extract(payload,'$.verdict.verdict') FROM events ORDER BY seq DESC LIMIT 20;"
```

Each ledger event carries the verdict plus its provenance
(artifact hash, claimed author, arrival time, and the checkout
record: mode, HEAD, path as used).

## Claim file format (`--claim claim.json`)

```json
{
  "author": "trace-governance",
  "type": "status",
  "claimed": {"vectors_executed": 12, "vectors_skipped": 0,
              "vectors_failed": 0,
              "production_compatibility": "PRODUCTION_COMPATIBLE"},
  "command": ["bash", "verify.sh"],
  "cwd": "/path/to/project",
  "vectors_total": 12,
  "run_record": {"artifact_sha256": "<hash recorded by the producing run>"}
}
```

For a cross claim, name which implementation produced each
artifact:

```json
{
  "type": "cross",
  "claimed": {"digests_match": true},
  "cross_a": "sealed-by-ts.bin",
  "cross_b": "verified-by-py.bin",
  "producer_a": "envelope-ts",
  "producer_b": "envelope-py"
}
```

When both producers are present and equal, the verdict names a
blind spot — both artifacts came from the same implementation, so
their agreement is **not independent evidence** (same-base-model
self-critique is structurally biased). When they differ, the blind
spot notes the producers differ instead.

For a status claim with no explicit `claimed`, the numbers are
extracted from the STATUS.json artifact itself. `run_record` binds
the file to the run that produced it: a file edited after the run
is a **deny**, even if its numbers match (scenario 9).

A STATUS.json uses this shape (see `fixtures/`):

```json
{
  "vectors_total": 12,
  "vectors_executed": 0,
  "vectors_skipped": 12,
  "vectors_failed": 0,
  "production_compatibility": "PRODUCTION_COMPATIBILITY_UNVERIFIED",
  "constitutional": {"passed": 30, "total": 30}
}
```

## Verdict schema (DESIGN.md §5, exact)

```json
{
  "verdict": "approve | deny | unknown",
  "claim": {"artifact": "<sha-256>", "claimed": {"...": "..."}},
  "observed": {"...": "..."},
  "evidence": ["<runner output excerpt, with command and exit code>"],
  "mismatches": ["<field>: claimed X, observed Y"],
  "blind_spots": ["<what this check could not see>"],
  "checked_at": "<iso-8601>",
  "checker": "witness-os v1"
}
```

Decision rules:

- **approve** requires every claimed number to have an observed
  match. One unobserved field downgrades the whole verdict to
  **unknown**, never to a partial approve.
- **deny** requires a named mismatch (`field: claimed X, observed Y`).
  Precedence, pinned by test: a proven mismatch beats an unobserved
  field — a false claim is a deny even if another field could not
  be observed.
- **unknown** is the default whenever the run could not complete
  (runner missing, timeout), the output could not be parsed, or the
  claim is about something unobservable.
- If no summary lines parse at all, Witness OS **refuses to write
  any summary** — fail-closed, per the governance-parser fix
  precedent. Both `# tests N` and `ℹ tests N` lines parse.
- Evidence is **verbatim observed output**: the output portion of
  every evidence line (after the `cmd: ...` header) is a substring
  of what the runner actually printed — pinned by test in
  `tests/test_upgrades.py` (W4).

## Attestation export (offline; unsigned v1, signed v2)

A Witness verdict, a Release OS check, and the human approval record
can be exported as one in-toto/SLSA-shaped attestation JSON, bound to
the exact release config hash:

```bash
python -m witness attest --verdict verdict.json \
    --release-check check.json --approval approval.json \
    --config-sha256 <exact config sha-256> --out attestation.json
python -m witness verify-attestation attestation.json \
    --config-sha256 <exact config sha-256>
# Signed v2: one-time local key ceremony (mints a fresh distinct
# witness-os key), then --sign.
python -m witness identity-init --label local-operator
python -m witness attest ... --sign --out attestation.json
python -m witness verify-attestation attestation.json --require-trusted
```

Releasable requires a fresh Witness **approve**, a fresh Release OS
**cleared** check with every gate/check passing, and a human approval
for the same config hash resting on that check event. Deny, unknown,
stale, blocked, or mismatched evidence refuses releasable export; with
`--allow-non-releasable` it exports only as explicitly
`releasable: false` with reasons named. Tampering with the verdict,
config digest, approval, release check, or export timestamp fails
offline verification, and recomputing the digest cannot launder a
deny into releasable because the verifier recomputes the semantics.

Unsigned v1 proves internal consistency and binding, not authorship.
Signed v2 adds an Ed25519 signature block over the canonical
attestation bytes (`witness/local_identity.py`; optional
`cryptography` extra). SEC-025 role separation: Witness OS has its
own signer, distinct from Release OS and SkillGate. The private key
lives outside any repo (`~/.config/witness-os/identity.key`, mode
600 in a 700 directory, or `WITNESS_OS_PRIVATE_KEY_HEX` /
`WITNESS_OS_PRIVATE_KEY_FILE`); the public fingerprint registry is
`~/.config/witness-os/registry.json` (or `WITNESS_OS_REGISTRY_FILE`).
The legacy shared `~/.config/spike-d/` directory is refused before
any read — key or registry, default, env-named, explicit, or via
symlink — and the legacy `SPIKE_D_*` variables are ignored.
Migration is `witness identity-init`, which mints a fresh distinct
key; do not copy the old shared key. Attestations signed by that
old key verify as `signed-untrusted-key` against the witness-os
registry. Verification reports
`signatureMode`: `unsigned`, `signed-untrusted-key` (valid signature,
key not registered), `signed-trusted`, or `signed-invalid`
(tampered/wrong key — fails closed; deny/unknown/stale still cannot
verify as releasable, signed or not). Honest limit: a signature
proves the holder of that key exported these exact bytes — not legal
identity, and not that the underlying verdict is correct. No
transparency log, no network.

## Access model

Read-only, by design and by enforcement:

- Read access to repos and ledger files; test runners (pytest,
  node:test, tsx, verify.sh) run only inside the project's own test
  harness, and never before the artifact has been hashed.
- **No inline code, ever.** A claim file's re-run command must be a
  project's own test harness, never `python -c`, `node -e`,
  `bash -c`, or any command containing a `-c`/`-e` argument.
  `witness.witness.validate_command` refuses such a command before
  anything runs (ValueError → CLI exit 2). The refusal applies
  only to claim-supplied re-run commands: `runner.run_command`
  itself still runs whatever it is given, and its own tests use
  `-c` directly. Rationale: an agent's own verification steps can
  become the attack path if the verifier executes code supplied in
  the claim itself (Conartist preprint, arXiv, 23 Nov 2026). The
  check is deliberately broad — it also rejects e.g. `pytest -c`
  (a config-file flag) — because a verifier that guesses which
  `-c` is "safe" is guessing wrong somewhere.
- No code writes, no deploys, no approvals, no network writes, no
  credential access. Its output is a verdict plus evidence.
- Every verdict is sealed as a NexusOne ledger event
  (`witness/ledger.py`, fail-soft). NexusOne is imported read-only
  via `sys.path` and never modified.

## The ten scenarios (DESIGN.md §7, `tests/test_scenarios.py`)

1. **Founding regression** — buggy `tools/status.ts` output + a
   STATUS.json claiming PRODUCTION_COMPATIBLE → **deny**, naming
   "vectors executed: claimed 12, observed 0".
2. **Honest claim** — a real suite re-run, claimed numbers match
   observed → **approve** with evidence.
3. **Tampered ledger** — one byte flipped in a NexusOne chain →
   **deny**, first bad event seq named.
4. **Cross-implementation mismatch** — digests differ → **deny**.
5. **Unparseable output** — no summary lines → **unknown**, and no
   summary is written at all.
6. **Unrunnable claim** — runner missing → **unknown**, blind spot
   named, never approve.
7. **Partial claim** — 9 of 10 numbers observed matching, one
   unobserved → **unknown**, not a partial approve.
8. **Determinism** — same artifact, two runs: identical verdicts;
   a second witness that disagrees → **unknown**.
9. **Adversarial STATUS edit** — numbers match a real run but the
   file's hash no longer matches the producing run → **deny**.
10. **Slow drift** — ten verdicts trending approve → unknown →
    drift flagged for a human.

## Layout

- `witness/` — the package: `intake` (hash + provenance),
  `runner` (test-harness execution, incl. `--isolated`
  bubblewrap runs), `checkout` (clean-checkout worktree / temp
  copy), `derive` (observed-output parsing, fail-closed),
  `verdict` (schema + decision rules),
  `crosscheck` (digest comparison), `ledger_audit` (independent
  hash-chain recomputation), `drift` (verdict-history degradation),
  `witness` (orchestration + second witness), `ledger` (NexusOne
  append, fail-soft; vendored `sqlite_backend` fallback only;
  standing ledger default + `read_verdicts`),
  `attestation` (offline in-toto/SLSA-shaped export + verification,
  unsigned v1 / signed v2), `local_identity` (distinct witness-os Ed25519 key, SEC-025,
  registry, sign/verify), `cli` (`witness <artifact>`,
  `witness verdicts`, `witness attest`, `witness verify-attestation`,
  `witness identity-init`).
- `tests/` — unit tests plus the ten scenarios.
- `fixtures/` — the founding-regression evidence (buggy-claim
  STATUS.json, real tsx output), an honest STATUS.json, and a
  small honest suite re-run for real.
- `demo.py` — approve + deny + unknown, sealed in a temp ledger.

## Run

```bash
~/workspace/venvs/main-venv/bin/python -m pytest tests/ -q
~/workspace/venvs/main-venv/bin/python demo.py
```

## Verification log

- **MambaBench 32K claim: APPROVE (re-run 2026-12-09/10).**
  `~/workspace/MambaBench/results/20261209T1839Z-32k.claim.json`
  (2 runs at 32K) re-run with `--timeout 2100` (23:35–00:08 UTC,
  ~33 min, inside the cap): observed tests=2, passed=2, failed=0,
  skipped=0 — no mismatches, verdict **approve** (checked
  2026-12-10T00:08:16Z). The re-run reproduced the pattern
  (mamba prompt 31.1 tok/s, decode 8.5, RSS 537 MB; qwen prompt
  26.5, decode 2.7, RSS 993 MB). Re-run results:
  `results/20261209T1839Z-32k-rerun.json` in MambaBench. This was
  the claim file named for the re-run; it is a 2-run 32K claim,
  not the 12-run one.
- **MambaBench 12-run claim: APPROVE (re-run 2026-12-10).**
  `~/workspace/MambaBench/results/20261209T1805Z.claim.json`
  (12 runs, 10 passed / 2 failed) re-run with `--timeout 2100`
  (02:14–02:46 UTC, ~32 min, inside the cap): observed tests=12,
  passed=10, failed=2, skipped=0 — no mismatches, verdict
  **approve** (checked 2026-12-10T02:46:21Z). The two failures
  reproduced exactly as predicted: mamba-370m @32768 and
  qwen2.5-0.5b @32768 both timed out at the 600s client timeout
  in the claim's own command. Re-run results:
  `results/20261209T1805Z-rerun.json` in MambaBench.

## Deviations from DESIGN.md

- **Scenario 2** uses a small honest fixture suite (4 tests,
  `fixtures/honest_project/`) instead of the Settlement Race Lab's
  46-test suite: running another project's suite would write
  caches into that project. The scenario's shape — a true claim
  re-run for real — is unchanged.
- **Clean-checkout mode is implemented** (`--clean-checkout`,
  `witness/checkout.py`); the default is still in-place, and the
  verdict records which mode ran.
- **Deny beats unknown** when both a mismatch and an unobserved
  field exist (precedence pinned by test). The design lists both
  rules without ordering them; this build orders them and says so.
