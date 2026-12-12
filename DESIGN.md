# Witness OS — Independent Verification Agent — Design

Design only. Nothing in this document was built, installed, or run.
Written 2026-12-09 from the Nebula agents review
(`~/workspace/reviews/2026-12-09-nebula-agents.md`) and the workspace
as it stands; every reuse claim below names the piece it rests on.

## 0. The gap, stated plainly

Sixteen agents on Nebula, and not one dedicated verifier. Everyone in
the fleet builds, optimizes, researches, or audits at the ecosystem
level; nobody's job is to independently re-check a claim.

The proof is from yesterday, not hypothetical. The governance suite's
status generator (`tools/status.ts`) read test output looking for lines
like `# tests 56`, while tsx actually prints `ℹ tests 56` — so it read
zero of everything, then computed "vectors executed" as 12 minus zero
skipped and wrote **PRODUCTION_COMPATIBLE** with zero tests observed.
No agent in the fleet existed to catch it. It was caught by running
the thing, not by any agent. The fix was verified in a temp copy on
2026-12-09: the regenerated STATUS.json was byte-identical to the
shipped file (30 of 30 constitutional tests passing, 12 production
vectors skipped, compatibility unverified) — the shipped file was
right, the generator was wrong, and nothing in the fleet was watching
the generator.

Witness OS exists so the next version of that bug gets caught by an
agent whose only job is catching it.

## 1. One sentence

**Witness OS re-runs the work, re-derives every count from observed
output, and reports approve / deny / unknown with evidence — it never
trusts a STATUS file, a test count, or a "verified" label it didn't
observe itself, and it never writes code, never approves anything,
and never deploys.**

## 2. What it does (and only this)

1. **Re-run and re-derive.** Given a claim ("46/46 tests pass",
   "9/9 invariants green", "reputation 1.018000"), Witness OS runs
   the suite itself and derives the numbers from the output it
   observed. A count it did not observe is reported as unknown, not
   as zero and not as the claimed number.
2. **Verify cross-implementation claims live.** The governance-suite
   pattern: TypeScript seals, Python verifies, digests identical.
   Witness OS performs the cross-check itself instead of reading
   someone else's report of it.
3. **Audit hash-chained ledgers.** Verify chain integrity, replay,
   and that status files match the runs that produced them. A STATUS
   file whose numbers match no observed run is a deny, with the
   mismatch named.
4. **Name the blind spot on every verdict.** Like SkillGate's evasion
   list: a clean verdict says "no violation found" and lists what it
   could not see — never "proven safe".
5. **Report into existing approval gates.** Its output is a verdict
   plus evidence, delivered to the gates that already exist
   (drquinn-os audits, WitnessedIntelligence approval-always). It
   never approves anything itself. A deny is a finding for a human,
   not a block it enforces.

## 3. What it deliberately does not do

- Write, modify, or "fix" code. A verifier that edits what it checks
  is grading its own homework.
- Approve, deploy, push, or release anything. Release enforcement is
  Release OS's job (the runner-up agent in the Nebula review), and
  it is a workflow the verifier enables, not the first build.
- Optimize anything (MVS, cost, budget). igor-os, play-os, and kid
  already cover that; another optimizer adds a fourth opinion, not a
  check.
- Scan by signature. SkillGate already does pre-execution analysis
  and there is no signature database to build on.
- Assign a single "trust score". WitnessedIntelligence already
  proved consensus is not correctness; a score would launder
  uncertainty into false precision.

## 4. What the stack already has (survey)

| Piece | What Witness OS reuses verbatim |
|---|---|
| **CrossLedgerVerify** (`~/workspace/CrossLedgerVerify/`) | Ledger-chain verification, replay, cross-ledger comparison. The audit engine already exists; Witness OS is its operator. |
| **PresenceGuard** (`~/workspace/PresenceGuard/`, 23/23 tests) | Verdict semantics: `unknown` is a first-class answer, silence is unknown, conflicting fresh observations are unknown, malformed input abstains. The verdict vocabulary Witness OS speaks. |
| **SkillGate** (`~/workspace/SkillGate/`, 27/27 tests) | The evasion-list discipline: every verdict names its blind spots (encoded payloads, date-gated behavior). Witness OS applies the same rule to test claims. |
| **Governance envelope** (governance-suite-2.1.0, verify.sh run 2026-12-08: all suites passed) | The cross-check pattern itself — canonical bytes, SHA-256 digests, Ed25519 signatures, hash chains, three implementations agreeing byte for byte — plus the status-generator bug as the founding regression fixture (see §7). |
| **NexusOne** (`~/workspace/NexusOne/`) | Hash-chained event ledgers (in-memory + SQLite, replay, checkpoints, transactions). Every verdict Witness OS issues is a ledger event. |
| **SovereignInferenceRouter** (M10 approval contract, v2 specified) | The approval JSON contract shape — affected party, expiry, reserve-after — for the verdict package a human approves against. |
| **TwoSignals** (`~/workspace/TwoSignals/`, 15/15 tests) | Two independent witnesses, disagreement at the same timestamp is an honest `unknown`. Witness OS is the second witness by construction. |
| **ChronosAuditor** (`~/workspace/ChronosAuditor/`, 50 tests) | Adversarial verification: ledger-chain verification, build reproduction, deterministic-output checks, degradation detection. The meta-pattern for "who watches the witness" (§6). |
| **WitnessedIntelligence** (`~/workspace/WitnessedIntelligence/`, 30 tests) | The approval-always loop Witness OS reports into: independent readers, disagreement shown, named-approver gate, signed promotion event. |
| **Sovereign Envelope v2** (`~/workspace/SovereignEnvelope/`, 68 + 65 tests, cross-check PASS) | The sealed verdict package: a verdict travels as an envelope message, verifiable across implementations. |

Two patterns run through all of it, and both are this design's
foundation: **nothing consequential happens without a human approval
event recorded in a hash-chained ledger**, and **uncertainty is
reported as `unknown`, never papered over with a confident wrong
answer**.

## 5. Architecture

```
a claim arrives (STATUS file, test count, cross-check report,
ledger, release candidate)
        │
        ▼
  [1] intake: hash the artifact, record provenance
      (source, arrival time, claimed author, claimed numbers)
      — the claim is evidence, not fact
        │
        ▼
  [2] re-run: execute the suite / cross-check / ledger audit
      in a clean checkout, with the project's own runners
      (pytest, node:test, tsx, verify.sh)
        │
        ▼
  [3] re-derive: parse observed output only — never the
      artifact's own summary — and compute the numbers
        │
        ▼
  [4] compare: observed vs claimed, field by field
      match → approve (with evidence)
      mismatch → deny (with the exact mismatch named)
      could not run / could not parse → unknown
      (with the reason and the blind spot named)
        │
        ▼
  [5] seal: verdict + evidence + blind spots → NexusOne
      ledger event → approval gate (human decides)
```

### Verdict schema (v1)

```json
{
  "verdict": "approve | deny | unknown",
  "claim": { "artifact": "<sha-256>", "claimed": { "...": "..." } },
  "observed": { "...": "..." },
  "evidence": ["<runner output excerpt, with command and exit code>"],
  "mismatches": ["<field>: claimed X, observed Y"],
  "blind_spots": ["<what this check could not see>"],
  "checked_at": "<iso-8601>",
  "checker": "witness-os v1"
}
```

Rules, mirroring PresenceGuard:

- `approve` requires every claimed number to have an observed match.
  One unobserved field downgrades the whole verdict to `unknown`,
  never to a partial approve.
- `deny` requires a named mismatch (claimed X, observed Y), not a
  feeling. A deny names the field.
- `unknown` is the default whenever the run could not complete, the
  output could not be parsed, or the claim is about something
  unobservable. Unknown is a finding, not a failure.
- A verdict never contains an identifier it does not need: no MACs,
  no device IDs, no account identifiers, no addresses — the
  PhoneBlackBox identifier rule applies throughout.

### Access model

Read-only, by design and by enforcement:

- Read access to repos (ties to Nebula upgrade #3, the GitHub
  toolkit for software-engineer — Witness OS needs the read half of
  it) and to ledger files.
- Test runners: pytest, node:test, tsx, verify.sh. It runs code only
  inside the project's own test harness, in a clean checkout, and
  never runs an artifact it has not hashed first.
- No code writes, no deploys, no approvals, no network writes, no
  credential access. Its output is a verdict plus evidence.
- Every run is itself logged, so the witness can be audited
  (see §6).

## 6. Who watches the witness

A verifier is a single point of trust, and the design says so
instead of hiding it. Three mitigations, in order:

1. **Deterministic re-runs.** Two Witness OS runs over the same
   artifact and the same checkout must produce the same verdict.
   Non-determinism is itself a finding (unknown, with the
   divergence named).
2. **ChronosAuditor over the verifier.** The same degradation
   detection that watches drift rates watches Witness OS's own
   verdict history: a sudden change in approve rate, or a run of
   unknowns, is flagged for a human.
3. **Second witness on demand.** For release-grade claims, a second
   independent run (different checkout, same spec) must agree —
   the TwoSignals pattern applied to verification itself.
   Disagreement is `unknown`, not a tie-break.

## 7. Test plan (concrete scenarios)

1. **The founding regression.** Feed it the governance suite's
   buggy `tools/status.ts` output and a STATUS.json claiming
   PRODUCTION_COMPATIBLE: verdict must be `deny`, naming "vectors
   executed: claimed 12, observed 0". This is the bug that justifies
   the agent; the agent must catch it.
2. **Honest claim.** Settlement Race Lab merged (46/46 tests,
   synapse-guarded 40/40, reputation 1.018000, 9/9 PASS): re-run,
   re-derive, verdict `approve` with evidence.
3. **Tampered ledger.** Flip one byte in a NexusOne chain: chain
   verification fails, verdict `deny`, mismatch named.
4. **Cross-implementation mismatch.** TypeScript seals, Python
   verifies, digests differ: verdict `deny`.
5. **Unparseable output.** A runner that prints no summary lines:
   verdict `unknown` — and, crucially, it must refuse to write any
   summary at all, the same fail-closed rule the parser fix
   adopted. (The parser fix is the precedent: read both `# tests N`
   and `ℹ tests N`, refuse to write if nothing parses.)
6. **Unrunnable claim.** A claim about a suite whose runner is
   missing: verdict `unknown`, blind spot named, never approve.
7. **Partial claim.** 9 of 10 claimed numbers observed matching,
   one unobserved: verdict `unknown`, not a partial approve.
8. **Determinism.** Same artifact, two runs: identical verdicts,
   or the divergence is itself reported.
9. **Adversarial: a STATUS file edited to match a real run.**
   Numbers match, but the file's hash does not match the run that
   produced it: verdict `deny` — the file must match the run, not
   just the numbers.
10. **Slow drift.** Ten consecutive verdicts trending approve →
    unknown with no code change: ChronosAuditor flags the verifier's
    own degradation.

## 8. Nebula fit and registration

- **Name:** `witness-os`. Fits the fleet (igor-os, play-os,
  drquinn-os, skillgraph-os) and the theme (WitnessedIntelligence,
  TwoSignals witnesses, agent-sentinel's off-box witness).
- **Needs to start:** GitHub read access, test runners (pytest,
  node:test, tsx), ledger read access, and the verdict schema in §5.
- **Needs from the fleet:** software-engineer exposes repos for
  read; drquinn-os and failure-analyst accept verdicts as audit
  input; the shared cost ledger (Nebula upgrade #4) is *not* a
  dependency — Witness OS verifies claims, it does not price them.
- **Ordering vs Manus Prime:** Manus Prime is the trust layer that
  should govern the scoped reconnects, and it is **blocked** pending
  Angela's fresh explicit go-ahead in plain words — that has not
  changed, and this design does not retry it. Witness OS does not
  govern grants, so it can be designed and built without Manus
  Prime; but its verdicts feed the same approval gates Manus Prime
  would govern, so the two meet at the gate. Decide Manus Prime
  first for the reconnects; build Witness OS in parallel for the
  verification gap. Neither decision substitutes for the other.

## 9. What not to build as Witness OS

- Another optimizer (igor-os, play-os, kid already cover MVS/cost/
  budget), another researcher (research-agent + insightmesh), or a
  signature-based scanner (SkillGate already does pre-execution
  analysis, no signature database exists).
- Release OS — the runner-up. It enforces release gates
  (OKComputer's three blocked gates, PresenceGuard's gates) plus
  GitHub pushes and TestFlight. Real, but it is a workflow the
  verifier enables, not the first build. Build the verifier, then
  the release enforcer can trust what it enforces.

## 10. Build sequence

1. **This design doc** — done here, design only.
2. **Verdict schema + first build (Witness OS v1):** a verifier CLI
   — `witness <artifact>` → verdict JSON + human-readable report;
   intake (hash + provenance); re-runner (pytest / node:test /
   tsx / verify.sh); re-deriver (observed-output parsing only,
   fail-closed on unparseable output); ledger append (NexusOne);
   the 10 scenarios in §7 as its test suite, including the founding
   regression pinned as a test, not a story.
3. **Nebula registration:** `witness-os` joins the fleet with
   read-only grants, scoped per repo, through the trust registry
   once Manus Prime is decided.
4. **Later:** Release OS, built on verdicts Witness OS produces.

## 11. Open decisions for Angela

1. **Build it?** Design first (this doc) — or straight to the v1
   build in §10 step 2?
2. **Scope of the first build:** verify test-count and ledger claims
   only, or include the cross-implementation live check from the
   start?
3. **Where do verdicts go?** Into the existing approval gates only,
   or also a standing verdict ledger she can read any time?
4. **Manus Prime:** still blocked pending her word — decide it
   alongside, or keep Witness OS fully independent of it?

## 12. Attestation export (built 2026-12-12)

Witness verdicts can leave the standing ledger as an unsigned
in-toto Statement with an SLSA-flavoured predicate
(`witness/attestation.py`). The subject digest is the exact Release
OS config hash; the predicate embeds the Witness verdict, the Release
OS check, and the human approval record, each bound by canonical-JSON
sha-256, plus the export timestamp and a whole-document digest.
Verification is offline and semantic: bindings and digest must match,
and the releasable flag must agree with recomputed evidence — fresh
approve + fresh cleared check + approval for the same config resting
on that check event. Deny/unknown/stale/blocked evidence cannot
export as releasable. No signing key, transparency log, or network is
involved, so verification proves consistency and binding, not
authorship; anchoring the digest is the operator's trusted step.
