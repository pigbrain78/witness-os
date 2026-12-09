"""Witness OS v1 — independent verification agent.

Re-runs the work, re-derives every count from observed output, and
reports approve / deny / unknown with evidence. Never trusts a STATUS
file, a test count, or a "verified" label it did not observe itself,
and never writes code, never approves anything, and never deploys.

See DESIGN.md (section 5) for the architecture and section 7 for the
ten scenarios the test suite pins. See README.md for honest limits.
"""

__version__ = "1.0.0"
__checker__ = "witness-os v1"
