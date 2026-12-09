"""`python -m witness` — same as the `witness` console entry point."""

from witness.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
