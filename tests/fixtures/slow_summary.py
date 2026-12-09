"""Slow-summary fixture for the --timeout tests (W1).

Sleeps N seconds (first argument, default 2), then prints a
parseable node-style test summary. A real script file — never
inline code — so the W2 refusal does not apply to it.
"""

import sys
import time

seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 2
time.sleep(seconds)
print("# tests 2")
print("# pass 2")
print("# fail 0")
print("# skipped 0")
