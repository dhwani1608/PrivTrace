"""Cloud Run Job entry point: `python -m privtrace.autopilot.job` with AUTOPILOT_RUN_ID set.

The job runs in its own container (same image), so a misbehaving patch or test suite cannot touch
the API process. See docs/AUTOPILOT.md for the job spec and the egress lock-down (only Google APIs).
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    from privtrace.api.jobs import run_autopilot_job
    from privtrace.db.session import get_sessionmaker

    run_id = os.environ.get("AUTOPILOT_RUN_ID")
    if not run_id:
        print("AUTOPILOT_RUN_ID is required", file=sys.stderr)
        return 2
    top = int(os.environ.get("AUTOPILOT_TOP", "3"))
    rule_ids = [r for r in os.environ.get("AUTOPILOT_RULE_IDS", "").split(",") if r] or None
    run_autopilot_job(get_sessionmaker(), run_id, top, rule_ids)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
