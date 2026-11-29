"""Cloud Run Job entry point for scans and Autopilot runs: `python -m privtrace.jobs_entry`.

Env: PRIVTRACE_JOB_KIND=scan|autopilot, SCAN_ID or AUTOPILOT_RUN_ID (+ USE_AI, TOP, RULE_IDS).
One execution = one unit of work in its own container; the container (and any code in it) is gone
when it exits.
"""

from __future__ import annotations

import os
import sys


def main() -> int:
    from privtrace.core.logging import setup_logging
    from privtrace.db.session import get_sessionmaker

    setup_logging()
    kind = os.environ.get("PRIVTRACE_JOB_KIND", "scan")
    sm = get_sessionmaker()
    if kind == "scan":
        from privtrace.api.jobs import run_job
        from privtrace.db.models import ScanRecord

        scan_id = os.environ["SCAN_ID"]
        zip_bytes = None
        with sm() as s:
            rec = s.get(ScanRecord, scan_id)
            is_zip = rec is not None and rec.source_type == "zip"
        if is_zip:
            from privtrace.dispatch import Dispatcher

            zip_bytes = Dispatcher().fetch_upload(scan_id)
        run_job(sm, scan_id, zip_bytes, use_ai=os.environ.get("USE_AI", "True") == "True")
        return 0
    if kind == "autopilot":
        from privtrace.autopilot.job import main as autopilot_main

        return autopilot_main()
    print(f"unknown PRIVTRACE_JOB_KIND {kind!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
