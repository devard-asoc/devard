"""Bounded ZAP startup with stable diagnostics, shared by passive and active modes."""

import time

CODES = {"zap_start_timeout", "zap_start_failed"}


def wait_ready(process, probe, available_seconds):
    # Leave time for actual checks. The runner still enforces the whole job deadline.
    deadline = time.monotonic() + min(120, max(1, available_seconds - 30))
    while True:
        if process.poll() is not None:
            raise ValueError("zap_start_failed")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("zap_start_timeout")
        try:
            probe(min(2, remaining))
            return
        except Exception:
            if process.poll() is not None:
                raise ValueError("zap_start_failed") from None
            time.sleep(min(0.5, max(0, deadline - time.monotonic())))
