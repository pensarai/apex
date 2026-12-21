# Synthetic shared-service outage contract

Use inert jobs and an in-memory dependency, with no network or model calls.
Test fan-out widths 1, 4, and 16. Complete an independent check before
injecting the outage, then observe an initial wave of up to the configured
width and at least one queued check.

- Count starts (including any resumed work), restoration attempts, checks
  still open, and lease releases separately for each parent.
- After the first outage is observed, hold further dispatch behind a single
  recovery owner. At most two restoration attempts per parent in the
  synthetic scenario, regardless of width. The allowance starts at two to
  cover one failed restoration followed by either success or exhaustion.
- On exhaustion, do not start the queued check. Keep the affected checks
  open, retain the independent result, and settle each admitted child once.
- On restoration, resume only unfinished eligible checks. Leave ineligible
  checks open and do not re-run completed checks.
- Release every acquired lease once, including those held by children that
  observe the outage. A child attempt can settle without closing its check.

These are fixture expectations, not guarantees about any production host.
