# Contributing

Thanks for helping improve uk-caf-collector.

## The one rule that cannot bend

**This collector is read-only.** Any PR that adds a write/mutate cloud SDK
call or a write OAuth scope in provider code **fails CI automatically** —
`tests/test_readonly_guard.py` scans the providers package on every push and
pull request. There are no exceptions: if a piece of evidence genuinely
cannot be read via API (e.g. some M365 service-side settings), the correct
behaviour is `UNVERIFIED_VIA_API` with an honest explanation — never a write
probe, never a fabricated `ACHIEVED`.

## Everything else

1. Fork, branch from `main`, keep PRs focused.
2. `pip install -e ".[dev]"`, then `ruff check .` and `pytest -v` must pass.
3. New checks need: a stable `CHECK_ID` (`PROVIDER_DOMAIN_CONTROL` style),
   CAF v4.0 / ISO 27001:2022 / NHS DSPT mapping entries in `mappings.py`,
   and offline tests (never live cloud calls in tests).
4. Honesty invariant: a check that cannot verify its control must report
   `UNVERIFIED_VIA_API` or `PARTIAL` — never claim success without evidence.
5. No secrets, endpoints, or tenant identifiers of any real organisation in
   code, tests, or docs.

MIT-licensed; by contributing you agree your contribution is MIT-licensed too.
