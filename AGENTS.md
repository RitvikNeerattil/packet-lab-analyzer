# Working agreement for coding agents

Read `docs/SPEC.md` for behaviour and `docs/ARCHITECTURE.md` for structure. The spec
wins over existing code. If the spec is ambiguous, say so in your report instead of
guessing silently.

## Rules

- Stay inside your ticket. Do not refactor code you were not asked to touch.
- Never open, commit, or copy a real capture. Test data uses only 192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, MACs 00:00:5E:00:53:00-FF, and
  names under example.com, example.net, example.org, .example or .test. The few
  protocol-required exceptions (such as 0.0.0.0 in ARP probes) are listed in
  `docs/SPEC.md` section 11 and belong in dedicated fixtures.
- Never commit secrets, `.env` files, or your own scratch files.
- Capture bytes are hostile. Bound every loop, table and string that depends on them.
- Never log payloads, SNMP community strings, or delete tokens.
- Do not weaken a test, a lint rule or a type check to get to green.
- Report results as measured. If something fails or was skipped, say so.

## Commands

    uv sync --all-packages
    uv run ruff check . && uv run ruff format --check .
    uv run mypy engine testgen
    uv run pytest

## Commits

Conventional prefixes (`feat:`, `fix:`, `test:`, `docs:`, `chore:`), imperative mood.
End each message with a `Co-Authored-By:` line naming the model that wrote the change.
Do not push to `main`; every change goes through a pull request reviewed by a
different model.
