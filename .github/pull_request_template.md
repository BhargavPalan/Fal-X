## What and why

What does this change, and why is it needed? Link the issue it closes, if any.

## How it was tested

- [ ] `make test-short` passes without a database
- [ ] `make verify` passes (with `FALX_TEST_DSN` set if database tests changed)
- [ ] New behaviour has tests, including a regression test for a bug fix

## Safety checklist

- [ ] No secrets, real target data, or report output committed
- [ ] Scanned or external text is escaped for Markdown and clipped for database
      columns
- [ ] Row-level security, the recursion brake, read-only verification and
      credential handling are unchanged - or the reason they still hold is
      described below
- [ ] A schema change has both an `up` and a `down` migration

## Notes for reviewers

Anything that needs a closer look, known limitations, or follow-up work.
