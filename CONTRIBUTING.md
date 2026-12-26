# Contributing to Fal-X

Thanks for considering a contribution. Fal-X is a security tool, so changes are
held to the same standard as the code already in the tree: they must be tested,
formatted, lint-clean, and they must not widen what a scan is allowed to do by
accident.

## Before you start

- Read `README.md` for what the project is and how the pieces fit together.
- For anything larger than a bug fix - a new source, a new command, a schema
  change - open an issue first and describe the change you want to make. That
  avoids building something that does not fit the design.
- Please do not test Fal-X against systems you are not authorized to test. This
  applies to new sources and to manual runs while developing.

## Development setup

You need the Go toolchain version named in `go.mod` and Postgres 16 (the
database-backed tests and most commands need it).

```sh
# Start the development database. The compose file downgrades the role to
# NOSUPERUSER NOBYPASSRLS so row-level security is actually enforced.
docker compose up -d
export FALX_DSN="postgres://falx:falx@127.0.0.1:5432/falx?sslmode=disable"
go run ./cmd/fal-x migrate up
```

The database-backed tests need a **separate, throwaway** database named by
`FALX_TEST_DSN`; they read nothing else from the environment, because the
migration tests roll the schema back to zero:

```sh
export FALX_TEST_DSN="postgres://falx:falx@127.0.0.1:5432/falx_test?sslmode=disable"
go test ./... -race -p 1
```

`make test-short` runs the unit tests only and never connects to a database.

## The verification gate

Every change must pass the same gate CI runs:

```sh
make verify                          # gofmt, go vet, go build, go test
go test ./... -race -p 1             # with FALX_TEST_DSN set
golangci-lint run --timeout=5m       # v2.14.0 in CI
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

`make verify` (or `go run ./devtools/verify`) is the minimum. CI also runs the
race suite against Postgres, the linter, and `govulncheck`, so a pull request
that fails any of those will not be merged.

## What makes a good pull request

- **One change at a time.** Small, focused commits and pull requests are easier
  to review and safer to revert.
- **Tests for behaviour changes.** Bug fixes need a regression test that fails
  before the fix. Keep database tests opt-in through `FALX_TEST_DSN`; unit tests
  must not require a database.
- **Keep the safety properties visible.** The project relies on row-level
  security, the recursion brake, read-only verification, and credential
  handling that never logs keys. If a change touches any of these, say so in
  the description and explain why the property still holds.
- **Scanned data is data.** Hostnames, banners, URLs and feed text can contain
  hostile or malformed values. Escape them for Markdown, clip them for database
  columns, and never interpolate them into SQL or shell commands.
- **Follow the surrounding style.** `gofmt` is mandatory; comments explain
  *why*, not what the next line does. The existing code is the best guide.
- **Do not commit secrets or target output.** `config/.env`, `output/`,
  `bin/` and report files are gitignored for a reason.

## Commit messages

Keep the subject short and imperative, and explain the reason in the body when
it is not obvious from the diff. If a commit fixes a bug, describe what went
wrong before and why the fix prevents it.

## Reporting security issues

Do not open a public issue for a vulnerability in Fal-X itself. See
[SECURITY.md](SECURITY.md).
