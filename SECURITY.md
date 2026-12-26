# Security policy

## Scope

This policy covers security vulnerabilities in Fal-X itself: its code, build
pipeline, release artifacts and default configuration. It does not cover
findings Fal-X discovers on other systems - report those to the owner of that
system, not here.

Areas that are security-sensitive in this project include:

- tenant isolation and Postgres row-level security;
- credential handling (keys must come from the credential file and never be
  logged or passed on a command line);
- the recursion brake and anything that could let a scan escape its intended
  bounds;
- verification staying read-only;
- handling of hostile scanned data (report injection, SQL, command execution,
  path traversal when reading bundles).

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability
reporting on the repository's **Security** tab ("Report a vulnerability"). If
you cannot use that channel, contact the maintainer privately through GitHub.

Do not open a public issue, and do not include real target data, live
credentials, or details of third-party systems in the report.

Please include:

- a description of the issue and the impact;
- the Fal-X version (`fal-x version --json`) and platform;
- minimal reproduction steps, ideally against a local test database and a
  target you control;
- any suggested fix, if you have one.

You will get an acknowledgement as soon as possible. Please allow time for a
fix and a release before publishing details.

## Supported versions

Security fixes are made on the latest release and `main`. Older releases are
not maintained.

## Safe use of Fal-X

Fal-X performs active reconnaissance. Only run it against systems you own or
have explicit written permission to test. There is no scope allowlist: a run is
bounded only by its depth, budget and fan-out brake, so seed it deliberately.
Output files and report artifacts can contain vulnerable hostnames, secrets
found on targets, and other sensitive data; handle them accordingly.
