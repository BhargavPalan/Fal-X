# Fal-X

Fal-X is a self-driving attack-surface intelligence platform. You give it a seed —
a domain, a URL, a host, a host:port, an IP, a CIDR or an ASN — and it recursively
discovers, enriches, correlates and
prioritises the exposed estate into a typed entity graph in Postgres: a subdomain
found in a certificate gets resolved, the IP it resolves to gets scanned, the
service it runs gets fingerprinted and matched against vulnerability intelligence,
and the whole thing is ranked by what actually needs attention.

Enumerating an estate is the part anyone with `httpx` and `nuclei` can do. The part
that is hard — and the part Fal-X is built around — is what happens next: resolving
the findings into one graph, correlating hidden infrastructure, confirming exposures,
tracing attack paths to the things worth stealing, and saying, with its working
shown, what to do first.

> Fal-X scans and probes live targets. Only run it against assets you are authorized
> to test. Recursion is bounded by the depth/budget/fan-out brake, an optional
> `--scope` allowlist, and `--rate-limit`; `--mode full` runs active vulnerability
> checks and refuses to start without an explicit scope.

## How it works

```
 seed ─▶ ENGINE (pub/sub work queue, depth/budget/fan-out brake, entity resolution)
           │  each entity is handed to every source that consumes its type
           ▼
   SOURCES  native (no key) · shell-out tools (when installed) · premium (when keyed)
           │  emit entities, typed edges and facts (one Collect = one transaction)
           ▼
   GRAPH    entity / entity_edge / entity_fact in Postgres, row-level security,
           │  provenance, confidence, corroboration and first/last-seen on every fact
           ▼
   ANALYSIS correlate (sibling infra) · exposure (takeover, leaks, …) · origin
           │  (real server behind a CDN) · people (contacts) · attack-path (entry → jewel)
           ▼
   INTELLIGENCE  CPE/version → CVE match ⨯ KEV/EPSS/NVD/OSV → attributed prioritisation
```

The engine is self-driving: a new entity is fed back in automatically, so one seed
unfolds into the whole reachable estate, bounded only by the brake.

## Installation

Prebuilt binaries for Linux, macOS and Windows (amd64/arm64) are published on
the [Releases](https://github.com/BhargavPalan/Fal-X/releases) page with
checksums and an SBOM.

To build from source you need the Go toolchain version named in `go.mod`:

```sh
git clone https://github.com/BhargavPalan/Fal-X.git
cd Fal-X
make build-binary        # produces bin/fal-x
```

or, if you already have Go set up:

```sh
go install github.com/BhargavPalan/Fal-X/cmd/fal-x@latest
```

Fal-X itself is a single static binary. Postgres 16 is the only external
service it needs; the shell-out tools and premium API keys are optional and
are used only when installed or configured.

## Quick start

```sh
# 0. Start the development Postgres (or point FALX_DSN at your own Postgres 16).
docker compose up -d
export FALX_DSN="postgres://falx:falx@127.0.0.1:5432/falx?sslmode=disable"

# 1. Apply the schema.
fal-x migrate up

# 2. Load vulnerability intelligence. KEV and EPSS are small; the NVD corpus adds
#    the CPE and version ranges software matching needs (large, one-time; sync
#    nvd-modified for later updates). OSV ecosystems are optional: --source osv-go.
fal-x intel sync
fal-x intel sync --source nvd

# 3. Scan a target you are authorized to test.
fal-x scan scanme.nmap.org --mode active --depth 2 --budget 200

# 4. Query what it found.
fal-x assets list                 # the discovered inventory
fal-x match                       # software → CVE matches
fal-x prioritize                  # ranked findings, with the score derived
fal-x paths --explain             # attack paths from a seed to a crown jewel
fal-x report                      # a markdown attack-surface report
fal-x report --format sarif --out fal-x.sarif   # or json, for tooling
```

Run `fal-x scan --dry-run <target>` to see the seeds and the exact sources that would
run with your current credentials and mode, without contacting anything.

`fal-x report --format md|json|sarif` renders the same snapshot for a reader,
a script, or a code-scanning/SARIF consumer.

A second scan of the same target shows what moved: `fal-x diff --since 24h` lists what
is new, gone or changed, and `fal-x monitor <seed…> --interval 6h` re-scans on a
schedule and alerts on each change. `fal-x verify` then re-checks the reported exposures
against the live target, read-only, and records whether each still holds.

## Scan modes

A mode selects which sources may run; the brake bounds how far recursion goes.

- `--mode passive` — no packets to the target. Certificate transparency, RDAP,
  passive DNS, archives, breach data, and keyed internet-scan engines build a graph
  from third-party data alone.
- `--mode active` (default) — passive, plus live DNS resolution, zone records,
  TLS/JARM grab, HTTP fingerprint, favicon, web-surface and exposure probing.
- `--mode full` — active, plus the heavy sources: full port scan, service/version
  detection, crawl, brute force, cloud enumeration, exposed admin/debug endpoints,
  directory-listing detection, the native active web checks (reflected XSS,
  error-based SQL injection, open redirect, path traversal, missing CSRF tokens)
  and Nuclei when installed. It requires `--scope` or `--scope-file`.

The brake bounds recursion: `--depth` caps how many hops from a seed an entity may
be, `--budget` caps total work, and `--max-fanout` caps what one source may emit.
`--scope` is an explicit allowlist of domains (subdomains included), hosts, IPs,
CIDRs or URLs; network targets outside it are never seeded or enqueued, redirects
target-facing clients off the allowlist are stopped at the 3xx, and sources are not
called for out-of-scope targets. Source collects run in a machine-sized worker pool
(`--concurrency N`; default `min(64, max(8, 4×CPUs))`, `1` for serial), so slow
network calls on one asset do not block the rest of the run. `--rate-limit` caps
source starts per second across all workers. `--tool-timeout` bounds each shell-out
tool (default 2m; `0` uses the runner's built-in limit), so one hung external tool
cannot hold the whole scan open. A URL or `host:port` seed also adds a service target
for its non-default
port, so applications on custom ports get HTTP fingerprinting, crawling, active
checks, exposure probing and TLS certificate mining.

### Authenticated scans

Pass session material with `--header 'Name: Value'` (repeatable) or `--cookie
'name=value'`, or let Fal-X perform a standard form login with `--login-url
https://host/login --login-user USER --login-pass PASS` (or `FALX_LOGIN_USER` /
`FALX_LOGIN_PASS`). The login helper fetches the form, carries hidden CSRF fields
into the POST and reuses the returned session cookies. Credentials are applied only
to target-facing probes and shell-out tools (`httpx`, `katana`, `nuclei`), never to
third-party intelligence APIs, and are never logged.

### Active web checks and the local lab

The native full-mode checks send a small, bounded set of harmless probe payloads
and compare against a baseline; they never follow redirects or submit forms. Every
finding is confirmed by content evidence (an unescaped reflection, a database error
string, a redirect Location at a reserved `.example` host, a file signature, or a
missing token on a POST form). Exposed admin/debug endpoints (pprof, actuator,
Tomcat manager, server-info, metrics, admin login) are confirmed by
software-specific body signatures. Exposed-file probing covers repository,
source-backup, SQL dump, deployment-config, web.xml and server-status/nginx-status
exposures, and directory-listing probing confirms browsable upload/backup folders
by their generated index page.

To measure recall and precision per bug class before trusting coverage, Fal-X ships
an intentionally vulnerable loopback lab:

```sh
go test -count=1 -run TestVulnLabRecallPrecision -v ./internal/sources/native
go run ./devtools/vulnlab          # serve it on 127.0.0.1:8089 for a manual scan
fal-x scan 'http://127.0.0.1:8089/xss?q=x' --mode full --scope 127.0.0.1
```

The benchmark checks every planted class on the vulnerable app and every safe
control on the same app, plus a clean app for admin/debug false positives.

### Nuclei and template metadata

In full mode, `nuclei` runs automatically when it is on `PATH` (with `-ni`/`-duc`,
medium+ severity and the run's auth headers). `--nuclei-severity`, `--nuclei-tags`
and repeatable `--nuclei-templates` narrow the template set (relative paths such as
`http/exposures` resolve against `~/nuclei-templates`), which is useful when the
full template library would exceed `--tool-timeout`. Each match records the usual finding
on the asset and also creates a `finding` entity linked by `has_finding`, carrying
template id, matcher, severity, name, description, tags, references, CVE/CWE ids,
CVSS and EPSS scores, template path and extracted results so template metadata is
queryable in the graph like any other entity.

## Commands

```
fal-x scan <seed…> [--mode passive|active|full] [--depth N] [--budget N] [--org S]
              [--scope value]... [--scope-file file] [--rate-limit N] [--concurrency N]
              [--tool-timeout 2m] [--nuclei-severity sev] [--nuclei-tags tags]
              [--nuclei-templates path]... [--header 'Name: Value']...
              [--cookie 'k=v'] [--login-url url ...]
fal-x assets   list | show <key> | criticality <key> <0-100>
fal-x match                      match the graph against the vulnerability data
fal-x prioritize                 rank stored findings by urgency, showing why
fal-x diff     [--since 24h|<RFC3339>]   new / gone / changed assets since a point
fal-x monitor  <seed…> [--interval 6h] [--webhook url]   re-scan on a schedule and alert
fal-x verify                     re-check reported exposures against the live target
fal-x paths    [--explain] [--chokes] | blast <key>   attack paths and choke points
fal-x report   [--format md|json|sarif]  render the findings
fal-x serve    [--addr 127.0.0.1:8080] [--org slug]  read-only HTTP API
fal-x intel    sync | enrich | status | show <cve> | search <text>
fal-x migrate  up | down | status
fal-x version
```

`fal-x serve` exposes the graph and ranked findings over a read-only HTTP API
for one organization: `GET /healthz`, `GET /api/v1/report`, `GET
/api/v1/findings` and `GET /api/v1/assets`. It has no authentication and binds
to localhost by default; put it behind an authenticating proxy before exposing
it beyond the local machine.

Run `fal-x <command> --help` for a command's flags. Exit status follows the usual
contract: `0` ok, `1` runtime failure, `2` usage error.

## Sources

Sources are organised by what they need, and selected automatically by the entity
type they consume.

- **Native (no key, pure Go):** certificate transparency and passive-subdomain
  aggregators, Wayback, DNS resolution and full zone records (NS/MX/TXT/SPF/DMARC/
  SRV, mail posture), AXFR zone transfer and NSEC walking, reverse DNS,
  permutations and wordlist brute force, TLS certificate mining and native JARM,
  favicon mmh3, HTTP fingerprint with response/JS mining, native same-host HTML
  crawling for links, forms and parameters, GraphQL/OpenAPI discovery,
  CORS and 403-bypass checks, exposed-file probing, exposed admin/debug endpoint
  probing (including client-rendered admin/login panels confirmed by title),
  directory-listing detection, TRACE/cross-site-tracing detection, built-in
  content discovery for hidden app/API paths, service-port HTTP/HTTPS probing
  for non-standard ports, bounded active web checks (XSS, error-based SQLi, open
  redirect, path traversal, CSRF token forms), cloud-bucket enumeration,
  virtual-host discovery
  (apps served off DNS), JavaScript endpoint and exposed-source-map analysis,
  ASN/netblock lookup, subdomain-takeover confirmation, HIBP breaches, and
  Microsoft 365 tenant enumeration.
- **Shell-out tools (used when installed, skipped otherwise):** subfinder, gau,
  dnsx, httpx, naabu, masscan, nmap, fingerprintx, katana, nuclei, trufflehog.
- **Premium engines (used when a key is present):** Shodan, Censys, SecurityTrails,
  VirusTotal, Chaos, FullHunt, LeakIX, Netlas, ZoomEye, GitHub code search, Hunter.

Keys are read from `config/.env` or the process environment (the names accepted
are listed in `config/.env.example`), never from a flag and never logged. A
source whose credential is absent is skipped, and the credential file's variables
are passed to shell-out tools such as subfinder so they use the same keys.

## The graph and the intelligence on it

Everything is one typed graph. On top of it run the analysis passes that make it
more than an inventory:

- **Correlation** links sibling infrastructure by shared certificate, favicon, JARM,
  analytics id or nameserver — rarity-weighted (a value shared by two hosts counts
  for more than one shared by two hundred) and clustered transitively.
- **Exposure** turns facts into findings: subdomain takeover, leaked secrets, open
  buckets, dangling DNS, exposed `.git`/`.env`, weak or expired certificates, CORS
  misconfiguration, open zone transfer, breaches.
- **Origin discovery** finds the real server behind a CDN or WAF and confirms it by
  requesting the candidate IP with the host's own `Host` header.
- **People** turns the emails the sources harvested into contacts: a personal address
  becomes a named person linked to it, each address is classified as a role inbox or a
  person, and each estate domain's email-address format is inferred — all from data
  already in the graph, with no mail-server probing.
- **Attack paths** model the shortest abuse chains from a seed to a crown jewel
  (credentials, buckets, high-value or high-criticality assets), with the choke
  points that sever the most routes.

Confidence on a fact rises when independent sources corroborate it and decays as an
observation goes stale, so a fresh, multiply-sourced fact outweighs an old single
one. Passive sources that declare a cache lifetime reuse their last result from the
tenant-scoped `source_cache` until it expires, so repeated scans and monitors do not
spend quota or time on unchanged third-party data. Vulnerability matching and
prioritisation read the graph directly; every prioritised score is a sum of named,
plain-language reasons.

The HTTP probe also flags session-like cookies served without `HttpOnly` or, over
HTTPS, without `Secure`; cookie values are never stored.

## Database

Fal-X needs Postgres 16. Every tenant table has row-level security FORCEd and is
scoped by a per-transaction `falx.org_id` setting, so one organisation's data is
never visible to another. `fal-x migrate up` applies the schema; `fal-x migrate
status` shows the ledger and detects out-of-band schema drift.

## Building and testing

```sh
go build ./...
go run ./devtools/verify          # fmt, vet, build, and the tests that need no DB
golangci-lint run --timeout=5m
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
```

The database-backed tests are skipped unless `FALX_TEST_DSN` points at a Postgres
instance; run them with `go test ./... -race -p 1` against one (they share a
database and serialise on an advisory lock). They never read `FALX_DSN` or
`DATABASE_URL`, because the migration tests roll the schema back to zero - point
`FALX_TEST_DSN` at a throwaway database, never at your working one.
`make test-short` (`go test -short`) skips every database test even when
`FALX_TEST_DSN` is set.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
development setup, the verification gate and what a good pull request looks
like. Security issues in Fal-X itself should follow
[SECURITY.md](SECURITY.md) rather than a public issue.

If you are reporting a bug, include the output of `fal-x version` and the exact
command that failed, and remove real target data, hostnames and credentials
before posting logs or report files.

## Layout

```
cmd/fal-x            the command line
internal/engine      the self-driving scheduler and brake
internal/sources     native, pdtools (shell-out) and premium source adapters
internal/graph       the typed entity graph and its store
internal/correlate   sibling-infrastructure correlation
internal/exposure    exposure detection
internal/origin      origin-IP-behind-CDN discovery
internal/people      contact and email-format derivation from harvested emails
internal/attackpath  attack-path and choke-point modelling
internal/match       CPE/version → CVE matching
internal/intel       vulnerability intelligence (KEV, EPSS, NVD, OSV)
internal/prioritize  attributed, SSVC-style ranking
internal/store       Postgres, migrations, row-level security, schema fingerprint
```
