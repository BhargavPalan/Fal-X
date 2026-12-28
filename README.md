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
> `--scope` allowlist, and `--rate-limit`. The default full mode runs active
> vulnerability checks; when no `--scope` is given it uses the target itself as the
> scope, so `fal-x scan <target>` works with just the target.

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

## Output directory

Every completed scan also snapshots the tenant's graph into the established run
layout under the output root (`--output`, default `output`):

```text
output/<target>/<timestamp>/
  run.json          target, scope, mode, stats and entity counts
  stages.json       stage records and output counts
  1-roots/roots.txt
  2-subs/subdomains.txt
  3-resolve/resolved.txt  ips.txt  dns.txt
  4-ports/open.txt
  5-http/http.txt
  6-content/urls.txt  endpoints.txt
  7-scan/findings.json
  logs/
```

An empty file means the stage ran and found nothing; a missing file means it did
not run. The database remains the live query store; the run directory is the
portable snapshot per scan. Reports written with `prioritize --out` or `report
--out` can be placed in the same run directory.

A second scan of the same target shows what moved: `fal-x diff --since 24h` lists what
is new, gone or changed, and `fal-x monitor <seed…> --interval 6h` re-scans on a
schedule and alerts on each change. `fal-x verify` then re-checks the reported exposures
against the live target, read-only, and records whether each still holds.

## Scan modes

A mode selects which sources may run; the brake bounds how far recursion goes.

- `--mode passive` — no packets to the target. Certificate transparency, RDAP,
  passive DNS, archives, breach data, and keyed internet-scan engines build a graph
  from third-party data alone.
- `--mode active` - faster mode: passive, plus live DNS resolution, zone records,
  TLS/JARM grab, HTTP fingerprint, favicon, web-surface and exposure probing.
- `--mode full` (default) - active, plus the heavy sources: full port scan,
  service/version detection, crawl, brute force, cloud enumeration, exposed
  admin/debug endpoints, directory-listing detection, the native active web checks
  (reflected XSS, error-based SQL injection, open redirect, path traversal, missing
  CSRF tokens, safe POST form XSS/SQLi/command injection and SSRF callbacks) and
  Nuclei when installed. When no `--scope` is supplied it automatically scopes to
  the target's host, domain, IP or netblock.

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
and the submit control into the POST, collects session cookies for both the page
path and the root (so context-scoped cookies such as `/WebGoat` work), and reuses
them. If the URL is a JSON API login instead of an HTML form, it posts JSON
automatically, retries common email/userName field aliases, and stores a token
from the JSON response as `Authorization: Bearer ...`. If a configured session
starts returning 401/403 mid-scan, the login helper runs again automatically in
the background so later requests pick up fresh cookies or token without the scan
stopping. Requests are adaptively paced: rate-limit/temporary-unavailable
responses back off exponentially and sustained slow responses add a smaller
delay, decaying after a clean streak. Logout URLs are never crawled or sent
authenticated cookies, so an authenticated run cannot log itself out mid-scan.
Credentials are applied only to target-facing probes and shell-out tools
(`httpx`, `katana`, `nuclei`), never to third-party intelligence APIs, and are
never logged.

### Active web checks and the local lab

The native full-mode checks send a small, bounded set of harmless probe payloads
and compare against a baseline; they never follow redirects. GET forms are
materialised into parameterised URLs so inputs that never appear in a link still
get checked, while credential, delete/update and other state-changing forms are
skipped. Safe POST forms (with CSRF tokens and submit values preserved) are probed
for reflected XSS, error-based SQLi, SSTI and OS command injection, and re-fetch
the page after a harmless marker submission to confirm stored XSS. Detected login
forms get a bounded three-attempt default-credential check (`admin/admin`,
`admin/password`, `admin/admin123`) that stops on lockout, rate-limit or CAPTCHA
signs. File-upload forms receive a harmless unique text file and report only when
the uploaded content is confirmed retrievable. Login-like JSON
endpoints are probed for NoSQL operator injection and common SQLi login payloads.
Bounded time-based blind SQLi checks cover parameters that do not echo database
errors (MySQL, PostgreSQL, MSSQL and Oracle payloads), and a stability-checked
boolean-based blind SQLi pass compares true/false conditions against a benign
control. Form logins are also tested for SQLi and NoSQL operator login bypasses
in addition to the bounded default-credential list, while blind OS command
injection and XXE are confirmed through the callback listener, `{{1337*7}}`-style
arithmetic confirms SSTI, and a reflected marker response header confirms CRLF
header injection. Host-header poisoning is checked through unique `Host` /
`X-Forwarded-Host` values reflected into responses or redirects. When a session
is configured, protected-looking pages are re-requested without credentials for
authentication-bypass confirmation and numeric object paths and query parameters
are mutated for IDOR checks. Upload forms receive a harmless text marker and,
when accepted, harmless echo-only `.php`/`.phtml`/`.jsp` marker files to confirm
server-side execution without deploying a command shell. JWTs found in responses
or the session's `Authorization` header are
checked offline for `alg:none`, weak HMAC secrets and missing/excessive expiry
metadata; a captured session token is then actively tested by replaying an
`alg:none` token, a role-elevated token with the original signature, and (when a
weak secret matches) a token re-signed with `role: admin`, reporting only when
the forged token receives the same authenticated response. URL-style inputs are
also tested for SSRF by checking whether the target calls back to a process-local
callback listener (override the callback host with `FALX_CALLBACK_HOST` when the
target needs a routable address). Every finding carries evidence and, where
known, a copy-paste `curl` reproduction stored alongside the finding so
`7-scan/findings.json` includes both. OpenAPI paths and API-like paths found in
JavaScript are materialised
as concrete GET URLs (excluding state-changing paths); read-like OpenAPI
POST/PUT/PATCH operations with JSON request schemas are probed field by field for
reflected XSS, SQLi and SSRF. GraphQL introspection is inspected further for
exposed mutations, sensitive zero-argument queries reachable without
authentication, bounded deep-query acceptance and alias-batching acceptance.
Context-path deployments (such as `/WebGoat`) are
probed for admin, debug and Spring actuator endpoints. Exposed admin/debug endpoints
(including the Werkzeug interactive console, pprof, actuator,
Tomcat manager, server-info, metrics and admin login) are confirmed by
software-specific body signatures. Exposed-file probing covers repository,
source-backup, SQL dump, deployment-config, web.xml and server-status/nginx-status
exposures, and directory-listing probing confirms browsable upload/backup folders
by their generated index page.

To measure recall and precision per bug class before trusting coverage, Fal-X ships
an intentionally vulnerable loopback lab:

```sh
go test -count=1 -run TestVulnLabRecallPrecision -v ./internal/sources/native
go run ./devtools/vulnlab          # serve it on 127.0.0.1:8089 for a manual scan
fal-x scan 'http://127.0.0.1:8089/xss?q=x'
```

The benchmark checks every planted class on the vulnerable app and every safe
control on the same app, plus a clean app for admin/debug false positives.
`go run ./devtools/vulnlab -stress` serves the extended stress profile with API
CORS misconfiguration, GraphQL introspection, OpenAPI exposure, source maps,
TRACE, unsafe cookies, missing security headers, exposed config/SQL files, a
client-rendered admin login and an unlinked dashboard form; a full scan against
it is the end-to-end stress test for the native sources.

When `katana` and a local Chrome/Chromium browser are installed, full mode also
runs a headless hybrid crawl once per origin (`-hl -sc -nos`) to capture XHR/fetch
requests and forms from JavaScript-heavy single-page apps. If no browser is found
the source is skipped automatically.

Static assets, images, fonts, media, archives, README/LICENSE/CHANGELOG files and
source maps are skipped by active web checks, the HTML crawler, katana output and
nuclei, while JavaScript files remain discoverable for JS endpoint analysis.
Findings are reported once per root cause and host (with an occurrence count
rather than one row per URL). A tool that exits non-zero with no output to mean
"no matches" is treated as a normal empty result. Every run writes
`7-scan/coverage.json` with per-source run counts, skipped-unavailable,
mode-filtered, scope/depth/fanout-cut, budget-cut and failed counts, so a reader
can see what actually ran and what the brake stopped.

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

## Finding model, triage, chains and exports

Every stored finding is normalized with a stable fingerprint, severity,
confidence (`confirmed`, `likely`, `heuristic`), class, CWE, OWASP Top 10
category, estimated CVSS where no intel score applies, impact, remediation,
references, evidence, stored reproduction and structured raw evidence records.
Native active checks emit `evidence_json` alongside the human evidence and curl
reproduction. Findings retain first/last seen timestamps and verification facts.

Triage lifecycle state lives in `finding_triage` (created by migration `0013`):
statuses are `open`, `confirmed`, `false-positive`, `accepted-risk`, `fixed` and
`regressed`, with assignee, notes, due date and suppression. `fal-x findings`
provides `list`, `show`, `triage`, `chains` and `export`; operator decisions are
never overwritten by verification. `fal-x verify` re-checks exposures and
takeovers as before, and also replays stored curl reproductions for active
classes (XSS, SSTI, traversal, open redirect, CRLF, host header, SQLi, login
bypasses, auth bypass, IDOR, JWT and exposed backups) with a class-specific
predicate. Confirmed findings become `confirmed`, a fixed finding that
reconfirms becomes `regressed`, and refuted active findings become `fixed`.

Attack chains correlate findings on the same host into evidence-backed paths
such as default credentials plus an exposed admin surface, authentication bypass
plus IDOR, exposed secrets plus an auth weakness, injection plus exposed secrets,
SSRF plus an internal/admin surface, open redirect plus SSRF, XSS plus missing
CSRF, source disclosure plus leaked secrets, and host-header injection plus open
redirect. False-positive, suppressed, fixed and accepted-risk findings are
excluded from chains.

Exports support `md`, `html`, `json`, `csv` and `pdf`, plus optional remote ticket
delivery: generic webhook (`--webhook`), GitHub Issues (`--github owner/repo`,
`GITHUB_TOKEN`/`GH_TOKEN`, optional `FALX_GITHUB_API`) and Jira
(`--jira PROJECT`, `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN`). GitHub and
Jira exports are idempotent: created issues are recorded in `ticket_link`,
re-runs update them, and fixed/accepted/false-positive findings close the remote
issue. `--dry-run` prints remote targets without sending. Findings also carry
indicative PCI DSS/SOC 2/ISO 27001/OWASP API compliance tags, and `--redact`
masks credentials, emails and internal IPs in evidence, notes, raw evidence and
reproductions before rendering or sending.

After adding the finding schema (including exploit/session tables), run
`fal-x migrate up` once on an existing database.

### Gated exploit reproduction and sessions

`fal-x exploit <fingerprint> --confirm <fingerprint>` replays a stored curl
reproduction for one active finding only after explicit confirmation matching
the fingerprint. It refuses dismissed, suppressed or non-replayable findings and
records the raw request/response packet in a session (`exploit_attempt` /
`scan_session` tables), updates the finding verification status, and stores an
exploit evidence fact. `--session` attaches attempts to a named session;
`fal-x session list`, `session show <id>` and `session export <id>` inspect or
export attempts and raw evidence as JSON or Markdown.

### Unauthenticated service/daemon checks

`native/servicechecks` probes discovered TCP services for unauthenticated
daemon exposures with protocol-specific confirmations: Redis (`PING`/`INFO`),
Memcached stats, Docker API, Elasticsearch, Kubernetes API/kubelet, etcd,
Consul, Nomad, Vault, RabbitMQ management, Jenkins Script Console, Prometheus,
CouchDB, unauthenticated Docker Registry catalogs, anonymous Grafana admin
settings, anonymous MinIO/S3 bucket listings, gRPC/HTTP2 endpoints, SNMP
`public` community responses, WSDL/SOAP metadata and anonymous FTP. Each match
records evidence and a reproduction command.

### Custom checks, profiles, wordlists and proxy

`--checks <file-or-dir>` (repeatable) loads custom YAML/JSON HTTP checks:
request path (supports `{{BaseURL}}`, `{{Hostname}}`, `{{Host}}`, `{{Scheme}}`,
`{{Path}}`), method, headers, body, and AND-combined matchers (`status`,
`body_contains`, `body_regex`, `header_contains`, `header_regex`, each with
`negative`). Checks run once per origin in scope, emit normalized findings and
can carry CWE/OWASP/impact/remediation/references into the finding model.

`--profile quick|standard|deep|stealth` sets bounded runtime presets;
`--config <yaml>` supplies defaults (profile, mode, depth, budget, rate_limit,
concurrency, proxy, checks, wordlist, param_wordlist) for flags not passed
explicitly; `--wordlist` adds content-discovery paths; `--param-wordlist` adds
parameter names for hidden-parameter discovery; `--proxy` sets an HTTP(S)/SOCKS
proxy for target probes and shell-out tools. No extra flags are needed for the
default full scan.

### Additional web and API checks

Full mode also checks PHP filter-wrapper LFI and callback-confirmed RFI,
LDAP/XPath error signatures, serialized-object markers, excessive sensitive
fields in JSON responses, host-header reflection combined with cacheability
(web cache poisoning), cache deception, safe-form mass-assignment indicators,
WebSocket unauthenticated/cross-origin handshakes, and JWT `jku`/`x5u` remote
key references. Request-smuggling probing is available as an explicit opt-in
with `FALX_SMUGGLING=1`; ambiguous framing alone is not reported as a
vulnerability because direct pipelining produces the same responses.
`--login-url-2` with `--login-user-2`/`--login-pass-2` (or
`FALX_LOGIN_USER2`/`FALX_LOGIN_PASS2`) enables a second session for
differential cross-user IDOR checks. For role-based authorization testing,
`--persona name=loginURL,username,password` (repeatable) defines named sessions;
when an `admin` persona and at least one non-admin persona are supplied, full
mode requests privileged-looking endpoints as each role and reports broken
function-level authorization and anonymous admin access. Findings
include `fal-x findings stats` dashboards and `fal-x findings evidence <ref>`
(with raw exploit attempts); `GET /api/v1/stats` exposes the same counts.
`monitor` also supports `--slack` and `--discord` chat webhook formats in
addition to `--webhook`; `--verify` runs read-only finding verification after
each scan cycle. Full mode also uses headless Chrome/Chromium to confirm
DOM-based XSS by comparing the raw response with the rendered DOM and observing
alert hooks. The browser pass also captures XHR/fetch routes, localStorage,
sessionStorage and IndexedDB values, flags credential/token storage, checks
message listeners for missing `event.origin` validation and `target=_blank`
links for missing `rel=noopener`, and saves screenshots under the run's
`evidence/screenshots/` directory. Browser checks are skipped automatically
when Chrome/Chromium is unavailable; set `CHROME_PATH` to choose a binary.
Content discovery adapts its wordlist to detected frameworks (WordPress,
Drupal, Laravel, Spring, Django, Rails, Next.js and GraphQL).

### Resumable scans, imports and Go plugins

`--checkpoint <file>` saves the discovered visited set, unfinished entities and
stats periodically and on exit. `--resume --checkpoint <file>` continues the
interrupted scan; a clean completion removes the checkpoint. `--plugin <file.so>`
loads Go plugins that export `FalxSources() []falx.Source` through the public
`pkg/falx` SDK (Unix-like platforms with Go plugin support). `fal-x import` loads
Nuclei JSONL, Nmap XML (open services and vulnerability scripts), Burp issue XML
and ZAP alert XML into the same graph so external findings are triaged,
correlated and reported with native findings.

### Behavioral and protocol fuzzing

Full mode automatically runs `native/smartfuzz`, a mutation-based input
fuzzer rather than a fixed checklist. It discovers query, form, JSON-property,
duplicate-parameter, path-parameter and request-header injection points;
calibrates each with a benign canary; mutates values and types; confirms
anomalies on a repeat request;
and shrinks server-error triggers to a minimal reproduction. It looks for
SQL/NoSQL/command/template/path injection, blind timing differences, debug and
stack-trace disclosure, type confusion, response anomalies and malformed-input
5xx responses. OpenAPI query parameters are converted into concrete URLs and
fuzzed automatically, response JSON fields are type-mutated, and GraphQL query
arguments are tested for injection signatures. `native/servicefuzz` extends the
same approach to non-HTTP and TLS network services.

`native/servicefuzz` extends the same approach to non-HTTP network services:
it compares malformed protocol payloads against a benign control connection and
reports repeatable crash, hang and debug-disclosure behavior. All of this is
automatic in full mode; no scan profile, authentication mode, approval gate or
extra target information is required.

### Dashboard, trends, CI gate and remediation

`fal-x serve` now serves an embedded single-page dashboard at `/` and `/ui`
backed by the read-only API: overview cards, severity/class/source charts,
filterable findings with a detail panel (evidence, raw evidence, reproduction,
remediation, references), attack chains, stats and historical trends.
`GET /api/v1/trends` and `fal-x findings trends` expose snapshots recorded
automatically by scans, monitor cycles and verification. Finding stats include
active, overdue and due-soon counts from triage due dates.

`fal-x gate --fail-on critical,high --baseline baseline.json` fails with exit
status 1 when active non-suppressed findings meet the thresholds and are not
covered by an unexpired baseline entry (fingerprint prefix or class/asset rule,
optional `expires` date). `--write-baseline file` writes the current active
findings as a baseline. Example CI pipelines are in `examples/ci/`.
`fal-x findings simulate <fingerprint>...` shows how many attack chains break
if those findings are fixed; `fal-x findings playbook <class>` prints the
impact, CWE/OWASP mapping, remediation and references for a finding class.

## Commands

```
fal-x scan <seed…> [--mode passive|active|full] [--depth N] [--budget N] [--org S]
              [--output dir] [--scope value]... [--scope-file file] [--rate-limit N]
              [--per-host-rate-limit N] [--concurrency N] [--checkpoint file] [--resume]
              [--plugin file.so]... [--tool-timeout 2m] [--nuclei-severity sev]
              [--nuclei-tags tags] [--nuclei-templates path]... [--header 'Name: Value']...
              [--cookie 'k=v'] [--login-url url ...] [--persona name=url,user,pass]...
fal-x assets   list | show <key> | criticality <key> <0-100>
fal-x match                      match the graph against the vulnerability data
fal-x prioritize                 rank stored findings by urgency, showing why
fal-x findings list | show <fp> | triage <fp> | chains | export | stats | evidence <fp>
              | trends | simulate <fp>... | playbook <class>
              normalized findings, triage, chains, stats, evidence, exports, trends and remediation
              export formats: md, html, json, csv, pdf; --redact masks secrets
fal-x gate     [--fail-on critical,high] [--baseline file] [--write-baseline file]
              CI gate over active findings with expiring baselines
fal-x import   --format nuclei-json|nmap-xml|burp-xml|zap-xml [--file file]
              import external scanner results into the graph
fal-x exploit  <fingerprint> --confirm <fingerprint> [--session id]
              gated read-only reproduction with raw request/response evidence
fal-x session  list | show <id> | export <id>
              exploit/evidence sessions
fal-x diff     [--since 24h|<RFC3339>]   new / gone / changed assets since a point
fal-x monitor  <seed…> [--interval 6h] [--webhook url] [--baseline file]
              re-scan on a schedule and alert; --verify rechecks findings
fal-x verify                     re-check exposures and replay active findings against the live target
fal-x paths    [--explain] [--chokes] | blast <key>   attack paths and choke points
fal-x report   [--format md|json|sarif]  render the findings
fal-x serve    [--addr 127.0.0.1:8080] [--org slug] [--allow-triage]
              read-only HTTP API + embedded dashboard
fal-x intel    sync | enrich | status | show <cve> | search <text>
fal-x migrate  up | down | status
fal-x version
```

`fal-x serve` exposes the graph and ranked findings over a read-only HTTP API
and embedded dashboard for one organization: `GET /` (dashboard), `GET
/healthz`, `GET /api/v1/report`, `GET /api/v1/findings`, `GET
/api/v1/findings/detailed` (normalized findings with optional `status`,
`severity`, `class`, `asset`, `assignee`, `source`, `confidence`, `q` and `open`
query filters), `GET /api/v1/findings/<fingerprint>`, `GET /api/v1/chains`, `GET
/api/v1/stats`, `GET /api/v1/trends` and `GET /api/v1/assets`. It has no
authentication and binds to localhost by default; put it behind an
authenticating proxy before exposing it beyond the local machine. The dashboard
is read-only unless `fal-x serve --allow-triage` is set, which enables the
`POST /api/v1/findings/<fingerprint>/triage` endpoint used by the status
controls in the finding detail panel.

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
  crawling for links, forms and parameters, GraphQL/OpenAPI discovery and
  schema-aware JSON probing, host- and URL-level CORS checks and 403-bypass checks,
  missing security-header findings, expanded exposed-file probing (`.env`
  variants, source/config backups, SQL dumps, archives, actuator files),
  exposed admin/debug endpoint probing (including client-rendered admin/login
  panels confirmed by title), directory-listing detection, TRACE/cross-site-
  tracing detection, expanded built-in content discovery for hidden app/API/
  health/debug paths plus an automatic backup-variant sweep (`.bak`, `.old`,
  `.save`, `~`, `.zip`) of each discovered extensionless path, automatic hidden
  query parameter discovery on discovered pages by response diffing (discovered
  parameter URLs are then fed through every active web check),
  service-port HTTP/HTTPS probing for non-standard ports, bounded active web
  checks (XSS, error-based/time-based/boolean SQLi, NoSQL injection, JWT
  weaknesses and acceptance of forged tokens, POST XSS/SQLi/command injection,
  SSRF callbacks, auth bypass, path/query IDOR, open redirect, path traversal,
  CSRF token forms, SSTI, XXE, CRLF, host-header injection, upload execution
  confirmation, form and JSON login SQLi/NoSQL/default-credential bypasses),
  cloud-bucket enumeration, virtual-host discovery (apps served off DNS),
  JavaScript endpoint, secret and exposed-source-map analysis, ASN/netblock
  lookup, subdomain-takeover confirmation, HIBP breaches, and Microsoft 365
  tenant enumeration.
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
