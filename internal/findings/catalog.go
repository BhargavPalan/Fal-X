package findings

import (
	"strings"

	"github.com/BhargavPalan/Fal-X/internal/prioritize"
)

// OWASP Top 10 (2021) category strings used by the catalog.
const (
	owaspBrokenAccess = "A01:2021 Broken Access Control"
	owaspCrypto       = "A02:2021 Cryptographic Failures"
	owaspInjection    = "A03:2021 Injection"
	owaspInsecure     = "A04:2021 Insecure Design"
	owaspMisconfig    = "A05:2021 Security Misconfiguration"
	owaspOutdated     = "A06:2021 Vulnerable and Outdated Components"
	owaspAuth         = "A07:2021 Identification and Authentication Failures"
	owaspIntegrity    = "A08:2021 Software and Data Integrity Failures"
	owaspLogging      = "A09:2021 Security Logging and Monitoring Failures"
	owaspSSRF         = "A10:2021 Server-Side Request Forgery"
)

type classRule struct {
	match       string
	class       string
	cwe         []string
	owasp       string
	cvss        float64
	impact      string
	remediation string
	references  []string
}

// classRules are ordered most specific first; the first match classifies a
// finding by its normalized value.
var classRules = []classRule{
	{"jwt-alg-none-accepted", "jwt", []string{"CWE-347", "CWE-287"}, owaspAuth, 9.1, "An attacker can forge a signed token and impersonate any user or role.", "Reject alg:none and unexpected algorithms; verify tokens against an explicit allowlist of algorithms and validate issuer, audience and expiry.", []string{"https://cwe.mitre.org/data/definitions/347.html", "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"}},
	{"jwt-tamper-accepted", "jwt", []string{"CWE-347"}, owaspAuth, 9.1, "An attacker can alter token claims such as role or user id and have them trusted.", "Verify the token signature on every request, reject unsigned/weakly signed tokens, and do not rely on client-controlled claims for authorization.", []string{"https://cwe.mitre.org/data/definitions/347.html", "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/"}},
	{"jwt-weak-secret", "jwt", []string{"CWE-321", "CWE-798"}, owaspCrypto, 8.1, "An attacker can brute-force the signing secret and forge valid tokens.", "Use a long random high-entropy signing key from a secret manager, rotate exposed keys, and prefer asymmetric signing for distributed systems.", []string{"https://cwe.mitre.org/data/definitions/321.html", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"}},
	{"jwt-alg-none", "jwt", []string{"CWE-347"}, owaspAuth, 8.1, "A token using alg:none bypasses signature verification.", "Reject tokens with alg:none or missing signatures and enforce an explicit expected algorithm.", []string{"https://cwe.mitre.org/data/definitions/347.html"}},
	{"jwt-missing-expiry", "jwt", []string{"CWE-613"}, owaspAuth, 4.3, "Stolen tokens remain valid indefinitely because they carry no expiry.", "Set short exp values and rotate/revoke tokens on logout or privilege changes.", []string{"https://cwe.mitre.org/data/definitions/613.html"}},
	{"jwt-expired", "jwt", []string{"CWE-613"}, owaspAuth, 3.1, "An expired token is still accepted or presented.", "Reject expired tokens and enforce clock-skew limits on validation.", []string{"https://cwe.mitre.org/data/definitions/613.html"}},
	{"jwt-external-key", "jwt", []string{"CWE-347"}, owaspAuth, 8.1, "A JWT with a remote key URL (jku/x5u) can allow attacker-controlled key injection if the URL is trusted without allowlisting.", "Ignore remote key URLs from tokens; pin keys locally or strictly allowlist trusted JWKS hosts.", []string{"https://cwe.mitre.org/data/definitions/347.html"}},
	{"jwt-long-expiry", "jwt", []string{"CWE-613"}, owaspAuth, 4.3, "A JWT remains valid for more than a year.", "Issue short-lived tokens and rotate/revoke them routinely.", []string{"https://cwe.mitre.org/data/definitions/613.html"}},
	{"jwt-", "jwt", []string{"CWE-347"}, owaspAuth, 6.5, "A JSON Web Token weakness may allow token reuse or forgery.", "Validate token signature, algorithm, issuer, audience and expiry on every request.", []string{"https://cwe.mitre.org/data/definitions/347.html"}},
	{"sql-injection", "sql-injection", []string{"CWE-89"}, owaspInjection, 9.8, "An attacker can read or modify database contents, bypass authentication, or in some configurations execute operating-system commands.", "Use parameterized queries or ORM bindings; never concatenate input into SQL. Validate types and apply least-privilege database accounts.", []string{"https://cwe.mitre.org/data/definitions/89.html", "https://owasp.org/Top10/A03_2021-Injection/"}},
	{"nosql-injection", "nosql-injection", []string{"CWE-943"}, owaspInjection, 8.1, "An attacker can bypass query logic or extract data through operator injection.", "Validate and coerce input types, reject object/operator values from user input, and use allowlisted fields in database filters.", []string{"https://cwe.mitre.org/data/definitions/943.html", "https://owasp.org/Top10/A03_2021-Injection/"}},
	{"os-command-injection", "os-command-injection", []string{"CWE-78"}, owaspInjection, 9.8, "An attacker can execute arbitrary operating-system commands on the server.", "Avoid shelling out with user input; use safe APIs and argument arrays, strict allowlist validation, and least-privilege service accounts.", []string{"https://cwe.mitre.org/data/definitions/78.html"}},
	{"ssti", "ssti", []string{"CWE-1336", "CWE-94"}, owaspInjection, 9.8, "An attacker can inject template expressions that may execute code or read server data.", "Do not build templates from user input; use logic-less templates or strict context-aware escaping and sandbox template environments.", []string{"https://cwe.mitre.org/data/definitions/1336.html"}},
	{"xxe", "xxe", []string{"CWE-611"}, owaspMisconfig, 8.6, "An attacker can read local files, trigger SSRF, or exhaust resources via XML external entities.", "Disable external entity and DTD processing in the XML parser, or use a hardened parser with entity resolution disabled.", []string{"https://cwe.mitre.org/data/definitions/611.html"}},
	{"rfi", "rfi", []string{"CWE-98"}, owaspInjection, 9.8, "An attacker can make the server include a remote file, leading to code execution or SSRF.", "Do not pass user input to include/require/file-loading APIs; use allowlisted template names and disable remote includes.", []string{"https://cwe.mitre.org/data/definitions/98.html"}},
	{"ldap-injection", "ldap-injection", []string{"CWE-90"}, owaspInjection, 8.1, "An attacker can alter LDAP filters to bypass authentication or read directory data.", "Escape LDAP filter metacharacters and use parameterized directory APIs with allowlisted attributes.", []string{"https://cwe.mitre.org/data/definitions/90.html"}},
	{"xpath-injection", "xpath-injection", []string{"CWE-643"}, owaspInjection, 8.1, "An attacker can inject XPath expressions to bypass checks or read XML data.", "Use parameterized XPath variables or compile expressions with allowlisted input rather than string concatenation.", []string{"https://cwe.mitre.org/data/definitions/643.html"}},
	{"insecure-deserialization", "deserialization", []string{"CWE-502"}, owaspIntegrity, 8.1, "Untrusted serialized data is processed by the application and may allow object injection or code execution.", "Do not deserialize untrusted input; use signed/encrypted serialization or safe data formats such as JSON with strict schemas.", []string{"https://cwe.mitre.org/data/definitions/502.html"}},
	{"sensitive-data-exposure", "sensitive-data-exposure", []string{"CWE-200"}, "API3:2023 Broken Object Property Level Authorization", 6.5, "API responses expose sensitive properties such as password hashes, secrets or card data.", "Return explicit response schemas/DTOs instead of serializing internal models; remove sensitive fields and minimize data returned.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"web-cache-poisoning", "cache-poisoning", []string{"CWE-349"}, owaspMisconfig, 6.5, "An attacker-controlled header is reflected in a cacheable response, allowing cache poisoning of other users.", "Do not reflect unvalidated headers into cached responses; vary cache keys on trusted values or disable caching for dynamic responses.", []string{"https://cwe.mitre.org/data/definitions/349.html"}},
	{"websocket-unauthenticated", "websocket-unauthenticated", []string{"CWE-306"}, owaspAuth, 7.5, "A WebSocket endpoint accepts connections without authentication.", "Require authentication during the WebSocket handshake and authorize every subscription/message.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"websocket-cross-origin", "websocket-cross-origin", []string{"CWE-346"}, owaspMisconfig, 6.5, "A WebSocket endpoint accepts arbitrary Origin values, enabling cross-site WebSocket hijacking.", "Validate Origin against an explicit allowlist during the handshake and require CSRF-style tokens where appropriate.", []string{"https://cwe.mitre.org/data/definitions/346.html"}},
	{"mass-assignment", "mass-assignment", []string{"CWE-915"}, "API3:2023 Broken Object Property Level Authorization", 8.1, "An attacker can submit privileged properties that the application binds without allowlisting, potentially escalating privileges.", "Use explicit input DTOs or allowlists for bindable fields; never bind request bodies directly to internal models, and block role/admin/owner fields.", []string{"https://cwe.mitre.org/data/definitions/915.html"}},
	{"broken-function-level-authorization", "broken-function-level-authorization", []string{"CWE-862"}, "API5:2023 Broken Function Level Authorization", 8.1, "A non-admin user can reach an administrative function by requesting its endpoint directly.", "Enforce role and permission checks server-side on every privileged route; deny by default and test with multiple roles.", []string{"https://cwe.mitre.org/data/definitions/862.html"}},
	{"web-cache-deception", "cache-deception", []string{"CWE-524"}, owaspMisconfig, 6.5, "Authenticated content is cached at an attacker-derived path that can be read without authentication.", "Cache only static content by extension/content-type, never cache authenticated responses, and validate cache keys against route and auth state.", []string{"https://cwe.mitre.org/data/definitions/524.html"}},
	{"http-request-smuggling", "request-smuggling", []string{"CWE-444"}, owaspMisconfig, 8.1, "Ambiguous request framing between front-end and back-end can desynchronize connections and enable request smuggling.", "Reject requests with both Content-Length and Transfer-Encoding, normalize message framing at the edge, and use an HTTP/2-only front to back path.", []string{"https://cwe.mitre.org/data/definitions/444.html"}},
	{"exposed-wsdl", "exposed-wsdl", []string{"CWE-200"}, owaspMisconfig, 3.1, "A WSDL document exposes SOAP service operations and endpoints.", "Restrict WSDL metadata in production or require authentication.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"snmp-public-community", "snmp-public", []string{"CWE-521"}, owaspMisconfig, 6.5, "The SNMP agent responds to the default public community string.", "Change the SNMP community string or migrate to SNMPv3 with authentication and privacy, and restrict UDP 161.", []string{"https://cwe.mitre.org/data/definitions/521.html"}},
	{"exposed-grpc-service", "exposed-grpc", []string{"CWE-200"}, owaspMisconfig, 3.1, "A gRPC/HTTP2 service is reachable and speaks HTTP/2.", "Restrict gRPC ports to trusted networks and require authentication/reflection controls.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"browser-storage-secret", "browser-storage-secret", []string{"CWE-922", "CWE-200"}, owaspCrypto, 7.5, "A credential stored in browser storage is readable by injected script or any same-origin code.", "Do not persist tokens or secrets in localStorage/sessionStorage/IndexedDB; prefer HttpOnly Secure SameSite cookies and short-lived tokens.", []string{"https://cwe.mitre.org/data/definitions/922.html"}},
	{"browser-token-storage", "browser-token-storage", []string{"CWE-922"}, owaspCrypto, 5.3, "Authentication tokens are stored in browser storage accessible to JavaScript.", "Move session tokens into HttpOnly Secure cookies or minimize token lifetime and exposure to client-side script.", []string{"https://cwe.mitre.org/data/definitions/922.html"}},
	{"postmessage-origin", "postmessage-origin", []string{"CWE-346"}, owaspMisconfig, 6.5, "A window message listener does not validate event.origin.", "Validate event.origin against an explicit allowlist and verify message shape before acting on postMessage data.", []string{"https://cwe.mitre.org/data/definitions/346.html"}},
	{"reverse-tabnabbing", "reverse-tabnabbing", []string{"CWE-1022"}, owaspMisconfig, 4.3, "A target=_blank link without rel=noopener lets the opened page control window.opener.", "Add rel=noopener noreferrer to all target=_blank links.", []string{"https://cwe.mitre.org/data/definitions/1022.html"}},
	{"ssrf", "ssrf", []string{"CWE-918"}, owaspSSRF, 8.6, "An attacker can make the server issue requests to internal services or cloud metadata.", "Allowlist destination hosts and schemes, block private/link-local/metadata ranges, disable unnecessary redirects, and isolate outbound network access.", []string{"https://cwe.mitre.org/data/definitions/918.html", "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/"}},
	{"default-credentials", "default-credentials", []string{"CWE-1392", "CWE-521"}, owaspAuth, 9.8, "Default credentials give immediate authenticated access to the application or device.", "Force a unique password at first use, remove default accounts, and enforce MFA and lockout controls.", []string{"https://cwe.mitre.org/data/definitions/1392.html"}},
	{"authentication-bypass", "authentication-bypass", []string{"CWE-287"}, owaspAuth, 9.1, "An attacker can reach protected functionality without valid authentication.", "Enforce authentication centrally on every protected route and deny by default; add regression tests for unauthenticated access.", []string{"https://cwe.mitre.org/data/definitions/287.html"}},
	{"access-control-bypass", "access-control-bypass", []string{"CWE-863"}, owaspBrokenAccess, 8.1, "An attacker can bypass a forbidden-route control using path normalisation or trusted headers.", "Normalise and canonicalise paths before authorization; do not trust client-supplied forwarding/IP headers for access decisions.", []string{"https://cwe.mitre.org/data/definitions/863.html"}},
	{"idor", "idor", []string{"CWE-639"}, owaspBrokenAccess, 8.1, "An attacker can access or modify another user's or tenant's object by changing an identifier.", "Enforce object-level authorization against the authenticated subject on every read/write, and use non-enumerable identifiers where practical.", []string{"https://cwe.mitre.org/data/definitions/639.html"}},
	{"stored-xss", "stored-xss", []string{"CWE-79"}, owaspInjection, 8.2, "Attacker script is stored and executes in other users' sessions.", "Encode output by context, use a strict Content-Security-Policy, sanitise rich input, and mark session cookies HttpOnly.", []string{"https://cwe.mitre.org/data/definitions/79.html"}},
	{"dom-xss", "dom-xss", []string{"CWE-79"}, owaspInjection, 8.2, "Attacker-controlled input reaches a client-side HTML/script sink and executes in the browser.", "Use safe DOM APIs (textContent), sanitize with a trusted library, avoid eval/innerHTML on untrusted input and deploy a strict CSP.", []string{"https://cwe.mitre.org/data/definitions/79.html"}},
	{"js-dangerous-sink", "js-dangerous-sink", []string{"CWE-79"}, owaspInjection, 4.3, "JavaScript contains a dangerous DOM/script sink near user-controlled browser sources.", "Review the sink's inputs; use textContent, strict sanitization and avoid eval/dynamic Function construction.", []string{"https://cwe.mitre.org/data/definitions/79.html"}},
	{"js-prototype-pollution-sink", "prototype-pollution", []string{"CWE-1321"}, owaspInjection, 6.5, "A JavaScript object-merge sink may permit prototype pollution.", "Avoid merging untrusted objects into plain objects; use null-prototype objects, allowlist keys and freeze prototypes.", []string{"https://cwe.mitre.org/data/definitions/1321.html"}},
	{"blind-injection-timing", "blind-injection", []string{"CWE-74"}, owaspInjection, 8.1, "A time-delay payload consistently slowed the response, indicating a blind injection sink.", "Use parameterized APIs and safe argument arrays; remove interpreter/shell evaluation of request input and test with delayed payloads.", []string{"https://cwe.mitre.org/data/definitions/74.html"}},
	{"server-debug-trace", "server-debug", []string{"CWE-209"}, owaspMisconfig, 5.3, "Malformed input causes the server to disclose a stack trace or debug information.", "Disable debug output in production and return generic error pages; log details server-side only.", []string{"https://cwe.mitre.org/data/definitions/209.html"}},
	{"server-error-triggered", "server-error", []string{"CWE-20"}, owaspInjection, 5.3, "A mutated input repeatedly triggers a server-side error.", "Validate input types and lengths, handle exceptions safely and investigate the failing code path.", []string{"https://cwe.mitre.org/data/definitions/20.html"}},
	{"type-confusion", "type-confusion", []string{"CWE-843"}, owaspInjection, 6.5, "A JSON property changes type unexpectedly and triggers error behaviour.", "Validate JSON schemas and types server-side and reject unexpected property types.", []string{"https://cwe.mitre.org/data/definitions/843.html"}},
	{"response-anomaly", "response-anomaly", []string{"CWE-20"}, owaspInsecure, 3.1, "A mutated input produces a materially different stable response worth manual investigation.", "Review the affected code path for missing validation, error handling or unexpected control flow.", []string{"https://cwe.mitre.org/data/definitions/20.html"}},
	{"protocol-debug-disclosure", "protocol-debug", []string{"CWE-209"}, owaspMisconfig, 5.3, "A malformed protocol payload causes a network service to disclose debug or stack-trace output.", "Disable verbose diagnostics in production and harden protocol input parsing.", []string{"https://cwe.mitre.org/data/definitions/209.html"}},
	{"protocol-crash-suspected", "protocol-crash", []string{"CWE-20"}, owaspInsecure, 7.5, "A malformed protocol payload repeatedly closes the connection while a benign control stays open, suggesting a parser crash.", "Investigate the daemon logs and parser for the malformed input class; update or patch the service.", []string{"https://cwe.mitre.org/data/definitions/20.html"}},
	{"protocol-hang-suspected", "protocol-hang", []string{"CWE-400"}, owaspInsecure, 5.3, "A malformed protocol payload repeatedly stalls the service response.", "Investigate parser loops or resource exhaustion triggered by the malformed input.", []string{"https://cwe.mitre.org/data/definitions/400.html"}},
	{"reflected-xss", "reflected-xss", []string{"CWE-79"}, owaspInjection, 6.1, "Attacker script is reflected in a response and executes in a victim's browser.", "Encode output by context, validate input, and deploy a restrictive Content-Security-Policy.", []string{"https://cwe.mitre.org/data/definitions/79.html"}},
	{"xss", "xss", []string{"CWE-79"}, owaspInjection, 6.1, "Attacker-controlled script can execute in a user's browser.", "Encode all untrusted output by context and apply a restrictive Content-Security-Policy.", []string{"https://cwe.mitre.org/data/definitions/79.html"}},
	{"path-traversal", "path-traversal", []string{"CWE-22"}, owaspBrokenAccess, 7.5, "An attacker can read files outside the intended directory.", "Resolve paths against a fixed base directory, reject traversal components, and allowlist permitted files.", []string{"https://cwe.mitre.org/data/definitions/22.html"}},
	{"open-redirect", "open-redirect", []string{"CWE-601"}, owaspBrokenAccess, 6.1, "An attacker can redirect users to an arbitrary external destination.", "Use an allowlist of relative destinations or map opaque keys to internal routes; never redirect to raw request input.", []string{"https://cwe.mitre.org/data/definitions/601.html"}},
	{"csrf-missing-token", "csrf", []string{"CWE-352"}, owaspBrokenAccess, 6.5, "A state-changing action may be forged from another site.", "Require synchroniser tokens or SameSite cookies for state-changing requests and verify Origin/Referer.", []string{"https://cwe.mitre.org/data/definitions/352.html"}},
	{"crlf-injection", "crlf-injection", []string{"CWE-113"}, owaspInjection, 6.1, "An attacker can inject response headers or split responses.", "Reject CR/LF in header-bound values and use framework header APIs that encode or validate values.", []string{"https://cwe.mitre.org/data/definitions/113.html"}},
	{"host-header-injection", "host-header-injection", []string{"CWE-644"}, owaspMisconfig, 6.1, "An attacker can poison links, password-reset URLs or cache entries through the Host header.", "Use a configured canonical host allowlist for absolute URLs and validate Host/X-Forwarded-Host against it.", []string{"https://cwe.mitre.org/data/definitions/644.html"}},
	{"unrestricted-file-upload-exec", "unrestricted-file-upload", []string{"CWE-434"}, owaspInsecure, 9.8, "An attacker uploaded an executable file that ran on the server, allowing remote code execution.", "Store uploads outside the web root, validate extension/MIME/content server-side, rename files, remove execute permission, and serve downloads through a gateway.", []string{"https://cwe.mitre.org/data/definitions/434.html"}},
	{"unrestricted-file-upload", "unrestricted-file-upload", []string{"CWE-434"}, owaspInsecure, 8.8, "An attacker can upload files that may be served or executed by the application.", "Store uploads outside the web root, allowlist file types and content, generate safe filenames, and enforce download-only serving.", []string{"https://cwe.mitre.org/data/definitions/434.html"}},
	{"leaked-secret", "leaked-secret", []string{"CWE-798", "CWE-200"}, owaspCrypto, 9.1, "A live credential or private key is exposed and may grant direct access to systems or data.", "Revoke and rotate the exposed credential immediately, remove it from source/responses, and move secrets to a managed secret store with scanning to prevent recurrence.", []string{"https://cwe.mitre.org/data/definitions/798.html"}},
	{"aws-credentials", "leaked-secret", []string{"CWE-798"}, owaspCrypto, 9.1, "Exposed cloud credentials may allow access to cloud resources.", "Disable/rotate the access key immediately, review cloud trail logs for misuse, and use short-lived roles instead of static keys.", []string{"https://cwe.mitre.org/data/definitions/798.html"}},
	{"exposed-git", "exposed-git", []string{"CWE-538", "CWE-527"}, owaspMisconfig, 8.6, "Repository metadata or source history is publicly downloadable, exposing code and secrets.", "Block dotfile paths at the web server, redeploy without .git, and rotate any secrets found in history.", []string{"https://cwe.mitre.org/data/definitions/538.html"}},
	{"exposed-env", "exposed-env", []string{"CWE-538"}, owaspMisconfig, 8.6, "Environment configuration containing credentials or keys is publicly served.", "Deny access to .env files at the web server, move secrets to a secret manager, and rotate exposed values.", []string{"https://cwe.mitre.org/data/definitions/538.html"}},
	{"exposed-backup", "exposed-backup", []string{"CWE-538", "CWE-530"}, owaspMisconfig, 7.5, "Source or database backup files are publicly downloadable.", "Remove backups from web-accessible directories, restrict access at the server, and rotate secrets contained in them.", []string{"https://cwe.mitre.org/data/definitions/530.html"}},
	{"exposed-backup-file", "exposed-backup", []string{"CWE-530"}, owaspMisconfig, 7.5, "A backup variant of a discovered path is publicly downloadable.", "Remove backup files from the web root and deny backup extensions at the web server.", []string{"https://cwe.mitre.org/data/definitions/530.html"}},
	{"exposed-config", "exposed-config", []string{"CWE-538"}, owaspMisconfig, 7.5, "Deployment or application configuration is exposed.", "Remove configuration files from the web root, deny access at the server, and rotate any secrets they contain.", []string{"https://cwe.mitre.org/data/definitions/538.html"}},
	{"exposed-phpinfo", "phpinfo", []string{"CWE-200"}, owaspMisconfig, 5.3, "phpinfo discloses server paths, modules and configuration.", "Remove phpinfo scripts from production and restrict server diagnostics.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"exposed-server-status", "exposed-server-status", []string{"CWE-200"}, owaspMisconfig, 5.3, "Server status discloses active requests and client addresses.", "Restrict server-status to localhost/trusted admin networks.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"exposed-nginx-status", "exposed-nginx-status", []string{"CWE-200"}, owaspMisconfig, 5.3, "nginx status discloses traffic and connection state.", "Restrict the status endpoint to localhost or admin networks.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"exposed-actuator", "exposed-actuator", []string{"CWE-200"}, owaspMisconfig, 7.5, "Spring actuator endpoints expose configuration, mappings or heap data.", "Expose only health/info endpoints, secure the actuator base path, and set management.endpoints.web.exposure.include explicitly.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"exposed-werkzeug-console", "debug-endpoint", []string{"CWE-489"}, owaspMisconfig, 9.8, "The interactive debugger console allows code execution.", "Disable debug mode in production and never expose the debugger to untrusted networks.", []string{"https://cwe.mitre.org/data/definitions/489.html"}},
	{"exposed-debug-endpoint", "debug-endpoint", []string{"CWE-200"}, owaspMisconfig, 6.5, "A debug endpoint discloses runtime state or configuration.", "Remove or restrict debug endpoints in production.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"exposed-admin", "exposed-admin", []string{"CWE-284"}, owaspBrokenAccess, 7.5, "An administrative interface is reachable.", "Restrict admin interfaces to trusted networks or SSO, enforce strong authentication and rate limiting.", []string{"https://cwe.mitre.org/data/definitions/284.html"}},
	{"exposed-tomcat-manager", "exposed-admin", []string{"CWE-284"}, owaspBrokenAccess, 8.1, "Tomcat manager is reachable and may allow application deployment.", "Restrict manager access by IP, remove default users, and disable manager in production.", []string{"https://cwe.mitre.org/data/definitions/284.html"}},
	{"admin-interface", "exposed-admin", []string{"CWE-284"}, owaspBrokenAccess, 5.3, "A login or administrative panel is exposed.", "Restrict the panel to trusted networks or SSO and enforce strong authentication and monitoring.", []string{"https://cwe.mitre.org/data/definitions/284.html"}},
	{"graphql-unauthenticated-query", "graphql-missing-auth", []string{"CWE-306"}, owaspBrokenAccess, 8.6, "Sensitive GraphQL query data is returned without authentication.", "Enforce authentication and field/object authorization in resolvers; do not rely on the client to omit sensitive queries.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"graphql-introspection", "graphql-introspection", []string{"CWE-200"}, owaspMisconfig, 5.3, "GraphQL introspection exposes the full schema.", "Disable introspection in production or require authentication; keep schema fields minimal.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"graphql-mutations-exposed", "graphql-mutations", []string{"CWE-200"}, owaspMisconfig, 5.3, "GraphQL mutations are described by introspection.", "Require authentication and authorization for every mutation and limit schema exposure.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"graphql-alias-batching", "graphql-dos", []string{"CWE-400"}, owaspInsecure, 5.3, "Alias batching/duplication is accepted, enabling query amplification.", "Apply query depth/complexity/cost limits, alias limits and rate limiting.", []string{"https://cwe.mitre.org/data/definitions/400.html"}},
	{"graphql-deep-query", "graphql-dos", []string{"CWE-400"}, owaspInsecure, 5.3, "Deeply nested GraphQL queries are accepted.", "Enforce query depth and complexity limits and disable unlimited batching.", []string{"https://cwe.mitre.org/data/definitions/400.html"}},
	{"hidden-parameter", "hidden-parameter", []string{"CWE-200"}, owaspMisconfig, 3.1, "A hidden input parameter was discovered and may unlock additional functionality or checks.", "Document and validate all accepted parameters; remove debug/hidden parameters from production and enforce allowlists.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"missing-security-headers", "security-headers", []string{"CWE-693"}, owaspMisconfig, 3.1, "Browser hardening headers are missing, increasing exposure to content injection and sniffing.", "Set Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options/frame-ancestors and Referrer-Policy.", []string{"https://cwe.mitre.org/data/definitions/693.html"}},
	{"cookie-missing-httponly", "cookie-flags", []string{"CWE-1004"}, owaspMisconfig, 4.3, "A session cookie can be read by injected script because HttpOnly is missing.", "Set HttpOnly on session cookies.", []string{"https://cwe.mitre.org/data/definitions/1004.html"}},
	{"cookie-missing-secure", "cookie-flags", []string{"CWE-614"}, owaspMisconfig, 3.7, "A session cookie can be sent over plain HTTP because Secure is missing.", "Set Secure on session cookies and redirect HTTP to HTTPS.", []string{"https://cwe.mitre.org/data/definitions/614.html"}},
	{"http-trace", "http-trace", []string{"CWE-650"}, owaspMisconfig, 5.3, "TRACE may reflect cookies and enable cross-site tracing.", "Disable TRACE/TRACK methods at the server/proxy.", []string{"https://cwe.mitre.org/data/definitions/650.html"}},
	{"cors", "cors", []string{"CWE-346", "CWE-942"}, owaspMisconfig, 6.5, "CORS policy reflects or trusts attacker origins.", "Allowlist exact trusted origins; do not reflect arbitrary Origin with credentials.", []string{"https://cwe.mitre.org/data/definitions/942.html"}},
	{"takeover", "takeover", []string{"CWE-350"}, owaspMisconfig, 9.8, "A dangling DNS record points at an unclaimed service that an attacker can register.", "Remove or repoint the dangling record and claim the resource name defensively.", []string{"https://cwe.mitre.org/data/definitions/350.html"}},
	{"dangling-cname", "takeover", []string{"CWE-350"}, owaspMisconfig, 7.5, "A dangling CNAME points at an unclaimed third-party service.", "Remove the dangling CNAME or claim the target name.", []string{"https://cwe.mitre.org/data/definitions/350.html"}},
	{"open-cloud-bucket", "cloud-bucket", []string{"CWE-284"}, owaspMisconfig, 9.1, "A cloud storage bucket allows public listing/access.", "Block public access at bucket/IAM level and audit bucket policies.", []string{"https://cwe.mitre.org/data/definitions/284.html"}},
	{"zone-transfer", "zone-transfer", []string{"CWE-284"}, owaspMisconfig, 7.5, "The DNS zone allows AXFR transfers.", "Restrict AXFR to trusted secondary nameservers.", []string{"https://cwe.mitre.org/data/definitions/284.html"}},
	{"exposed-sourcemap", "exposed-sourcemap", []string{"CWE-540"}, owaspMisconfig, 5.3, "A source map exposes original source code.", "Do not publish source maps in production or restrict them to internal monitoring.", []string{"https://cwe.mitre.org/data/definitions/540.html"}},
	{"directory-listing", "directory-listing", []string{"CWE-548"}, owaspMisconfig, 4.3, "Directory indexes expose files and directory structure.", "Disable autoindex/directory browsing and deny listing on sensitive directories.", []string{"https://cwe.mitre.org/data/definitions/548.html"}},
	{"exposed-api-spec", "api-spec", []string{"CWE-200"}, owaspMisconfig, 3.1, "The API specification is publicly exposed.", "Restrict API docs in production or require authentication.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"api-spec", "api-spec", []string{"CWE-200"}, owaspMisconfig, 3.1, "The API specification is publicly exposed.", "Restrict API docs in production or require authentication.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"breach-exposure", "breach-exposure", []string{"CWE-200"}, owaspCrypto, 7.5, "Organisational credentials appeared in a public breach.", "Force password resets for affected accounts, enable MFA and monitor for credential stuffing.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"email-spoofable", "email-spoofable", []string{"CWE-290"}, owaspMisconfig, 5.3, "Weak SPF/DMARC permits sender spoofing.", "Publish restrictive SPF, DKIM and DMARC policies with p=reject.", []string{"https://cwe.mitre.org/data/definitions/290.html"}},
	{"certificate", "certificate", []string{"CWE-295"}, owaspCrypto, 5.3, "The TLS certificate has a validity or trust weakness.", "Install a valid certificate from a trusted CA and renew before expiry.", []string{"https://cwe.mitre.org/data/definitions/295.html"}},
	{"exposed-ds-store", "exposed-ds-store", []string{"CWE-538"}, owaspMisconfig, 3.1, "A .DS_Store file discloses file and folder names.", "Block dotfiles and remove metadata files from deployment artifacts.", []string{"https://cwe.mitre.org/data/definitions/538.html"}},
	{"origin-ip-exposed", "origin-ip-exposed", []string{"CWE-200"}, owaspMisconfig, 5.3, "The origin IP is reachable directly, bypassing CDN/WAF protections.", "Restrict origin access to the CDN/WAF IP ranges and rotate the origin address.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"exposed-svn", "exposed-svn", []string{"CWE-538"}, owaspMisconfig, 7.5, "SVN metadata is downloadable, exposing source history.", "Block .svn and redeploy without repository metadata.", []string{"https://cwe.mitre.org/data/definitions/538.html"}},
	{"exposed-hg", "exposed-hg", []string{"CWE-538"}, owaspMisconfig, 7.5, "Mercurial metadata is downloadable, exposing source history.", "Block .hg and redeploy without repository metadata.", []string{"https://cwe.mitre.org/data/definitions/538.html"}},
	{"exposed-docker-api", "exposed-docker-api", []string{"CWE-306"}, owaspMisconfig, 9.8, "An unauthenticated Docker API allows container creation, image pulls or host filesystem access.", "Never expose the Docker TCP API; bind to localhost or protect it with mutual TLS and firewall rules.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-jenkins-script-console", "exposed-jenkins-script-console", []string{"CWE-94"}, owaspBrokenAccess, 9.8, "The Jenkins Script Console executes Groovy code and can lead to CI server compromise.", "Require authentication and authorization for the script console, disable it if unused, and restrict Jenkins network access.", []string{"https://cwe.mitre.org/data/definitions/94.html"}},
	{"exposed-vault", "exposed-vault", []string{"CWE-306"}, owaspBrokenAccess, 9.8, "An unauthenticated Vault secrets engine listing can expose secrets and policy information.", "Require authentication and TLS for Vault, restrict listener interfaces and audit access.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-redis-no-auth", "exposed-redis", []string{"CWE-306"}, owaspMisconfig, 9.1, "Unauthenticated Redis access allows reading or modifying cached data and can enable server-side code execution.", "Enable Redis authentication (requirepass/ACL), bind to private interfaces and block public port 6379.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-kubernetes-api", "exposed-kubernetes-api", []string{"CWE-306"}, owaspBrokenAccess, 9.1, "Anonymous Kubernetes API access can expose or modify cluster resources.", "Disable anonymous authentication/authorization, restrict API server access and enforce RBAC.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-kubelet", "exposed-kubelet", []string{"CWE-306"}, owaspBrokenAccess, 8.6, "Anonymous kubelet API access can expose pod specs, logs and container operations.", "Disable anonymous kubelet auth, enable authorization, and restrict port 10250 to the control plane.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-etcd", "exposed-etcd", []string{"CWE-306"}, owaspMisconfig, 9.1, "An unauthenticated etcd endpoint exposes cluster keys and configuration.", "Enable etcd authentication and TLS, bind to private interfaces and firewall client ports.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-consul", "exposed-consul", []string{"CWE-306"}, owaspMisconfig, 8.1, "Unauthenticated Consul API access exposes service topology and configuration.", "Enable ACL tokens, bind HTTP API to localhost/private networks and require TLS.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-nomad", "exposed-nomad", []string{"CWE-306"}, owaspMisconfig, 8.1, "Unauthenticated Nomad API access exposes scheduling and node metadata.", "Enable ACLs, restrict API exposure and use TLS.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-rabbitmq-management", "exposed-rabbitmq", []string{"CWE-306"}, owaspMisconfig, 7.5, "Unauthenticated RabbitMQ management API exposes broker topology and configuration.", "Require authentication, disable guest remote access and restrict the management interface.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-elasticsearch", "exposed-elasticsearch", []string{"CWE-306"}, owaspMisconfig, 8.6, "Unauthenticated Elasticsearch access exposes indices and documents.", "Enable security/authentication, bind to private networks and restrict port 9200.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-couchdb", "exposed-couchdb", []string{"CWE-306"}, owaspMisconfig, 8.6, "Unauthenticated CouchDB access exposes databases and server metadata.", "Configure an admin party password/authentication and restrict network access.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-docker-registry", "exposed-docker-registry", []string{"CWE-306"}, owaspMisconfig, 8.6, "An unauthenticated Docker registry catalog allows listing and pulling private container images.", "Require authentication for the registry API, restrict access to CI/cluster networks and audit image access.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-grafana-admin", "exposed-grafana-admin", []string{"CWE-306"}, owaspMisconfig, 8.6, "Grafana admin settings are readable without authentication.", "Require authentication for Grafana and restrict admin API access to trusted networks.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-minio", "exposed-minio", []string{"CWE-306"}, owaspMisconfig, 8.6, "An anonymous MinIO/S3 request lists bucket contents.", "Block public bucket listing and enforce signed/authenticated access.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"exposed-prometheus", "exposed-prometheus", []string{"CWE-200"}, owaspMisconfig, 5.3, "Public Prometheus endpoints disclose targets and runtime metrics.", "Require authentication and restrict Prometheus to monitoring networks.", []string{"https://cwe.mitre.org/data/definitions/200.html"}},
	{"exposed-memcached", "exposed-memcached", []string{"CWE-306"}, owaspMisconfig, 7.5, "Unauthenticated Memcached stats/cache access exposes cached application data.", "Bind Memcached to localhost/private interfaces, enable SASL and firewall port 11211.", []string{"https://cwe.mitre.org/data/definitions/306.html"}},
	{"anonymous-ftp", "anonymous-ftp", []string{"CWE-287"}, owaspAuth, 7.5, "Anonymous FTP access allows unauthenticated file listing or transfer.", "Disable anonymous FTP login, enforce authentication and prefer SFTP/FTPS.", []string{"https://cwe.mitre.org/data/definitions/287.html"}},
}

// Classify returns normalized taxonomy, impact and remediation for a finding value.
func Classify(value string) Meta {
	lower := strings.ToLower(strings.TrimSpace(value))
	for _, r := range classRules {
		if strings.Contains(lower, r.match) {
			return Meta{
				Class:       r.class,
				CWE:         r.cwe,
				OWASP:       r.owasp,
				CVSS:        r.cvss,
				Impact:      r.impact,
				Remediation: r.remediation,
				References:  referencesFor(r.references, r.cwe),
			}
		}
	}
	if cve := prioritize.ParseFinding(value).CVE; cve != "" {
		return Meta{
			Class:       "cve",
			OWASP:       owaspOutdated,
			Impact:      "Exploitation of " + cve + " can compromise the affected component and host.",
			Remediation: "Apply the vendor advisory or patch for " + cve + ", or apply a documented mitigation until upgraded.",
			References:  []string{"https://nvd.nist.gov/vuln/detail/" + cve},
		}
	}
	return Meta{
		Class:       "general",
		OWASP:       owaspMisconfig,
		Impact:      "Review the finding evidence to determine the affected data and functionality.",
		Remediation: "Confirm the finding against the evidence, then apply the framework or vendor remediation for this class of weakness.",
	}
}

func referencesFor(refs, cwes []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range refs {
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	for _, c := range cwes {
		url := cweURL(c)
		if url != "" && !seen[url] {
			seen[url] = true
			out = append(out, url)
		}
	}
	return out
}

func cweURL(cwe string) string {
	num := strings.TrimPrefix(strings.ToUpper(cwe), "CWE-")
	if num == "" || num == strings.ToUpper(cwe) {
		return ""
	}
	return "https://cwe.mitre.org/data/definitions/" + num + ".html"
}

// ClassifyValue exposes classification metadata without requiring a Finding.
func ClassifyValue(value string) Meta { return Classify(value) }

// Playbook returns the remediation playbook for a normalized class.
func Playbook(class string) (Meta, bool) {
	class = strings.ToLower(strings.TrimSpace(class))
	for _, r := range classRules {
		if r.class == class {
			return Meta{
				Class: r.class, CWE: r.cwe, OWASP: r.owasp, CVSS: r.cvss,
				Impact: r.impact, Remediation: r.remediation,
				References: referencesFor(r.references, r.cwe),
			}, true
		}
	}
	return Meta{}, false
}

// PlaybookClasses returns the distinct normalized classes in the catalog.
func PlaybookClasses() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range classRules {
		if !seen[r.class] {
			seen[r.class] = true
			out = append(out, r.class)
		}
	}
	return out
}
