# Web Application Vulnerability Scanner

A Python and Flask application for security assessment and static codebase performance review:

- **Codebase scan:** upload a ZIP containing source code and inspect potential vulnerabilities with the exact file path, page/file name, 1-based line number, flagged code line, surrounding code, severity, confidence, CWE, OWASP category, and remediation advice.
- **Single-file scan:** upload one supported source, template, configuration, or dependency file directly, with the same file/line evidence and downloadable reports. Around 30 languages are accepted, including Python, Java, C, C++, C#, JavaScript, TypeScript, Kotlin, PHP, Ruby, Go, Rust, Swift, Scala, Dart, Objective-C, Groovy, Perl, R, Lua, Elixir, PowerShell, Visual Basic, Solidity, SQL, and shell. Analysis depth varies by language.
- **Performance page:** inspect code size, comments, duplication, function complexity, possible unused code, and potential runtime hotspots in a separate ZIP workflow. Results distinguish measured source properties, heuristic estimates, and runtime metrics that have not been measured.
- **Code quality, performance, and time complexity:** every source scan also reports bugs, code smells, duplicated code, cyclomatic and cognitive complexity, performance anti-patterns (for example a query, regex compilation, or linear search inside a loop), and an estimated Big-O time complexity for each function. Each issue has a recommendation and an effort estimate.
- **Professional classification and reporting:** findings are classified the way SonarQube (issue type, severity, A–E ratings, technical debt, quality gate), Fortify (priority, Seven Pernicious Kingdoms), OWASP ZAP (risk, confidence, alert reference, WASC), and Burp Suite (severity, confidence) do. They are also mapped to the CWE Top 25 (2024) and OWASP Top 10:2025. Each kind of finding has remediation guidance with a non-compliant and a compliant code example and references. Findings can be triaged (confirmed, false positive, accepted, fixed) and exported as SARIF 2.1.0 or SonarQube generic issues.
- **Website scan:** test an authorized running application for SQL injection, reflected XSS, CSRF indicators, and security headers, with optional DNS and port reconnaissance. Website scans cannot identify the server's source file or line number.
- **Network & URL scan:** use the separate `/network-scan` page for one IPv4/IPv6 address, hostname, or HTTP(S) URL. Diagnose selected TCP ports, DNS resolution, HTTP headers, and TLS, with optional Nmap service identification and passive ZAP assessment.
- **Dependency assessment:** inspect supported manifests and lockfiles locally, with an optional online OSV.dev lookup for known vulnerabilities affecting exact package versions. Reports include advisory IDs/CVE aliases, reported fixed releases, and manifest file/line locations.
- **Dependency, runtime and image maintenance:** flag deprecated or abandoned packages (for example `request`, `pycrypto`, `dgrijalva/jwt-go`) with their maintained replacement, and end-of-life frameworks (Django, Angular, AngularJS, Vue 2, Laravel, Rails, Spring Boot), language runtimes (Python, Node.js, PHP, Ruby, .NET) and container base or database images (Ubuntu, Debian, CentOS, Alpine, PostgreSQL, MySQL, MongoDB). The online option also reads the latest release from npm, PyPI, RubyGems and NuGet to report direct dependencies that are whole major versions behind.
- **Authentication, token and network exposure checks:** tokens and refresh tokens kept in `localStorage`, `sessionStorage`, script-set or flagless cookies and plain mobile preferences; CORS that reflects any origin with credentials; hardcoded `Authorization` headers and credential comparisons; tokens in URLs; JWTs without expiry; fast or low-cost password hashing; database, cache and admin ports published on every interface; and remote debuggers exposed to the network.
- **Backdoor and LLM checks:** reverse shells, web shells, decoded-payload execution, debug switches and hidden command or profiling routes, plus LLM prompt injection (request data in the system prompt, the "jailbreak" path) and model output reaching `eval`, a shell, SQL or HTML.
- **Additional engines:** local Semgrep source analysis, Gitleaks secret detection, and Trivy configuration checks feed the same finding/report model. Availability and incomplete runs remain visible.
- **ZAP passive assessment:** assess an explicitly authorized target URL through a configured local ZAP service. Active crawling and attacks are not enabled by this integration.
- **Service CVE intelligence:** optionally correlate exact service/version CPEs reported by Nmap with NVD advisories, retain CVSS data, and highlight CISA KEV-listed CVEs. Matches are candidates for review, not verified exploitation or patch state.
- **Qualys report import:** review supported Qualys VM JSON or CSV exports offline, preserving QIDs, original severity, source classifications, CVEs, CVSS, evidence, and host/scan provenance. No Qualys account or API credentials are required to import an existing report.
- **SBOM and review:** import/export CycloneDX JSON package inventories and record human review of design, access control, business rules, and monitoring.

Source checks are mapped to every category of the [OWASP Top 10:2025](https://top10.owasp.org/2025/), the latest published edition used by this project. Coverage means implemented heuristic checks, not detection of every weakness within a category or an OWASP compliance assessment.

## Installation

For a technical explanation of how the application processes inputs and detects
potential vulnerabilities, see [TECHNICAL_GUIDE.md](TECHNICAL_GUIDE.md).

Use Python 3.11 or later (the integrated tools were validated with Python 3.13). On Windows, run `run.bat` from the project folder, or follow [RUNNING.md](RUNNING.md). To start manually:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

On macOS/Linux use `.venv/bin/python` for the last two commands. Open `http://127.0.0.1:5000`. The server binds to localhost with Flask debug mode disabled by default.

### Install additional engines on Windows

From the project folder, run the project-local setup script:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup_security_tools.ps1
```

This setup is separate from the small Flask application dependencies. It provisions scanner tools under `.tools/`; consult [RUNNING.md](RUNNING.md) for service startup and troubleshooting. Open **Scanner availability** in the application to see which installed tools and local services can actually run. Selecting an unavailable engine produces a visible unassessed status, rather than an empty successful scan.

The integrations use server-controlled rules and settings. Uploaded scanner configuration, ignore files, custom plugins, and project build hooks are not trusted as scan instructions. Local scanner processes analyze a temporary copy of accepted files; their execution is bounded, but native processes do not constitute a full operating-system sandbox. Run the application in an isolated worker/container before accepting untrusted uploads from other users.

## Check code quality with SonarQube

In the **Security scanner** page navigation, choose **Check code quality with SonarQube**
to open SonarQube in a new browser tab. Set `SONARQUBE_URL` before starting the
app to open your SonarQube server or a specific project dashboard. The default
is `http://localhost:9000`. Publish project analysis with SonarScanner or your
CI pipeline. Follow the [SonarQube Cloud setup instructions](RUNNING.md#sonarqube-cloud-code-quality).

## Scan an uploaded codebase

1. Select **Codebase ZIP** in the web interface.
2. Choose a `.zip` containing the project's source, templates, configuration, and dependency manifests.
3. Optionally enable **Check known dependency vulnerabilities online**. The option is off by default; it sends package names, ecosystems, and exact versions to OSV.dev, without source code or paths.
4. Select the additional **Semgrep**, **Gitleaks**, and **Trivy** engines as needed; review scanner availability first.
5. Start the scan. The browser follows a background job and shows progress. Results include engine status/version, scanned/skipped file totals, dependency status, and warnings.
6. Review each finding's file, line, source excerpt, engine, confidence, and recommendation.
7. Download the **HTML**, **PDF**, **JSON**, or **CycloneDX SBOM** output. Open **Report contents** first to download only some sections or to leave out minor issues (see [Partial reports](#partial-reports-and-pdf)). Load and save the manual security checklist to include reviewer evidence in a new report.

The archive is read as data: the scanner does not execute uploaded code, run build scripts, or install its dependencies. The built-in source review and dependency inventory work offline; OSV access occurs only when online dependency lookup is enabled. Additional tools run against an accepted-file temporary workspace. Gitleaks-detected values are redacted from combined findings, but this does not establish that every sensitive value was detected. Reports still contain source excerpts and need appropriate access and retention controls.

## Scan a single file

1. Select **Single file** and choose one readable source, template, configuration, or supported dependency file (maximum **2 MiB** by default).
2. Optionally select installed local engines and online dependency lookup, then click **Analyze file**.
3. Review filename/line evidence, engine status, warnings, and recommendations; export HTML or JSON as needed.

| Language | File extensions |
| --- | --- |
| Python | `.py`, `.pyw` |
| Java | `.java` |
| C | `.c`, `.h` |
| C++ | `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx` |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` |
| TypeScript | `.ts`, `.tsx` |
| Kotlin / C# / PHP / Ruby / Go / Scala | `.kt`, `.kts` / `.cs` / `.php`, `.phtml` / `.rb` / `.go` / `.scala` |
| Rust / Swift / Dart / Objective-C / Groovy | `.rs` / `.swift` / `.dart` / `.m`, `.mm` / `.groovy` |
| Perl / R / Lua / Elixir | `.pl`, `.pm` / `.r` / `.lua` / `.ex`, `.exs` |
| PowerShell / Visual Basic / Solidity / SQL | `.ps1`, `.psm1` / `.vb` / `.sol` / `.sql` |

HTML/templates, common configuration, and recognized dependency files are also
accepted. See the [complete input and analysis-depth table](TECHNICAL_GUIDE.md#supported-language-files-and-analysis-depth).
Python uses AST checks; other languages use selected patterns. C/C++ checks
include legacy buffer APIs, variable printf-style formats, and dynamic shell
calls. These are review candidates; they do not establish exploitability.
A single-file scan cannot include absent imports, project files, or lockfiles.
Use **Codebase ZIP** when that project context is needed.

## Scan codebase performance

Open **Performance** in the navigation, or visit `http://127.0.0.1:5000/performance`.
Upload a codebase ZIP and start the analysis. The page follows a background job
and presents file and function metrics, prioritized findings with source lines
and recommendations, category/severity filters, and HTML/JSON exports.

The performance scan runs offline without executing uploaded code, installing
its dependencies, building bundles, or calling external scanner services. It
uses the same ZIP validation and upload limits as the security source scan.
Performance findings are separate from security vulnerabilities and OWASP
coverage.
The performance upload additionally accepts unminified `.css` source; the
security reader's default file coverage is unchanged. Minified `.css` files
remain excluded.

| Metric or check | What the scan establishes |
| --- | --- |
| Source size | Decoded UTF-8 source bytes and total, code, comment, and blank lines; non-Python line composition uses lexical estimates |
| Function structure | Python AST function metrics, including cyclomatic complexity and loop depth; other languages have limited lexical coverage |
| Loop shape | A heuristic description of nested loops, not a proof of time or space complexity |
| Duplication and possible unused code | Repeated source blocks and selected unused-import/local-assignment or unreachable-code signals for review |
| Runtime hotspots | Selected patterns such as I/O inside loops; actual cost depends on inputs and execution |
| CPU, memory, latency, throughput, browser vitals | Explicitly **not measured** by static analysis; require profiling or representative load/browser tests |

Python AST analysis is limited to 512 KiB per file and 150,000 AST nodes; larger
or unparseable Python files fall back to lexical inventory with warnings. A scan
assesses at most 1,000 Python functions and retains at most 2,000 findings.
Duplicate detection compares qualifying six-line normalized code blocks, with
bounded indexing; partial coverage produces a warning. Unavailable AST/function
metrics use `null` and `not_measured`, rather than a measured zero.

Large comments mainly affect source size and maintenance. They can add transfer
or parsing cost when shipped to a browser, but normally do not slow an
already-running application. Possible unused code is not proof of global
unreachability: dynamic imports, reflection, framework hooks, and public APIs
need manual validation. Source byte counts are not compressed production bundle
sizes. Use these findings to choose profiling targets, then compare runtime
measurements before and after a change; the scan does not assign a speed score
or claim to measure every performance metric.

## Code quality, performance, and time complexity

Source scans run a quality engine next to the security rules. Unlike the separate performance page, it runs as part of every security source scan. It produces three issue types:

- **Bugs** (reliability): unreachable code, `return` inside `finally`, identity comparison with literals, constant conditions, mutable default arguments, unclosed resources, network clients without a timeout (`requests`, `smtplib`, `socket.create_connection`, Go `http.Get` and `http.Client{}`, Java `HttpClient`, `URLConnection` and `RestTemplate`, `axios.create`), unbounded recursion, blocking on async results, `UPDATE`/`DELETE` without `WHERE`, identical operands (`a == a`, `x - x`), self-assignment, duplicate dictionary keys, and functions or methods defined twice in the same scope.
- **Code smells** (maintainability): functions over the cognitive (15) or cyclomatic (20) complexity threshold, deep nesting, long functions and files, too many parameters, duplicated blocks across files, unused variables and imports, empty functions, debug statements, leftover console output (`console.log`, `System.out`, `print()` outside command-line scripts), browser `alert()`/`confirm()`/`prompt()` dialogs, broad exception handlers, `TODO`/`FIXME` comments, commented-out code and markup, branches with identical bodies, redundant boolean expressions (`x == True`, `cond ? true : false`, `if c: return True else: return False`), and duplicate imports.
- **Performance issues:** exponential or polynomial time complexity, linear search, sorting, querying, network calls, or regex compilation inside a loop, string concatenation in loops, front-of-list insertion, collection copies in loops, blocking calls inside async functions, sequential `await` in loops, `defer` in Go loops, and `SELECT *`. Service-level checks find database connections opened per request or per loop instead of from a pool (`psycopg2.connect`, `mysql.createConnection`, `new MongoClient`, `DriverManager.getConnection`, `new HttpClient()`), slow work done inside a request handler that belongs on a queue or background job (sending e-mail, `time.sleep`, synchronous `*Sync` file calls), queries that return every row (`Model.query.all()`, `findAll()`, `SELECT` without `WHERE` or `LIMIT`), and `@lru_cache` on methods, which keeps every instance alive. Runtime checks find ORM relationships loaded lazily inside a loop (`for o in Order.objects.filter(...): o.customer.name` without `select_related`, SQLAlchemy without `joinedload`), module-level caches that gain an entry for every caller-supplied key and are never evicted, event listeners, `setInterval` timers and long-lived RxJS subscriptions that a React, Vue or Angular component never removes, threads, processes and executors started inside a request handler, and log messages formatted with f-strings, `%` or concatenation before the logger checks the level.

Each function gets an estimated time complexity such as `O(1)`, `O(log n)`, `O(n)`, `O(n log n)`, `O(n^2)`, or `O(2^n)`, with the loops and calls that drive the estimate. Python is analyzed from its syntax tree. Recursion is resolved with the master theorem, memoization is recognized, and constant-bound loops count as `O(1)`. Brace-delimited and indentation-based languages use a lexical block analysis. Estimates are static upper bounds in terms of the largest input size; they do not replace profiling.

Thresholds are configurable with `QUALITY_THRESHOLDS` in `config.py` (for example `{'cognitive': 20}`). Set `QUALITY_ANALYSIS_ENABLED=false` to skip the engine.

## Ratings, quality gate, triage, and exports

The results page and the HTML report start with an executive summary:

| View | Convention |
| --- | --- |
| Security, reliability, and performance ratings | SonarQube: A = no open issue, B = worst issue minor, C = major, D = critical, E = blocker |
| Maintainability rating and technical debt | SonarQube debt ratio (effort / (lines of code × 30 min)); A ≤ 5 %, B ≤ 10 %, C ≤ 20 %, D ≤ 50 %, else E; effort shown in 8-hour days |
| Security review rating | Share of security hotspots reviewed (A ≥ 80 %) |
| Quality gate | Fails when a rating is worse than C, duplication exceeds 5 %, or a blocker vulnerability is open. Configure with `QUALITY_GATE` in `config.py` |
| Priority | Fortify-style Critical / High / Medium / Low from impact and likelihood; Seven Pernicious Kingdoms |
| Alert summary and risk matrix | OWASP ZAP risk and confidence with alert references and WASC IDs; Burp Suite severity × confidence |
| Compliance | CWE Top 25 (2024) exposure and OWASP Top 10:2025 coverage |
| Remediation plan | Open issues grouped by fix into Immediate, Short term, and Planned phases with effort estimates |

Each finding has **How to fix** guidance: background, steps, a non-compliant and compliant example in the finding's language where available, and references to OWASP cheat sheets and CWE entries.

For stored scans, mark findings as confirmed, false positive, accepted risk, or fixed, with a note. False positives, accepted risks, and fixed findings stop counting as open, so ratings, the quality gate, and new reports update. Use **Export SARIF** (GitHub code scanning, Azure DevOps, VS Code SARIF Viewer, DefectDojo) or **Export SonarQube issues** (`sonar.externalIssuesReportPaths`). Triaged false positives and accepted risks are exported as SARIF suppressions.

## Engine coverage and status

| Engine | Integrated scope | Prerequisite / limits |
| --- | --- | --- |
| Built-in source rules | Selected Python AST and multi-language pattern checks across OWASP Top 10:2025 | Always available; heuristic and framework coverage limits apply. |
| Quality | Bugs, code smells, performance issues, duplication, complexity metrics, and estimated Big-O per function | Always available unless disabled; static estimates, not profiling. |
| Semgrep | Source analysis using trusted local rules | Installed Semgrep and reviewed server-controlled rule pack; uploaded rules and suppression files are not authoritative. |
| Gitleaks | Secret patterns in accepted uploaded files | Installed Gitleaks; findings are redacted. This scans the provided files, not Git history excluded from the ZIP. |
| Trivy | Supported IaC/configuration misconfigurations | Installed Trivy and required checks. This workflow does not inspect a running container, image layers, or host operating-system packages. |
| OSV | Known advisories for resolved public package versions | Optional online package metadata lookup; supported manifests/locks or SBOM identities required. |
| Dependency maintenance | Deprecated packages, end-of-life frameworks, runtimes and images, and (online) major versions behind | Offline tables shipped with the scanner; the online part sends package names to public registries. `DEPENDENCY_HEALTH_ENABLED=false` disables it. |
| ZAP | Passive analysis of an authorized URL through the configured local service | Running local ZAP. Active scanning requires a separately isolated staging workflow. No source lines are invented for HTTP findings. |

Every engine result includes its status, available version/rule identity, finding count, warnings, and scope limitations. `unavailable`, `failed`, `timeout`, `disabled`, and `partial` are not security passes. Findings without a defensible OWASP mapping retain their original engine rule and an explicit unmapped category rather than being forced into a Top Ten bucket.

## SBOM and human review

Choose **SBOM import** and upload a CycloneDX JSON file to assess supported package URLs and exact versions without uploading the source project. External references are not fetched. SBOM imports do not validate the installed environment or the accuracy/provenance of the supplied document. Unsupported identities and unresolved versions remain visible. SPDX import and complete dependency relationship reconstruction are not implemented.

Completed source/SBOM jobs can download a CycloneDX inventory. The exporter preserves known identities and locations; it does not invent transitive dependency edges. Use the **Manual security review** section to record evidence for access control, business rules, threat modeling, recovery/failure paths, and monitoring. Reviewer decisions are stored separately from immutable automated findings and appear in newly generated reports.

## Dependency security scanning

Include your manifests **and lockfiles**, while leaving installed dependency directories out of the ZIP. The dependency inventory supports selected Python requirements and lockfiles, npm manifests/lockfiles, Composer, Cargo, Go modules, Ruby Gemfile locks, NuGet manifests/locks, and Maven `pom.xml` declarations (versions inherited from a parent POM or BOM stay unresolved; import a CycloneDX SBOM from the build for those). Unsupported formats and unresolved versions are reported explicitly; the scanner does not run package managers to resolve them.

When online lookup is enabled, the scanner asks [OSV.dev](https://google.github.io/osv.dev/quickstart/) about exact package versions and retrieves matching advisory details. The assessment shows package entries detected, exact versions checked, unresolved entries, package/advisory matches, and a UTC lookup time. Known vulnerabilities are mapped to **A03:2025 Software Supply Chain Failures**. Dependency locations refer to a declaration or locked version, not a vulnerable call site in application code.

- Resolved lockfiles can expose transitive packages that a direct-dependency manifest omits. A file being readable does not mean its dependency format is supported; review inventory and warnings.
- A range such as `^1.2.0`, `>=1.0`, or `*` is not an installed version. Without a supported resolved lock entry, it remains unresolved rather than receiving a speculative advisory result.
- Advisory matches include identifiers, aliases such as CVEs where supplied, severity information, reported fixed releases, and reference URLs. Missing severity is identified as unknown, not evidence of low impact. Reported fixes require compatibility testing and a fresh advisory scan.
- `disabled`, `partial`, `unavailable`, and `no_dependencies` do not mean dependencies are secure. Timeouts, limits, unsupported formats, and failed detail requests remain visible in the report.
- OSV covers published records, not every possible supply-chain issue. Unknown vulnerabilities, unpublished malicious packages, artifact provenance, license compliance, runtime reachability, and the deployed dependency tree need additional review.

### Deprecated, end-of-life and outdated dependencies

Every source and SBOM scan also checks maintenance, offline and from tables shipped with the scanner (reviewed December 2026):

- **Deprecated packages** (`dependency-deprecated`): packages their maintainers deprecated or abandoned, such as `request`, `csurf`, `node-sass`, `pycrypto`, `nose`, `PyPDF2`, `swiftmailer/swiftmailer`, `System.Data.SqlClient`, ADAL and `github.com/dgrijalva/jwt-go`, and the deprecated `openjdk` Docker image. Each finding names the maintained replacement.
- **End of life** (`dependency-end-of-life`): framework release lines from manifests and lockfiles (Django, AngularJS, Angular, Vue, Bootstrap, jQuery, Laravel, Rails, Spring Boot from `pom.xml` or Gradle); runtimes from `.nvmrc`, `.node-version`, `.python-version`, `.ruby-version`, `.tool-versions`, `runtime.txt`, `.csproj` target frameworks, `global.json`, serverless and App Engine `runtime:` settings and CI `python-version`/`node-version`; and images in `FROM` lines and Compose or Kubernetes `image:` values, including the operating system in tags such as `python:3.8-slim-buster`. Severity is HIGH more than a year after the end-of-life date, MEDIUM within the first year, and LOW in the 90 days before it. Bootstrap and jQuery are capped at MEDIUM, and CI versions at MEDIUM.
- **Outdated** (`dependency-outdated`, online only): the latest stable release of each direct dependency from npm, PyPI, RubyGems and NuGet. One major version behind is LOW, two or more MEDIUM. The latest version also appears in the package inventory. Only package names are sent; unresolved scoped npm names and private or local sources are never sent.

A version range counts only when it stays on one release line (`^2.6`, `~4.2.1`, `~=4.2`, `==4.2.*`); `>=3.2` is not assessed. Paid extended support (for example Ubuntu Pro) is not considered. Set `DEPENDENCY_HEALTH_ENABLED=false` to turn the checks off, or `DEPENDENCY_FRESHNESS_ENABLED=false` to keep them offline when online advisory lookup is selected.

For broader application security coverage and an implementation sequence, see [SECURITY_ROADMAP.md](SECURITY_ROADMAP.md).

### Archive and analysis limits

- Maximum ZIP upload: **16 MiB**, including the request envelope enforced by Flask.
- Maximum declared expanded archive size: **50 MiB**.
- Maximum individual source file: **2 MiB**.
- Maximum files to assess: **1,000** (`SOURCE_MAX_ENTRIES`). Folder entries and files inside skipped folders (`node_modules`, `.git`, virtual environments, `dist`/`build` and the others listed below) count toward neither this limit nor the 50 MiB, because they are never decompressed. When a ZIP has too many files, the error states the count and names the largest folders.
- Maximum ZIP entries of any kind, skipped folders included: **20,000** (`SOURCE_MAX_ARCHIVE_ENTRIES`). Every entry is still checked for unsafe paths, links and encryption.
- ZIP compression must be **stored (uncompressed) or DEFLATE**. BZIP2, LZMA, and other methods are rejected.
- Unsafe paths, symbolic links, encrypted entries, and malformed archives are rejected.
- Generated, vendored, dependency, and version-control directories are excluded. Binary and unsupported files are skipped; nested archives are not unpacked recursively.
- An archive with no supported source/configuration files returns **HTTP 400**, rather than a successful empty assessment.
- Results retain at most **2,000 findings**. A warning identifies when additional findings were omitted; scan smaller project subsets to review them.
- Code line and context excerpts are limited to **1,000 characters per line**, with a visible `... [truncated]` marker. JSON identifies shortened lines through `code_line_truncated` and each context line's `truncated` flag. File paths and 1-based source line numbers still identify the original location.

Keep the source files needed for review in the ZIP. Exclude large dependency directories such as `node_modules/`, `.venv/`, and `vendor/` to stay within the limits. The results and reports explain skipped files; a skipped file has not been assessed.

## OWASP Top 10:2025 coverage

The source scanner uses Python AST analysis where supported and targeted pattern checks for other source, templates, configuration, and manifests. Its coverage table reports rules checked, finding totals, status, and category-specific limitations for all ten categories:

Readable inputs include Python, JavaScript/TypeScript, C/C++, PHP, Java/Kotlin, C#, Ruby, Go, Scala, common HTML/template formats, JSON/YAML/TOML/INI/XML and environment configuration, shell/SQL files, and recognized dependency manifests. Reading a file does not imply complete language or framework analysis: non-Python checks recognize selected lexical patterns, and coverage shows applicable rules. SQL files have no dedicated built-in SQL rules. C/C++ buffer and format-string findings remain explicitly unmapped where no defensible OWASP mapping is configured, while still appearing in findings and totals.

| Category | Scope of automated review |
| --- | --- |
| A01:2025 Broken Access Control | Explicit access-control hazards such as disabled CSRF protection, debug or bypass switches read from requests, and command, shell or profiling routes (hotspots); records loaded by a request-supplied id with no visible ownership check (IDOR candidates in Express, Flask, Django, Rails and Spring); archive members extracted without a containment check (Zip Slip, `tarfile.extractall` without `filter='data'`); and security checks written as Python `assert`. Authorization and ownership rules still need review. |
| A02:2025 Security Misconfiguration | Insecure debug, transport, and configuration patterns; CORS that reflects any origin with credentials; databases, caches and admin services published on every interface by Compose or `EXPOSE`; servers bound to `0.0.0.0` (a hotspot); remote debuggers (`--inspect=0.0.0.0`, JDWP, debugpy) open to the network; IP addresses hardcoded in code strings (a LOW review hotspot, like SonarQube S1313); Content Security Policies that allow `unsafe-inline`, `unsafe-eval`, wildcard, `data:` or `http:` script sources; Express or Koa apps with no security-header middleware anywhere in the project; `target="_blank"` links and `window.open` without `noopener` (reverse tabnabbing); `ALLOWED_HOSTS = ['*']` and cleared Rails host lists; GraphQL introspection and GraphiQL left on; containers whose final stage runs as root; and Kubernetes workloads without resource limits. Live open ports are tested by the Network scan. |
| A03:2025 Software Supply Chain Failures | Risky dependency/build declarations and pinning patterns, deprecated packages and end-of-life frameworks, runtimes and container images, plus optional OSV known-advisory and latest-version lookups. GitHub Actions workflows are checked for event data expanded inside `run:` scripts (script injection), `pull_request_target` jobs that check out pull request code, and `write-all` permissions; Dockerfiles, Compose files and manifests for `:latest` or untagged images. |
| A04:2025 Cryptographic Failures | Weak cryptographic primitives, passwords hashed with fast hashes or low bcrypt/PBKDF2 work factors, tokens in URLs, and secrets embedded in code: hardcoded `Authorization` headers, credential variables, recognized token formats, signed JWTs, passwords in URLs (`postgres://user:password@host`) and payment card numbers (Luhn-checked, test cards ignored). Cryptography checks find constant or all-zero IVs and nonces, encryption, HMAC and JWT signing keys written in the source, and secrets, signatures and API keys compared with `==` instead of a constant-time function. Secrets in `.env`, `.env.*` and `*.env` files are expected there and are not listed (templates such as `.env.example` are still checked); the report notes how many were skipped. |
| A05:2025 Injection | Suspicious SQL (including native queries built from strings), shell, evaluation, and output sinks, with language-specific checks; LLM prompt injection from request data in a system prompt, and model output passed to `eval`, a shell, SQL or `innerHTML`; request data compiled as a regular expression (regex injection); `sqlalchemy.text()` and Prisma `$queryRawUnsafe` with interpolated queries; HTML built from request data in Express and Flask responses; and Vue `v-html` / Svelte `{@html}`. |
| A06:2025 Insecure Design | Explicit dangerous design patterns; email addresses hardcoded in code strings (a LOW review hotspot); uploads stored under the client-supplied file name or accepted without size limits; and GraphQL servers with no query depth or complexity limit anywhere in the project. Business logic and threat modeling remain manual. |
| A07:2025 Authentication Failures | Insecure authentication/token configuration patterns; access and refresh tokens in `localStorage`, `sessionStorage`, script-set cookies or plain mobile storage; authentication cookies without HttpOnly or Secure; JWTs issued without expiry; credentials compared with hardcoded values; user identity stored in a session without renewing its id (session fixation); login routes with no rate limiting, lockout or CAPTCHA anywhere in the project; separate "user not found" and "wrong password" messages (user enumeration); and Flask or Django signing keys set to short or well-known values or falling back to a hardcoded default. |
| A08:2025 Software or Data Integrity Failures | Unsafe deserialization and integrity verification patterns; reverse shells, web shells (request data run as a command or code) and decoded or obfuscated payloads executed at run time; `postMessage(..., '*')` and `message` listeners that do not check `event.origin`. |
| A09:2025 Security Logging and Alerting Failures | Explicit risky or disabled logging patterns, and request data written to logs unsanitized (log injection); deployed alerting cannot be established from source alone. |
| A10:2025 Mishandling of Exceptional Conditions | Exception swallowing and fail-open indicators. |

Statuses such as `findings_detected`, `no_findings`, and `not_applicable` describe the scanner's checks. `no_findings` does not mean the category is secure. Unrecognized frameworks, indirection, cross-file data flow, architecture, business rules, deployment settings, runtime authorization, and monitoring require further review. Pattern-based findings can be false positives; missed vulnerabilities are also possible. Review confidence, evidence, category limitations, and warnings before acting on a result.

## Website scanning

Choose the website workflow, enter the target URL, select checks, and start the scan. Crawling is limited to the target host. Reconnaissance is optional and can take longer.

Only test systems you own or are authorized to test. Website scanning sends HTTP requests and attack test payloads to the target and can submit forms. It can affect application state. The website workflow retains its existing narrower checks; the ten-category source coverage applies to uploaded codebases.

Choose **ZAP staging scan** for the separate passive ZAP workflow. Confirm authorization and supply the exact URL to assess. The integration avoids active attacks/crawling and does not certify routes that were not requested. Keep active tests, authenticated session setup, and application-specific state-changing exclusions in a separately isolated staging workflow.

## Network and URL scanning

Open **Network & URL scan** or visit `http://127.0.0.1:5000/network-scan`.
Enter an IP address, hostname, or HTTP(S) URL, or select **Upload target inventory**
for an XLSX, CSV, or TXT file containing up to 250 targets. Preview accepted,
duplicate, and rejected entries, then confirm authorization for the accepted targets.
Choose the common or web port profile, or supply a custom list such
as `22,80,443,8000-8010` (at most 128 selected ports). Results show the resolved addresses, the address
actually scanned, each selected port's state, HTTP/TLS diagnostics, findings,
and engine completion status. Export HTML or JSON from the completed job.

The built-in engine uses bounded TCP connections. A service label inferred from
a port number is identified as a hint. Choose **Nmap** when an installed Nmap
binary is available to add light service/version probes; observed product,
version, confidence, and CPE values are retained where the tool supplies them.
Set `NMAP_PATH` to an absolute trusted executable path or make Nmap available on
the server's `PATH`. Nmap is optional and is not installed by the Python
`python-nmap` package. Missing tools produce an explicit unavailable status.

Optional **ZAP** runs the existing passive single-URL assessment through the
configured local daemon. Built-in HTTP diagnostics follow up to three redirects
within the same hostname or its www alias on the pinned address, with standard
HTTP-to-HTTPS upgrades. Unsupported HEAD requests and HEAD self-redirects receive
a GET retry with the body discarded. Open ports and service
versions describe exposure; they are not automatically vulnerabilities, and
this workflow does not provide comprehensive CVE detection, UDP assessment,
authenticated testing, or complete TLS policy analysis. Review failed,
unavailable, partial, and unassessed checks before interpreting an empty finding
list.

### Optional CVE lookup and exploitation context

Select **Nmap** and enable **CVE lookup** to check exact, probed service CPEs
against the NVD CVE API. This is off by default. Detected CPE product/version
identities are sent to NVD; target IP addresses, target URLs, and source code are
not sent. An optional `NVD_API_KEY` can be configured on the scanner host.
Services without a usable exact version/CPE remain unresolved. Provider errors,
rate limits, and bounded lookup limits remain visible in the intelligence
assessment and per-service status.

Results include CVE IDs, available CVSS score/vector/version/source, and
remediation priority. CISA KEV listing adds context that a CVE is known to have
been exploited in the wild; it does not establish compromise of the scanned
target. A missing KEV listing is not evidence that exploitation is impossible.
Version matches need validation against the vendor's affected releases,
backported patches, enabled functionality, and actual exposure. CVSS severity
and remediation priority are separate values. Missing CVSS is explicitly
unknown and uses the INFO display bucket.

This product uses the NVD API but is not endorsed or certified by the NVD.
See the [NVD developer documentation](https://nvd.nist.gov/developers/vulnerabilities)
and [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

### Import an existing Qualys report

Use **Qualys report import** on the network page to upload a supported Qualys
VM scan-results JSON (`json_extended` structure) or CSV export, up to 8 MiB.
The importer reads data locally; it does not connect to Qualys or rescan hosts.
Supported fields follow the [Qualys scan-results JSON reference](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-scan/appendix/scan_results_json.htm)
and [documented sample](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-scan/appendix/scan_results_json_ex.htm).
Other Qualys product formats and arbitrary JSON/CSV layouts are not accepted.

Review the source scan reference, status/date, host inventory, warnings, and
omitted rows before findings. Source confirmed, potential, and information
classifications remain distinct. A source claim of confirmed is a third-party
report claim, not a new verification by this app. Brief JSON records without
classification are retained as unassessed records and make the import partial.
Missing or unfinished scan status also remains partial. Imported evidence is
displayed as inert text, including any embedded HTML.

For display, Qualys severity 1 maps to LOW, 2 to MEDIUM, 3 to HIGH, and 4/5 to
CRITICAL; information records use INFO. Original Qualys severity numbers and
labels are retained, so the common display bucket does not replace the source
rating. Imported CVSS data retains its source/version. Both HTML and JSON
reports include import provenance and scope limitations.

### How this compares with an enterprise scanner

This project adds service discovery, CVE correlation, exploitation context, and
external-report review. Qualys VMDR also describes an enterprise platform with
asset discovery, multiple sensor types, continuous monitoring, risk workflows,
and patch/ticket integrations. Those capabilities require their own services
and are not supplied by this local app. See the [Qualys VMDR capability description](https://www.qualys.com/apps/vulnerability-management-detection-response/).
There is no live Qualys connection, Qualys scanning engine, subscription-backed
knowledge base, authenticated host assessment, or claim of enterprise parity.

## API

### Assess an IP address or URL

`POST /scan-network` accepts JSON:

```json
{
  "target": "https://localhost:8443/",
  "profile": "custom",
  "ports": "22,80,443,8443",
  "engine": "builtin",
  "http_checks": true,
  "tls_checks": true,
  "zap": false,
  "cve_lookup": false,
  "authorized": true,
  "background": true
}
```

Use `engine: "nmap"` for installed Nmap service detection. Profiles are
`common`, `web`, and `custom`. Background submissions return HTTP 202 with a
`scan_id` and status URL; poll the usual owned job endpoint. Completed results
have `scan_type: "network"`, `network` diagnostics, `summary`, `vulnerabilities`,
`engines`, `warnings`, and `limitations`. Authorization and target/port
validation occur before scanning. Stored-job reports retain the port inventory
and HTTP/TLS/DNS diagnostics as well as findings.

Set `cve_lookup: true` with `engine: "nmap"` for online service advisory
correlation. Results include `vulnerability_intelligence` with provider/time,
per-service lookup status, counters, warnings, and limitations. The CVE IDs and
CVSS/KEV metadata remain attached to the corresponding candidate findings.

### Import a Qualys report

`POST /import-qualys` accepts exactly one JSON or CSV multipart `file`, up to
8 MiB, with optional `background=true`. For example:

```powershell
curl.exe -c scanner.cookies -F "file=@qualys-scan.json" -F "background=true" http://127.0.0.1:5000/import-qualys
```

Keep the same cookies when polling `/scan-jobs/{scan_id}` or exporting a stored
report. Completed imports have `scan_type: "qualys"`, normalized findings, and
`qualys_import` provenance/status/host metadata. Rejected input returns HTTP 400;
an accepted partial import retains warnings and unassessed source records.

### Upload one file

`POST /scan-file` accepts exactly one supported file in the multipart `file` field:

```powershell
curl.exe -F "file=@app.py" http://127.0.0.1:5000/scan-file
```

The optional `background`, `engines`, and `dependency_scan` flags work as they
do for ZIP scans. Source JSON configuration goes to `/scan-file`; CycloneDX
inventory assessment uses `/scan-sbom`. A source result has
`scan_type: "source"`, `input_type: "single_file"`, and file/language inventory.
Empty, unsupported, binary, oversized, or multiple files return HTTP 400;
requests exceeding the overall HTTP upload limit return 413.

### Upload a ZIP

`POST /scan-codebase` accepts `multipart/form-data` with a ZIP in the `file` field:

```powershell
curl.exe -F "file=@project.zip" http://127.0.0.1:5000/scan-codebase
```

To enable online dependency advisory lookup, add the form flag:

```powershell
curl.exe -F "file=@project.zip" -F "dependency_scan=true" http://127.0.0.1:5000/scan-codebase
```

A successful JSON response includes `success`, `scan_type: "source"`, `target`, `vulnerabilities`, `summary`, `coverage`, `dependency_scan`, `limitations`, and `warnings`. `dependency_scan` retains assessment status, provider, lookup time, counters, package inventory, manifest inventory, warnings, and limitations. `summary` includes `files_scanned`, `files_skipped`, `lines_scanned`, `languages`, and `archive_entries`. Each source finding includes:

```json
{
  "type": "Potential SQL injection",
  "rule_id": "language-specific-rule-id",
  "severity": "HIGH",
  "confidence": "MEDIUM",
  "owasp_category": "A05:2025",
  "owasp_name": "Injection",
  "cwe": "CWE-89",
  "file_path": "project/views/search.py",
  "page": "search.py",
  "line_number": 12,
  "code_line": "cursor.execute(query)",
  "code_context": [
    {"line_number": 12, "code": "cursor.execute(query)", "is_vulnerable": true}
  ],
  "description": "Review query construction and untrusted input.",
  "recommendation": "Use parameterized queries."
}
```

This is an illustrative finding shape; actual rule IDs, severity, and evidence depend on the detected pattern. Invalid archives return a JSON error with HTTP 400; oversized requests return HTTP 413.

### Background jobs, engines, SBOM, and review

- `GET /scanner-health` reports local engine/service availability.
- `POST /scan-performance` accepts a codebase ZIP in multipart `file` and optional `background=true`. It returns `scan_type: "performance"`, separate `findings`, and a `performance` object containing `summary`, `files`, `functions`, `metrics`, and analysis limitations. Background requests return HTTP 202 and use the same session-owned job polling and report endpoints.
- Add `engines=["semgrep","gitleaks","trivy"]` and `background=true` to the ZIP form. HTTP 202 returns `scan_id` and a status path. Poll `GET /scan-jobs/{scan_id}` until `completed` or `failed`; completed jobs include their result.
- `POST /scan-sbom` accepts a CycloneDX JSON `file`, optional `dependency_scan`, and `background` flag.
- `POST /scan-zap` accepts JSON with `url`, `mode: "passive"`, authorization confirmation, optional excluded paths, and `background: true`. Active mode is rejected by this integration.
- `GET /scan-jobs/{scan_id}/sbom` downloads the completed source/SBOM inventory.
- `GET /scan-jobs/{scan_id}/review` loads the checklist; `PUT` accepts `items` containing `id`, `status`, and `notes`. Statuses are `pending`, `passed`, `failed`, or `not_applicable`.
- `GET /scan-jobs/{scan_id}/triage` returns triage decisions by finding fingerprint. `PUT` accepts `{ "fingerprint": "...", "status": "false_positive", "note": "..." }`; statuses are `open`, `confirmed`, `false_positive`, `accepted`, and `fixed`. The response contains the decisions and the recomputed `analytics`.
- `GET /scan-jobs/{scan_id}/export/sarif` and `GET /scan-jobs/{scan_id}/export/sonarqube` download SARIF 2.1.0 or SonarQube generic issue JSON.

Completed results contain `quality` (metrics, per-file and per-function complexity), `quality_issues`, `analytics` (ratings, quality gate, technical debt, risk matrix, Fortify/ZAP/Burp summaries, compliance, remediation plan), and `knowledge_base` (remediation guidance keyed by each finding's `remediation_key`). Every finding carries `issue_type`, `sonar_severity`, `fortify`, `zap`, `burp`, `cwe_top25_rank`, and `effort_minutes`.

Job identifiers and input hashes support reproducibility. Keep the same browser session when viewing jobs and generating reports. The localhost service is not a multi-user production deployment; add authentication and a durable isolated worker deployment before exposing it to other users.

Jobs and reports are scoped to the browser's signed session. The local SQLite store lives in `.security_state/`; accepted source files are not retained there, but redacted result excerpts and manual review notes are. Completed/failed records expire after 24 hours and the store retains at most 50 completed records, purged during subsequent requests. Two workers share a four-job queue; full queues return HTTP 429. A server restart marks unfinished jobs failed so they can be submitted again.

- `DELETE /scan-jobs/{scan_id}` deletes a finished owned scan and its registered reports.
- `GET /scan-jobs/{scan_id}/compare/{baseline_id}` compares owned completed scans using finding fingerprints.

Session ownership is access separation for this localhost tool, not account authentication for a public deployment. Keep `.security_state/` and `.tools/` private; the latter holds the ZAP API key and scanner distributions.

### Generate and download a report

For stored jobs, `POST /generate-report` accepts `{ "scan_id": "...", "format": "html" }` (or `json` or `pdf`) and generates the report from the server's scan record and current manual review. The legacy caller-supplied result format remains available for compatibility. The response contains `filename`, `filepath`, and `download_url`; use that URL to download the saved artifact. Reports retain engine status, scan identifier, input hash, source/dependency evidence, network diagnostics when supplied, scope limitations, and reviewer notes.

The HTML report contains a table of contents, the executive summary (quality gate, A–E ratings, technical debt), risk analysis (risk matrix, Fortify priorities and kingdoms, ZAP and Burp summaries), the remediation plan, a grouped alert summary, CWE Top 25 exposure, code quality and time-complexity tables, finding details with classification and remediation steps, all code quality issues (the first 1,000 in HTML; JSON has all), and a remediation guidance library with code examples. Ratings and analytics are always computed by the server from the findings; values supplied by a caller are not rendered.

The HTML report escapes source code, filenames, target strings, and evidence. Code excerpts are displayed as text, including uploaded HTML or XSS payloads. JSON preserves original finding values for automation.

#### Partial reports and PDF

The PDF report is the HTML report rendered with [ReportLab](https://www.reportlab.com/): the same sections, bookmarks for each section and finding, page numbers, and links only to places inside the report and to http(s) references. It uses the standard PDF fonts, so characters outside Windows-1252 (for example CJK text in code) appear as `?`; the HTML and JSON reports keep them.

Any format can be limited to chosen sections and severities, so a report for management or for one team can leave out what is not relevant to it:

```json
{ "scan_id": "...", "format": "pdf", "sections": ["summary", "remediation", "findings"], "min_severity": "MEDIUM" }
```

| Section | Contents |
| --- | --- |
| `summary` | Executive summary (quality gate, ratings, technical debt) and risk analysis |
| `remediation` | Remediation plan |
| `alerts` | Alert summary grouped by rule |
| `findings` | Finding details with code, classification and fix steps |
| `quality` | Code quality, performance and time complexity, and the quality issue list |
| `dependencies` | Dependency security assessment |
| `compliance` | OWASP Top 10 coverage and CWE Top 25 exposure |
| `scope` | Scan scope, engines, inventory, warnings and limitations |
| `guidance` | Remediation guidance library |

`min_severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFO`) lists only findings and quality issues at that severity or above; `MEDIUM` hides the minor (LOW and INFO) issues. The alert summary and remediation plan follow the same filter. Severity counts, ratings, the quality gate and the risk analysis always describe the whole scan, and a partial report starts with a notice that says what was left out. In the web interface these choices are under **Report contents** above the results. Omit both fields for the complete report.

The existing `POST /scan` and `POST /test-auth` endpoints accept JSON for website and authentication testing respectively.

## CI / command-line scanning

Use the CLI for repeatable checks without submitting a web request:

```powershell
.\.venv\Scripts\python.exe scripts/security_scan.py --path . --output reports/ci --engines semgrep,gitleaks,trivy --fail-on HIGH --require-engines
```

Add `--online` to enable OSV metadata queries. Required-engine failures and severity gates make incomplete assessments visible to CI. Review the CLI help for current options. The command analyzes input files; it does not install or build the project being assessed. Use supported lockfiles, preserve artifacts, and repeat checks after dependency or rule/feed updates.

Add `--quality-gate` to fail when the quality gate fails, `--sarif results.sarif` and `--sonarqube sonar-issues.json` to write interchange files, and `--no-quality` to skip the quality engine.

```powershell
.\.venv\Scripts\python.exe scripts/security_scan.py --path . --output reports/ci --quality-gate --sarif reports/ci/results.sarif --sonarqube reports/ci/sonar-issues.json
```

CLI exit codes are `0` for a passed severity gate, `1` for findings at or above the threshold, `2` for invalid input or an incomplete required engine, and `3` when `--quality-gate` is set and the quality gate fails. The severity threshold is checked first, so a scan that fails both returns `1`; use `--fail-on NONE --quality-gate` to gate on quality alone. `--baseline previous-report.json` adds new/resolved/unchanged fingerprint counts. `--exclude 'tests/**'` (directory input, repeatable) leaves matching paths out and lists them in the report limitations. The included GitHub Actions workflow runs built-in checks and a pinned Semgrep version on the application code (excluding `tests/**`), requires Semgrep completion, and uploads reports even when the gate fails; it does not claim to run the optional native tools it has not installed.

To verify installed tools with synthetic source and a local HTTP fixture, run `python scripts/smoke_security_tools.py` after `start_zap.bat`. This does not contact a third-party application or validate a real credential.

## Project layout

```text
app.py                       Flask routes and orchestration
config.py                    Scanner configuration and limits
modules/source_scanner.py    Static source rules and OWASP coverage
modules/language_rules.py    Per-language security rule packs (30 languages, configuration, IaC)
modules/appsec_checks.py     Uploads, archives, CSP, sessions, timing, IV/key, IDOR, CI workflow and container checks
modules/lexer.py             Comment- and string-aware masking that keeps line numbers
modules/performance_scanner.py  Offline performance metrics and heuristic findings
modules/quality_analyzer.py  Bugs, code smells, performance issues, duplication, metrics
modules/complexity.py        Big-O time-complexity estimation, cyclomatic and cognitive complexity
modules/taxonomy.py          SonarQube / Fortify / OWASP ZAP / Burp Suite / CWE Top 25 classification
modules/remediation.py       Remediation knowledge base with compliant and non-compliant examples
modules/analytics.py         Ratings, technical debt, quality gate, risk matrix, remediation plan
modules/professional.py      Applies classification, guidance, analytics, and triage to results
modules/exports.py           SARIF 2.1.0 and SonarQube generic issue exports
modules/dependency_inventory.py  Offline manifest and lockfile package inventory
modules/dependency_scanner.py    Optional OSV known-advisory lookup and finding mapping
modules/dependency_health.py     Deprecated, end-of-life and (online) outdated packages, runtimes and images
modules/tool_scanners.py      Semgrep / Gitleaks / Trivy adapters and redaction
modules/zap_scanner.py        Scoped passive ZAP service integration
modules/sbom.py               CycloneDX inventory import/export
modules/scan_pipeline.py      Combined assessment, deduplication, and secret redaction
modules/scan_store.py         Session-owned jobs, immutable snapshots, review, and retention
modules/codebase_archive.py  Bounded in-memory ZIP reading and inventory
modules/report_generator.py  HTML/JSON output and safe report storage
modules/performance_report.py  Separate escaped HTML and structured JSON performance reports
modules/scanner_core.py      Website crawling and form requests
modules/sql_injection.py     Website SQL injection checks
modules/xss_scanner.py       Website XSS and header checks
modules/csrf_scanner.py      Website CSRF indicators
modules/auth_tester.py       Website authentication checks
modules/recon.py             DNS and socket reconnaissance
templates/index.html         Codebase and website workflows
templates/performance.html   Separate codebase performance workflow
static/js/performance.js     Performance upload, polling, metrics, filters, and reports
static/css/performance.css   Performance page layout and responsive styles
static/                     Browser JavaScript and styles
tests/                      Offline regression tests
reports/                    Generated reports (created when needed)
RUNNING.md                  Startup, configuration, scan workflows, and troubleshooting
TECHNICAL_GUIDE.md          Architecture, detection algorithms, evidence, and limits
SECURITY_ROADMAP.md          Implemented layers, limits, and remaining work
```

## Validation

Run the offline regression suite from this project folder:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node tests/test_frontend.js
node tests/test_performance_frontend.js
node tests/test_network_frontend.js
```

The frontend regression scripts require Node.js 18 or later and use its built-in test facilities; no npm packages are required.

The original `test_scanner.py` script is for interactive/live website testing; it is separate from the offline regression suite.

## License

MIT. See [LICENSE](LICENSE). This tool supports security review and authorized testing; its findings need validation and it does not replace a full application security assessment.
