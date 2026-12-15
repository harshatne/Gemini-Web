# Web Application Vulnerability Scanner: Technical Guide

Implementation reference: 13 December 2026. This document describes the code in
this repository, including its current limitations. Use [RUNNING.md](RUNNING.md)
to install and operate the application and [SECURITY_ROADMAP.md](SECURITY_ROADMAP.md)
to distinguish implemented features from planned improvements.

## What the application does

The application is a Python/Flask service with an HTML, CSS, and JavaScript
interface. It gathers security evidence from uploaded source, declared package
versions, and authorized running websites. It presents potential weaknesses,
their locations, severity, supporting evidence, and suggested remediation.
The separate Performance page also analyzes source structure and potential
performance hotspots without running the uploaded application.

The workflows use different methods:

| Workflow | Input | How it finds issues | Evidence location |
| --- | --- | --- | --- |
| Codebase | ZIP of source, templates, and configuration | Python syntax analysis, selected language patterns, and optional local tools | Original relative file path and 1-based line number |
| Single file | One supported source, template, configuration, or dependency file | The same source pipeline, restricted to the supplied file | Uploaded filename and 1-based line number |
| Performance | ZIP of source | Static size/structure metrics, Python AST checks, and limited lexical heuristics | File/function metrics and source-line performance findings |
| Dependencies | Supported manifests/lockfiles within source | Local package inventory and optional OSV known-advisory matching | Dependency declaration or lock entry |
| SBOM | CycloneDX JSON | Package identity/version assessment and optional OSV lookup | Imported inventory location; no application call site |
| Website | Authorized HTTP/HTTPS URL | HTTP payload requests, response inspection, and HTML form/header checks | Requested URL, payload, and response evidence |
| ZAP | One authorized URL and a local ZAP daemon | Passive analysis of a single request through ZAP | HTTP alert URL and rule identity |
| Manual review | Reviewer decisions and notes | Human assessment of architecture, ownership, business rules, and operations | Stored checklist evidence |

The built-in algorithms are deterministic rules and heuristics; they do not use
a trained machine-learning model. A finding can identify a risky pattern
without proving exploitability. An empty result does not establish security.

## Architecture and code responsibilities

| Component | Responsibility |
| --- | --- |
| [app.py](app.py) | Flask routes, input validation, session ownership, job dispatch, and report access |
| [config.py](config.py) | Default limits, HTTP payload lists, tool paths, and environment settings |
| [templates/index.html](templates/index.html), [static/js/script.js](static/js/script.js) | Input forms, background-job polling, evidence display, and exports |
| [modules/codebase_archive.py](modules/codebase_archive.py) | ZIP validation, decoding, exclusions, and file inventory |
| [modules/source_file.py](modules/source_file.py) | Bounded single-file validation, decoding, and inventory |
| [modules/source_scanner.py](modules/source_scanner.py) | Built-in source rules and OWASP Top 10:2025 coverage |
| [modules/language_rules.py](modules/language_rules.py), [modules/lexer.py](modules/lexer.py) | Per-language rule packs and comment/string masking that keeps offsets and line numbers |
| [modules/appsec_checks.py](modules/appsec_checks.py) | Application-security checks that need more than one pattern: uploads, archives, CSP, cross-origin messaging, timing, IVs and keys, sessions, object lookups, CI workflows, containers, and project-wide middleware |
| [modules/performance_scanner.py](modules/performance_scanner.py) | Offline source metrics, complexity estimates, duplication, and potential performance hotspots |
| [templates/performance.html](templates/performance.html), [static/js/performance.js](static/js/performance.js), [static/css/performance.css](static/css/performance.css) | Separate performance upload, progress, metric coverage, evidence filters, and reports |
| [modules/quality_analyzer.py](modules/quality_analyzer.py), [modules/complexity.py](modules/complexity.py) | Code quality, performance, duplication, complexity metrics, and Big-O estimation |
| [modules/taxonomy.py](modules/taxonomy.py), [modules/remediation.py](modules/remediation.py) | SonarQube, Fortify, ZAP, Burp, and CWE Top 25 classification; remediation knowledge base |
| [modules/analytics.py](modules/analytics.py), [modules/professional.py](modules/professional.py) | Ratings, technical debt, quality gate, risk views, remediation plan, and triage application |
| [modules/exports.py](modules/exports.py) | SARIF 2.1.0 and SonarQube generic issue exports |
| [modules/dependency_inventory.py](modules/dependency_inventory.py) | Offline manifest/lockfile parsing and version classification |
| [modules/dependency_scanner.py](modules/dependency_scanner.py) | Bounded OSV lookup, advisory interpretation, and dependency findings |
| [modules/dependency_health.py](modules/dependency_health.py) | Deprecated packages, end-of-life frameworks, runtimes and images, and the optional latest-version registry lookup |
| [modules/tool_scanners.py](modules/tool_scanners.py) | Semgrep, Gitleaks, and Trivy subprocess adapters and secret redaction |
| [modules/sbom.py](modules/sbom.py) | CycloneDX package import/export |
| [modules/scan_pipeline.py](modules/scan_pipeline.py) | Source/SBOM orchestration, normalization, deduplication, and fingerprints |
| [modules/scan_store.py](modules/scan_store.py) | SQLite results, bounded background jobs, reviewer notes, and retention |
| [modules/scanner_core.py](modules/scanner_core.py) | Website requests, crawling, form extraction, and form submission |
| [modules/sql_injection.py](modules/sql_injection.py), [modules/xss_scanner.py](modules/xss_scanner.py), [modules/csrf_scanner.py](modules/csrf_scanner.py) | Built-in HTTP vulnerability indicators |
| [modules/auth_tester.py](modules/auth_tester.py), [modules/recon.py](modules/recon.py) | Credential/cookie checks and DNS/socket reconnaissance |
| [modules/zap_scanner.py](modules/zap_scanner.py) | Scoped single-URL passive ZAP integration |
| [modules/report_generator.py](modules/report_generator.py) | HTML/JSON/PDF report rendering, section and severity filters, and file output |
| [modules/pdf_report.py](modules/pdf_report.py) | Converts the generated HTML report to PDF with ReportLab, re-escaping all text |
| [modules/sensitive_data.py](modules/sensitive_data.py) | Detectors for URL credentials, JWTs, hardcoded IP addresses and payment card numbers |
| [modules/performance_report.py](modules/performance_report.py) | Separate escaped HTML and structured JSON performance reports |
| [scripts/security_scan.py](scripts/security_scan.py) | Command-line access to the source/SBOM pipeline and CI gates |

Flask binds to `127.0.0.1:5000` with debug disabled. The application is a local
assessment tool: session ownership separates local jobs, but there is no
account-based authentication or production tenant model.

## Codebase scan: from upload to finding

```mermaid
flowchart TD
    A[Browser uploads ZIP or one source file] --> B[Flask validates request and input]
    B --> C[Accepted text files and inventory]
    D[CLI directory, ZIP, or single-file input] --> C
    C --> E[Built-in source rules]
    E --> F[Dependency inventory and optional OSV lookup]
    F --> G[Selected Semgrep, Gitleaks, and Trivy checks]
    G --> H[Normalize, merge, fingerprint, and redact results]
    H --> I[Web job snapshot or CLI artifacts]
    I --> J[Evidence review and HTML, JSON, or SBOM export]
```

1. The browser sends `POST /scan-codebase` with a multipart `file`, the selected
   `engines`, an optional `dependency_scan` flag, and `background=true`.
2. `read_codebase_zip()` validates paths, archive structure, compression, and
   resource limits before supplying accepted text files. It does not extract
   the uploaded project directly into the application directory.
3. Flask computes an input hash and creates a session-owned job. Background
   requests receive HTTP 202 with `scan_id` and `status_url`.
4. `scan_source()` runs the built-in rules, dependency inventory/advisory step,
   and selected external engines in sequence. Progress values identify stages,
   rather than measuring the exact percentage of computational work remaining.
5. `finalize_result()` combines findings, updates category counts, deduplicates
   related evidence, applies secret redaction, and adds a CycloneDX inventory.
6. The store saves the result snapshot. The browser polls the job endpoint and
   renders its evidence, engine status, warnings, and coverage.
7. Report generation uses the stored result and current manual review when a
   `scan_id` is provided. A completed job can contain unavailable or partial
   engines; job completion does not mean every requested check succeeded.

The synchronous source API uses the same analysis pipeline. The CLI accepts
directories, ZIPs, individual source files, and SBOM files and writes artifacts directly; it does not
need Flask or the web job store.

### Scan one file

Select **Single file** in the interface, choose one supported file, optionally
select additional local engines or online dependency lookup, and click
**Analyze file**. No ZIP or running website is needed. Results include the
detected language, filename, 1-based line number, flagged source and surrounding
lines, severity, confidence, rule, CWE, and recommendation when available.
HTML/JSON reports, background jobs, manual review, and inventory exports use
the same workflow as a codebase scan.

`POST /scan-file` accepts exactly one multipart upload named `file`, with the
same `engines`, `dependency_scan`, and `background` flags as `/scan-codebase`.
The response retains `scan_type: "source"` and adds `input_type: "single_file"`;
the summary contains one scanned file and its language. For example:

```powershell
curl.exe -F "file=@Example.java" http://127.0.0.1:5000/scan-file
curl.exe -F "file=@app.ts" -F "background=true" -F 'engines=["semgrep","gitleaks"]' http://127.0.0.1:5000/scan-file
```

The file is read in memory with the configured **2 MiB** per-file default.
Empty files, binary/unreadable content, unsupported file types, multiple
uploads, and filenames containing directory paths are rejected with HTTP 400.
UTF-8, BOM-marked UTF-16/UTF-32, and Python-declared encodings use the same
decoder as ZIP inputs. The original basename is retained, including `.env`.
The scanner does not execute, import, compile, or install the uploaded file.

A single-file result covers only that file. Imports, other project files,
cross-file flows, and absent lockfiles are not supplied automatically. A
standalone dependency manifest can be inventoried when its format is supported;
an ordinary Java/Python/C++/TypeScript source file does not reveal a complete
dependency inventory. Use a codebase ZIP for project context. Engine status,
warnings, and applicable-rule coverage still need review.

### Supported language files and analysis depth

These inputs are accepted for both single-file and codebase scans. Acceptance
does not imply a full parser, compiler, framework analysis, or comprehensive
vulnerability detection for every language.

| Language / input | Accepted extensions or filenames | Built-in analysis |
| --- | --- | --- |
| Python | `.py`, `.pyw` | AST analysis with selected import aliases and local assignment tracking |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` | Selected lexical patterns for dangerous calls, configuration, and secrets |
| TypeScript | `.ts`, `.tsx` | Selected lexical patterns; no TypeScript type checking |
| Java | `.java` | Selected lexical patterns, including dynamic SQL/shell calls, weak crypto, and deserialization indicators |
| C | `.c`, `.h` | Targeted buffer API, format-string, and dynamic shell-call patterns plus applicable common rules |
| C++ | `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx` | The C/C++ lexical checks; no compilation, pointer analysis, or memory-safety proof |
| Kotlin | `.kt`, `.kts` | Selected common lexical patterns |
| C# | `.cs` | Selected common lexical patterns |
| PHP | `.php`, `.phtml` | Selected common lexical patterns |
| Ruby | `.rb` | Selected common lexical patterns |
| Go | `.go` | Selected common lexical patterns |
| Scala | `.scala` | Selected common lexical patterns |
| HTML / templates | `.html`, `.htm`, `.jinja`, `.jinja2`, `.j2`, `.ejs`, `.hbs`, `.erb`, `.vue`, `.svelte`, `.jsp`, `.asp`, `.aspx`, `.cshtml` | Selected unsafe-output markers; Vue/Svelte also receive common source patterns |
| Configuration | `.yaml`, `.yml`, `.json`, `.toml`, `.ini`, `.cfg`, `.conf`, `.xml`, `.properties`, `.env`; `.env.*` | Selected insecure-setting and embedded-secret patterns |
| Infrastructure / build | `.tf`, `.dockerfile`, `.gradle`; `Dockerfile`, `Containerfile`, `.npmrc`, `.yarnrc` | Limited filename-specific rules; broader configuration checks depend on selected external tools |
| Shell | `.sh`, `.bash` | Downloaded-script-to-shell patterns |
| SQL | `.sql` | Accepted as text for selected external tools; no dedicated built-in SQL vulnerability rules |
| Dependency inputs | Recognized requirements `.txt` / `.in` names, `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `yarn.lock`, `composer.lock`, `Cargo.lock`, `Gemfile`, `Gemfile.lock`, `go.mod`, `go.sum`, `packages.config`, and `packages.lock.json` | Inventory/pinning checks only where implemented; see the dependency-support table below |

Arbitrary `.txt`, `.in`, or `.lock` names are not accepted just because they
use one of those extensions. Minified JavaScript (`.min.js`), source maps,
binaries, and unsupported extensions are excluded. Syntax validity is checked
by the Python AST; the non-Python pattern engine does not validate compilation
or language syntax. A rule that finds no match is not a language security pass.

C/C++ buffer API and uncontrolled-format findings retain `UNMAPPED` when no
defensible OWASP Top 10:2025 category is configured. They still appear in
findings, severity totals, and reports. The ten-category coverage table does
not hide or force a category for these additional weakness types.

### Input handling and limits

| Boundary | Current default behavior |
| --- | --- |
| HTTP request | Maximum 16 MiB, including multipart overhead |
| ZIP structure | Maximum 1,000 files to assess and 50 MiB declared expanded contents, not counting folder entries or files inside skipped folders (never decompressed); maximum 20,000 entries of any kind, all path-validated |
| Accepted source file | Maximum 2 MiB |
| Single-file upload | Exactly one supported, nonempty readable text file; reject invalid content instead of skipping it |
| Compression | Stored/uncompressed or DEFLATE only |
| Unsafe entries | Reject absolute/traversal paths, ambiguous case-insensitive duplicate paths, links/special files, encryption, and malformed archives |
| Excluded input | Skip dependency/vendor/generated/version-control directories, unsupported types, and unreadable/binary files; do not recursively unpack nested archives |
| Empty assessment | Reject an archive with no supported readable files |
| Findings | Retain at most 2,000 combined findings and warn about omissions |
| Source display | Cap each code/context line at 1,000 characters with truncation markers/flags |

Readable source includes Python, selected JavaScript/TypeScript, C/C++, PHP, Java/Kotlin,
C#, Ruby, Go, Scala, HTML/templates, common configuration formats, and recognized
manifest names. File acceptance is separate from language-rule coverage and
dependency-parser support. Inspect skipped-file and parser warnings.

## Static performance analysis

`GET /performance` serves a separate workflow. `POST /scan-performance` accepts
a multipart ZIP in `file` and an optional `background=true` flag. The route uses
the same bounded archive reader as security scans, computes an input digest,
and dispatches a session-owned performance job. A background submission returns
HTTP 202 with `scan_id` and `status_url`; the browser polls the existing job
endpoint. No uploaded code, build hook, or package installation is executed,
and the analysis does not make advisory or external-engine requests.
The archive reader's `include_stylesheets=True` option additionally accepts
unminified CSS for this workflow. Minified CSS remains excluded; default
security source acceptance is unchanged.

`PerformanceScanner.scan_files()` receives the accepted path-to-text mapping.
Results keep performance `findings` separate from security `vulnerabilities`.
The `performance` object contains aggregate `summary`, per-file `files`,
per-function `functions`, metric coverage in `metrics`, and limitations. Each
metric identifies whether it was measured from source, estimated, or not
measured. Findings retain rule, category, severity, confidence, impact, relative
path, 1-based source line, code evidence, and a recommendation. HTML and JSON
exports use the stored result through the existing report endpoint.

| Analysis | Interpretation and limits |
| --- | --- |
| File bytes and line composition | Counts decoded, newline-normalized UTF-8 source bytes, including inventory-only configuration/manifests. Python tokenization identifies code/comment lines when available; other languages use lexical estimates. Mixed code/comment lines count as code, and Python docstrings remain code. This is not a production bundle or compressed transfer measurement. |
| Python function structure | AST-based function locations, cyclomatic complexity, and loop depth describe source structure. Cyclomatic complexity counts decision paths, not elapsed execution time. |
| Loop-shape estimates | Nesting signals identify code worth reviewing. Loop bounds, early exits, iterator behavior, called algorithms, and input relationships prevent these signals from proving exact Big O complexity. |
| Duplication | Qualifying six-line normalized code blocks can suggest maintenance overhead; repeated text alone does not prove unnecessary runtime work. |
| Possible unused/unreachable code | Selected unused imports/local assignments and unreachable-statement patterns need validation against public APIs, dynamic use, reflection, and framework behavior. This is not whole-program reachability analysis. |
| Potential runtime hotspots | Selected call/loop and other patterns suggest profiling targets. Actual cost and whether code runs on a critical path are unknown. |
| Non-Python analysis | Limited lexical checks and size metrics; accepted files do not receive the same semantic coverage as Python AST analysis. Parsing and coverage limitations remain visible. |

AST parsing is attempted only for Python files no larger than 512 KiB in
decoded UTF-8. AST trees above 150,000 nodes and parse failures fall back to
lexical inventory with warnings. Structural function assessment stops at 1,000
functions across the scan; findings stop at 2,000. Warnings identify omitted
assessment. Missing AST/function metrics are `null` and `not_measured`, rather
than a measured zero. A known zero loop depth means an assessed Python scope
contained no identified loop.

Duplicate detection hashes windows of six nonblank code lines after whitespace
normalization, preserving the original literal values. A window needs at least
100 masked code characters and four distinct masked lines to qualify. It
reports repeated non-overlapping blocks beyond the first occurrence and counts
those repeated lines. Indexing stops after 100,000 candidate windows or 40,000
indexed blocks, with an explicit partial-coverage warning. Comments, renamed
copies, and similar algorithms are not comprehensive duplication coverage.

Comments are primarily a size and maintenance concern. Shipped browser comments
can increase transfer or parsing work; comments generally do not slow an
already-running program. The scan does not equate comment volume with measured
runtime degradation.

Static input cannot supply CPU utilization/time, peak memory, latency
percentiles, throughput, database query counts, cache hit rates, Core Web
Vitals, or final compressed bundle size. These remain explicitly unmeasured.
Measure them with representative workloads, runtime profilers, browser tools,
and production build artifacts. Review findings, profile the relevant path,
make a change, and compare measurements under the same workload. The scanner
does not claim complete metric coverage, a runtime speed score, or proven
algorithmic complexity.

The common ZIP limits still apply: 16 MiB request, 50 MiB expanded contents,
1,000 files to assess, and 2 MiB per accepted file. Generated, vendored, binary, and
unsupported files are excluded by the common reader. Performance analysis has
bounded result/work limits; inspect warnings before treating its file/function
totals as complete. Performance reports contain source excerpts and need the
same access and retention care as other scan artifacts.

## How source vulnerabilities are detected

### Python syntax analysis

`SourceScanner` parses Python with the standard library's `ast.parse()`. The
resulting abstract syntax tree describes assignments, calls, arguments,
decorators, and exception handlers without running the program.

The scanner resolves selected import aliases and tracks simple local
assignments. For example, it can connect a locally assigned interpolated query
to a later `execute(query)` call. Assignment tracking respects function/class
scope and parameter shadowing. It recognizes selected request values and
dangerous API arguments, such as `shell=True` or `verify=False`.

This is limited local analysis. It does not follow arbitrary values across
files, model every sanitizer, resolve framework middleware, or prove that an
attacker can reach a sink. Python parsing failures produce warnings.

### Other languages, templates, and configuration

Selected lexical patterns detect dangerous constructs in non-Python files.
Comment handling preserves line positions and avoids some quoted examples.
Template checks look for explicit escaping bypasses and unsafe output patterns.
These checks do not implement complete parsers or data-flow analysis for every
accepted language.

Representative implemented rules are:

| Rule ID | Example signal | Interpretation |
| --- | --- | --- |
| `sql-interpolation` | An interpolated query passed to `cursor.execute()` | Dynamic SQL needs review for untrusted values and identifier handling |
| `shell-execution` | `subprocess.run(command, shell=True)` | Shell interpretation can expose command injection |
| `dynamic-evaluation` | Dynamic input passed to `eval()`/`exec()` | Untrusted values may become executable code |
| `unsafe-html` | `element.innerHTML = req.query.html` or `{{ name \| safe }}` | Output bypasses escaping; exploitability depends on context and sanitization |
| `request-file-path` | `open(request.args["path"])` | Request data reaches a file sink; separate confinement may exist |
| `request-outbound-url` | `requests.get(request.args["url"])` | Review outbound destination allowlisting and redirects |
| `csrf-disabled` | `WTF_CSRF_ENABLED = False` or a recognized exemption | Explicit protection bypass; endpoint authentication model still matters |
| `debug-enabled` | `DEBUG = True` | Review whether the setting reaches production |
| `tls-verification-disabled` | `requests.get(url, verify=False)` | Explicit TLS certificate verification bypass |
| `hardcoded-secret` | A recognized credential variable assigned a literal | May be a real secret or an example; confirm exposure. Not listed for `.env`, `.env.*` or `*.env` files (see below) |
| `credentials-in-url` | `"postgresql://app:S3cret@db.corp.io/app"` in code or `DATABASE_URL: postgres://...` in configuration | HIGH. The evidence masks the password. Substitutions (`${DB_PASSWORD}`, `{pw}`, `%s`), placeholder passwords and reserved example hosts are ignored; `localhost` and compose service hosts (`db`, `redis`, ...) are reported at LOW confidence |
| `hardcoded-jwt` | A signed JWT (`eyJ...`) anywhere in a file | HIGH, MEDIUM confidence. The header must decode with an algorithm; `alg: none` and the jwt.io sample token are ignored. The evidence lists claim names only |
| `hardcoded-ip-address` | `HOST = "10.20.30.40"` or `"http://172.16.4.2:8080/api"` | LOW review hotspot (SonarQube S1313). Only a string that is an address or a URL to one counts; loopback, `0.0.0.0`, broadcast, multicast, RFC 5737 documentation addresses, netmasks, CIDR ranges and version strings are ignored |
| `hardcoded-credit-card` | `CARD = "<16-digit card number>"` in a code string | MEDIUM. Requires an issuer prefix, a valid Luhn check digit and either normal 4-digit grouping or card wording on the line; published processor test cards are ignored. The evidence shows only the first six and last four digits |
| `hardcoded-email` | `ADMIN = "jane@company.io"` inside a code string | LOW review hotspot. Comments, configuration and `.env` files, URL credentials (`user:pw@host`), Git remotes, `icon@2x.png`, `pkg@1.2.3` and reserved/placeholder domains (`example.com`, `.example`, `.test`, `test.com`) are ignored |
| `weak-hash` | Security-relevant MD5/SHA-1 use | Review the cryptographic purpose; recognized non-security variants are excluded |
| `jwt-verification-disabled` | `jwt.decode(token, options={"verify_signature": False})` | Explicit token-verification bypass |
| `unsafe-deserialization` | `pickle.loads(data)` | Object deserialization requires a trusted input boundary |
| `unsafe-yaml` | `yaml.load(data)` without a recognized safe loader | Review loader selection; safe variants have separate handling |
| `dependency-unpinned` | Requirements entry without an exact version | Reproducibility warning, distinct from a vulnerability advisory |
| `ci-action-unpinned` | `uses: owner/action@main` | Mutable third-party action reference |
| `swallowed-exception` / `fail-open` | Discarded exception or error handler returning success | Review failure behavior and access decisions |

#### Authentication, tokens, backdoors, LLMs and network exposure

| Rule ID | Example signal | Interpretation |
| --- | --- | --- |
| `token-in-web-storage` | `localStorage.setItem('access_token', t)`, `document.cookie = "jwt=" + t`, `SharedPreferences` or `UserDefaults` holding a token | MEDIUM. Any script in the page (one XSS) can read it. Names such as `theme` or `tokenExpiry` are ignored |
| `refresh-token-exposed` | A refresh token in web storage or in a cookie without HttpOnly | HIGH. A stolen refresh token keeps minting access tokens after logout. Supersedes `token-in-web-storage` on the same line |
| `auth-cookie-unprotected` | `res.cookie('session_id', id)`, `setcookie("auth_token", $t)`, `new Cookie("JSESSIONID", id)`, `set_cookie("auth", t)` without HttpOnly/Secure | MEDIUM. Only cookies whose names identify a session or token |
| `cors-origin-reflection` | `Access-Control-Allow-Origin` set from the request `Origin`, `cors({ origin: true, credentials: true })`, Flask-CORS `supports_credentials=True` without origins, Django `CORS_ALLOW_ALL_ORIGINS` with credentials | HIGH. Any site can read authenticated responses. Supersedes `permissive-cors` |
| `hardcoded-auth-header` | `Authorization: Bearer <16+ character literal>` or a Basic header with a real (non-placeholder) credential | HIGH. The evidence and code context are redacted |
| `hardcoded-credential-check` | `if password == "Sup3rS3cret!"`, `password.equals("...")` | HIGH, a backdoor-like login. Placeholders, low-entropy values, `assert` statements and test files are ignored; the value is redacted |
| `token-in-url` | `?api_key=' + key`, `f"...?token={tok}"` | MEDIUM hotspot. URLs reach logs, history and the Referer header |
| `jwt-no-expiry` | `jwt.sign(payload, key)` without `expiresIn`, `jwt.encode()` without `exp`, `Jwts.builder()` without an expiration | MEDIUM, LOW confidence |
| `password-fast-hash` / `weak-password-hash-cost` | `sha256(password)`; bcrypt cost below 10; PBKDF2 below 100,000 iterations | HIGH / MEDIUM. Supersedes `weak-hash` on the same line |
| `backdoor-reverse-shell` | `nc -e /bin/sh`, `bash -i` redirected to `/dev/tcp`, `socat exec:sh`, `mkfifo` pipes, Python `os.dup2(sock.fileno(), 0)` with a shell, Node `net.Socket` piped to a shell | CRITICAL. Plain `/dev/tcp` health checks are not matched |
| `backdoor-web-shell` | Request parameters passed straight to `system`, `exec`, `eval`, `Runtime.exec`, `Process.Start` or `child_process.exec` | CRITICAL. Supersedes the generic injection rules on the same line |
| `obfuscated-code-execution` | `base64 -d \| bash`, `eval(atob(...))`, `exec(base64.b64decode(...))`, PowerShell `-EncodedCommand` | CRITICAL, MEDIUM confidence |
| `debug-backdoor-parameter` / `hidden-command-endpoint` | `if (req.query.debug)`, `request.args.get('admin')`; routes such as `/api/shell`, `/debug/exec`, Go `net/http/pprof` | MEDIUM hotspots (CWE-912) |
| `llm-prompt-injection` | Request data inside a `system` role message or `system=` prompt | MEDIUM hotspot. User text in the system prompt lets users rewrite the rules (jailbreak) |
| `llm-output-execution` | Model output (`choices[0].message.content`, `.content[0].text`) reaching `eval`/`exec`, a shell, SQL or `innerHTML` | HIGH (CWE-1426) |
| `exposed-service-port` | Compose `ports: - "5432:5432"` or `EXPOSE 22` for databases, caches, brokers, SSH, RDP, Docker and admin consoles | MEDIUM. `127.0.0.1:` mappings and ordinary web ports are ignored |
| `bind-all-interfaces` | `app.run(host="0.0.0.0")`, `listen(3000, '0.0.0.0')`, `bind 0.0.0.0` in configuration | LOW hotspot |
| `remote-debugger-exposed` | `node --inspect=0.0.0.0`, JDWP `address=*:5005`, `debugpy.listen(("0.0.0.0", ...))`, `dlv --listen=:2345` | HIGH. Supersedes `bind-all-interfaces` |

#### Application-security checks

[modules/appsec_checks.py](modules/appsec_checks.py) adds checks that read a call's arguments, a whole file or the whole project rather than one line. Python is checked on the syntax tree; other languages lexically, with comments masked.

| Rule ID | Example signal | Interpretation |
| --- | --- | --- |
| `insecure-file-upload` | `f.save(os.path.join(UPLOADS, f.filename))`, `move_uploaded_file(..., $_FILES['f']['name'])`, `transferTo(new File(dir, getOriginalFilename()))`, `Path.Combine(root, file.FileName)`, multer `cb(null, file.originalname)` | HIGH. The client chooses the stored name. `secure_filename`, `basename`, `FilenameUtils.getName` and generated names are accepted. multer without `limits` is reported at LOW confidence |
| `archive-path-traversal` | `tarfile.extractall()` without `filter=`, a zip member name joined to the destination (`os.path.join(dest, info.filename)`, `new File(dest, entry.getName())`, Go `filepath.Join(dest, f.Name)`) | HIGH (Zip Slip). A `realpath` / `getCanonicalPath` / `is_relative_to` / `startswith` containment check in the file suppresses it. `zipfile.extractall` sanitizes names and is not reported |
| `weak-csp` | `script-src` or `default-src` with `'unsafe-inline'`, `'unsafe-eval'`, `*`, `data:` or `http:` in headers, meta tags, helmet, nginx, or Django `CSP_*` settings | MEDIUM. `'unsafe-inline'` is ignored when a nonce, hash or `'strict-dynamic'` is present, as browsers do |
| `security-headers-missing` | `express()` or `new Koa()` with no helmet or security headers set in any file of the project | LOW, LOW confidence. Headers set by a reverse proxy are not visible in source |
| `reverse-tabnabbing` | `<a href="https://..." target="_blank">` without `rel="noopener"`; `window.open(url, '_blank')` without `noopener` | LOW. Relative, same-site links are ignored |
| `cross-origin-messaging` | `postMessage(data, '*')`; a `message` listener whose handler never reads `event.origin` | MEDIUM. Worker scripts and WebSocket listeners are ignored |
| `timing-unsafe-comparison` | `signature == expected`, `req.headers['x-api-key'] !== process.env.API_KEY`, `computedHmac.equals(providedHmac)` | MEDIUM, LOW confidence. Both sides must name a secret (signature, token, HMAC, API key, digest in a file that uses HMAC); lengths, types and `undefined` checks are ignored |
| `static-iv` | `AES.new(key, AES.MODE_CBC, b'0000...')`, `modes.CBC(bytes(16))`, `new IvParameterSpec(new byte[16])`, `createCipheriv(..., Buffer.alloc(16, 0))`, WebCrypto `iv: new Uint8Array(12)` | HIGH. A literal or zero-filled IV or nonce |
| `hardcoded-crypto-key` | A literal key passed to `createCipheriv`, `createHmac`, `AES.new`, `Fernet`, `SecretKeySpec`, `aes.NewCipher`, `openssl_encrypt`, `jwt.encode`/`jwt.sign` | HIGH. Supersedes `hardcoded-secret`; the key is redacted. Placeholders and environment lookups are ignored |
| `idor-candidate` | `Order.findById(req.params.id)`, `Invoice.query.get_or_404(invoice_id)` where the id is a route parameter, `get_object_or_404(Invoice, pk=pk)`, Rails `Order.find(params[:id])`, Spring `findById(id)` with a path variable | MEDIUM, LOW confidence hotspot. A lookup that also filters by the current user, or a nearby ownership check, suppresses it |
| `session-fixation` | `req.session.userId = user.id`, `$_SESSION['user'] = $u`, `session.setAttribute("user", u)` in a file that never regenerates the session id | MEDIUM, LOW confidence. Clearing the session on logout is ignored |
| `login-rate-limit-missing` | `app.post('/login', ...)`, `@app.route('/login', methods=['POST'])` with no rate limiter, lockout or CAPTCHA anywhere in the project | MEDIUM, LOW confidence hotspot. Limiter middleware registered in any other file counts |
| `user-enumeration` | One function returns both "user not found" and "wrong password" style messages | LOW. Strings must be in the same function; module-level text and log messages are ignored |
| `log-injection` | `logger.info(f"login for {request.args['user']}")`, `log.info("user " + request.getParameter("u"))` | LOW, LOW confidence hotspot |
| `regex-injection` | `new RegExp(req.query.q)`, `re.compile(request.args['p'])`, `Pattern.compile(request.getParameter("q"))` | MEDIUM. `re.escape`, `Pattern.quote` and escape helpers are accepted. Go and Rust use linear-time engines and are not checked |
| `assert-for-security` | `assert user.is_admin` | MEDIUM. Python drops asserts under `-O`. Type and shape asserts are ignored; test files are not checked |
| `host-header-unvalidated` | `ALLOWED_HOSTS = ['*']`, `config.hosts.clear` | MEDIUM |
| `graphql-introspection` / `graphql-query-limits-missing` | `introspection: true`, `graphiql=True`, `spring.graphql.graphiql.enabled=true`; a GraphQL server with no depth or complexity rule anywhere in the project | LOW. The limit check is project-wide and LOW confidence |
| `ci-script-injection` | `${{ github.event.issue.title }}` or `${{ github.head_ref }}` inside a `run:` script | HIGH, HIGH confidence. Values passed through `env:` are safe and ignored |
| `ci-untrusted-checkout` | A `pull_request_target` or `workflow_run` workflow that checks out the pull request head | HIGH |
| `ci-excessive-permissions` | `permissions: write-all` | MEDIUM, HIGH confidence |
| `container-runs-as-root` | The final Dockerfile stage sets no `USER` | MEDIUM. Distroless `:nonroot` and other non-root base images are accepted |
| `container-image-unpinned` | `FROM nginx:latest`, `FROM nginx`, `image: postgres:latest` | LOW, HIGH confidence. Digests, build-stage aliases and registry ports are handled |
| `k8s-resource-limits-missing` | A Deployment, StatefulSet, DaemonSet, Job, CronJob or Pod container without `resources.limits` | LOW |

Python also gets AST checks for `sqlalchemy.text()` with an interpolated query (`sql-interpolation`), HTML responses built from request data (`unsafe-html`), Flask and Django signing keys set to a short or well-known literal or read from the environment with a hardcoded default (`hardcoded-secret`; flag-like defaults such as `'false'` are ignored), and request data in log calls and regular expressions. JavaScript also covers Prisma `$queryRawUnsafe` and `res.send()` of HTML built from `req.*`; templates cover Vue `v-html` and Svelte `{@html}`. Dockerfile variants (`Dockerfile.prod`, `Containerfile`) and private-key files (`id_rsa`, `*.pem`, `*.key`) are read as configuration so their checks run.

Each of these checks reads at most 500 call sites per pattern per file and 1,500 characters of arguments per call, so a hostile upload of unclosed calls cannot stall a scan.

The source lines of `hardcoded-secret`, `secret-token-pattern`, `credentials-in-url`, `hardcoded-jwt`, `hardcoded-auth-header`, `hardcoded-credential-check`, `hardcoded-crypto-key` and `hardcoded-credit-card` findings are redacted from every finding's code and context.

Secrets in environment files (`.env`, `.env.local`, `production.env`) are where secrets belong, so `hardcoded-secret`, `secret-token-pattern`, `credentials-in-url`, `hardcoded-jwt` and other hard-coded-credential findings (CWE-798/259/321, including Gitleaks and Semgrep matches) are not listed for them. The values are still redacted from every finding's code context, and the report limitations state how many were skipped and in which files. Templates committed by design (`.env.example`, `.sample`, `.template`, `.dist`) are still checked, and other configuration findings such as `DEBUG=true` in a `.env` file are still reported. Set `REPORT_ENV_FILE_SECRETS=true` to list them, for example when auditing a repository that should contain no environment files.

Additional rules cover insecure cookie/CORS settings, weak ciphers, disabled
rate limits, mass assignment, sensitive logging, and error disclosure. The
`RULES` dictionary in `source_scanner.py` holds built-in rule severity,
confidence, CWE, category, explanation, and recommendation.

### Worked example: SQL construction

Suppose `project/views/search.py` contains these three lines:

```python
user_id = request.args["id"]
query = f"SELECT * FROM users WHERE id={user_id}"
cursor.execute(query)
```

The scanner recognizes the interpolated SQL assignment and follows `query` to
the execution sink. It reports `sql-interpolation` at **line 3**, with
**HIGH** severity, **MEDIUM** confidence, **CWE-89**, and **A05:2025**. The
finding includes line 2 as construction evidence and surrounding source context.
It has identified risky syntax, rather than demonstrated an exploit.

A parameterized version recognized by the regression fixtures is:

```python
query = "SELECT * FROM users WHERE id = %s"
cursor.execute(query, (user_id,))
```

Use the placeholder syntax supported by the actual database driver. A parameter
tuple does not make an already interpolated query safe; dynamic SQL identifiers
need separate allowlisting.

## Code quality, performance, and time-complexity analysis

[modules/quality_analyzer.py](modules/quality_analyzer.py) runs on every source
scan unless `QUALITY_ANALYSIS_ENABLED` is false. It is reported as the `quality`
engine, appended after the security engines. Its output is stored in
`result['quality']` (metrics, per-file and per-function records) and
`result['quality_issues']`. Quality issues use the same location, context, and
fingerprint fields as security findings. A failure in one file becomes a
warning; the remaining files are still analyzed.

### Metrics

| Measure | How it is computed |
| --- | --- |
| Lines of code (`ncloc`) | Lines containing code after [modules/lexer.py](modules/lexer.py) masks comments and strings |
| Comment density | Comment lines / (code lines + comment lines) |
| Cyclomatic complexity | 1 + decision points (branches, loops, `case`, `catch`, boolean operators) per function |
| Cognitive complexity | SonarSource specification: +1 per break in linear flow, plus the current nesting level for nested structures; boolean-operator sequences count once per sequence |
| Duplicated lines | Normalized code lines in 6-line windows of at least 100 characters, hashed with BLAKE2b. Windows repeated across files or non-overlapping places in one file are duplicates; density = duplicated lines / `ncloc` |

Default thresholds: cognitive 15, cyclomatic 20, nesting 4, function length 100
lines, 7 parameters, file length 1,000 lines. Override them with
`QUALITY_THRESHOLDS`.

### Time-complexity estimation

[modules/complexity.py](modules/complexity.py) gives each function a cost
`O(2^exp · n^degree · log^k n)`. Costs are ordered by exponent, then degree,
then logarithm. A loop multiplies the cost of its body by its own cost, and
consecutive statements take the maximum.

| Construct | Cost |
| --- | --- |
| Loop over a collection, `range(n)`, `while` with a linear step | `n` |
| Loop with a constant bound (`range(10)`, literal list) | `1` |
| Loop whose variable halves or doubles (`i *= 2`, `mid = (lo + hi) // 2`) | `log n` |
| `sorted()`, `.sort()`, `Arrays.sort`, `qsort` | `n log n` |
| Linear operations: `x in list`, `list.index`, `includes`, `indexOf`, `contains`, `list.remove`, string `join` | `n` (hashed `set`/`dict` membership is `1`) |
| Iteration methods with a callback (`forEach`, `map`, `filter`, `each`) | `n` times the callback |
| Inner loop over the current element's own data (`for cell in row`, `row.cells.forEach`) | Not multiplied: the outer loop already pays for it (nested data) |
| Recursion that divides the input (`f(n // 2)` twice plus linear work) | Master theorem, e.g. `n log n` |
| One recursive call on part of the input (binary search, `rest = text[i:]` then `f(rest)`) | Master theorem with one call, e.g. `log n` |
| Self-calls in different `return` statements (`return f(a) if c else f(b)`) | Alternatives: counted as one call |
| Recursion with two or more calls that decrement (`fib(n-1) + fib(n-2)`) | `2^n` |
| The same recursion with `@lru_cache` / `@cache` | `n` × work per call |
| Recursion over child nodes (tree or graph walk with a visited set) | `n`, amortized |
| Recursive calls inside a loop with a shrinking argument (backtracking) | Exponential |
| Call to another function in the same file | That function's cost, composed into the caller |

Python is analyzed from its syntax tree with local type inference (lists versus
sets and dictionaries, module constants, annotations). Brace-delimited
languages (C, C++, C#, Java, JavaScript, TypeScript, Go, Kotlin, Swift, Rust,
PHP, Scala, Dart, Groovy, Objective-C, Perl, R, PowerShell, Solidity) use a
lexical block tree built from masked code, including brace-less `for`/`if`
bodies. Ruby, Lua, Elixir, Visual Basic, and shell use indentation blocks.
Non-Python results have `LOW` confidence: dynamic dispatch, macros, generated
code, and calls into other files are not resolved, and unknown collection sizes
are treated as `n`.

A function estimated at `O(2^n)` or `O(n!)` produces a `perf-exponential-complexity`
issue. `O(n^2)` produces a major `perf-polynomial-complexity` issue, and
`O(n^3)` or worse a critical one. The issue carries `time_complexity` and
`complexity_drivers`, for example ``line 3: for loop over `groups` - O(n)``,
``line 4: for loop over `items` - O(n)``, and ``line 5: membership test on list `out` - O(n)``
for an `O(n^3)` function.

### Performance and reliability rules

Loop-context rules report work repeated per iteration: database queries,
network calls, regex compilation, sorting, linear searches, string
concatenation, front-of-list insertion, collection copies, and Go `defer`.
Async rules report blocking calls inside `async` functions and sequential
`await` in loops. Reliability rules cover unreachable code, `return` in
`finally`, identity comparison with literals, constant conditions, mutable
default arguments, unclosed resources, network clients without timeouts
(Python `requests`, `smtplib`, `ftplib`, `socket.create_connection` and
`http.client`; Go `http.Get` and `http.Client{}` without `Timeout`; Java
`HttpClient` without `connectTimeout`, `URLConnection` and `RestTemplate`;
`axios.create` without `timeout`), unbounded recursion, blocking waits on async results, and SQL `UPDATE`/`DELETE` without
`WHERE`. `QUALITY_RULES` holds each rule's type, severity, CWE, clean-code
attribute, effort, description, and recommendation.

Service-level rules look for work a request should not do itself:

| Rule | Reports | Not reported |
| --- | --- | --- |
| `perf-no-connection-pool` | `psycopg2.connect`, `pymysql.connect`, `sqlite3.connect`, `MongoClient(...)` or `redis.Redis(...)` inside a request handler or loop; `mysql.createConnection`, `new Client(...)`, `new MongoClient(...)` in JavaScript; `DriverManager.getConnection`; `new HttpClient()` in C#; `sql.Open` in a Go handler | Pools and clients created once at module level (`createPool`, `new Pool`, `ThreadedConnectionPool`, `create_engine`); a pool created per request is reported |
| `perf-slow-call-in-request-handler` | Sending e-mail (`smtplib`, `sendMail`), `time.sleep` or a `setTimeout` delay inside a Flask/Django/FastAPI/Express/Next.js/Go handler: work for a queue or background job | Calls outside handlers, or already reported as a blocking call in an async function |
| `perf-sync-api-in-handler` | `readFileSync`, `execSync` and other `*Sync` calls in an Express/Next.js handler | `existsSync`; scripts outside handlers |
| `perf-unbounded-query` | `Model.query.all()`, `session.query(X).all()`, `findAll()`, `.find({})`, and SQL `SELECT` literals without `WHERE`, `LIMIT`, `TOP` or `FETCH` | Queries with filters or limits, system tables, English text such as "select a file from the list" |
| `perf-method-cache-leak` | `@lru_cache` / `@cache` on a method: the cache keeps `self` alive | Functions and `staticmethod`s |
| `perf-lazy-load-in-loop` | A loop over `Model.objects.filter(...)`, `Model.query...`, `session.query(...)` or `session.scalars(...)` (directly or through a local variable) whose body reads `row.relation.field` or calls `row.relation.all()` / `.count()`: one extra query per row | Queries with `select_related`, `prefetch_related`, `joinedload`, `selectinload`, `options(...)` or `values(...)`; column-like names (`created_at.year`, `status.value`, `customer_id`) and string methods. Attribute reads are LOW confidence, related-manager calls MEDIUM |
| `perf-unbounded-cache` | A module-level `{}` / `dict()` / `defaultdict` / `new Map()` named like a cache that is written with keys from function parameters or request data and never evicted | Caches with `pop`, `clear`, `del`, `delete`, a `len()` / `.size` check, or keys derived only from configuration |
| `perf-listener-leak` | `useEffect` that calls `addEventListener`, `setInterval`, `subscribe` or an observer without returning a cleanup function; `setInterval` with no `clearInterval`, or window/document listeners with no `removeEventListener`, in a React, Vue, Svelte or Angular component; long-lived RxJS sources (`valueChanges`, `router.events`, `interval`, `fromEvent`, `store.select`) subscribed in an Angular component with no `takeUntil`, `unsubscribe` or `ngOnDestroy` | Plain scripts that are not components, listeners with `{ signal }` or `{ once: true }`, HttpClient calls that complete on their own |
| `perf-thread-per-request` | `threading.Thread`, `multiprocessing.Process`, `ThreadPoolExecutor` or `Pool` created inside a Flask, Django or FastAPI handler; `new Worker` or `child_process.fork` in an Express handler; `new Thread` or `Executors.new...` in a Spring controller or servlet; `new Thread` in an ASP.NET controller | Pools created once at start-up (Java executor fields) and threads started outside handlers |
| `perf-eager-log-formatting` | `logger.debug(f"...")`, `logging.info("..." % x)`, `"...".format(...)` or concatenation as the message; Java `log.debug("..." + x)` and `String.format` | Lazy arguments (`logger.debug("%s", x)`, `log.debug("{}", x)`), constant f-strings, and Java calls guarded by `isDebugEnabled()`. Debug/info calls are MINOR, higher levels INFO |
| `rel-identical-operands`, `rel-self-assignment`, `rel-duplicate-dict-key`, `rel-duplicate-definition` | `a and a`, `x - x`, `self.x = self.x`, `{"a": 1, "a": 2}`, a function or method defined twice in one scope | `x != x` on names (the NaN check), `@property` setters and `@overload` stubs |
| `smell-identical-branches`, `smell-redundant-boolean`, `smell-duplicate-import` | Branches with the same body, `x == True`, `cond ? true : false`, `if c: return True else: return False`, a module imported twice | Imports under `try`/`if TYPE_CHECKING` |

### Leftover debugging output and comments

| Rule | Reports | Not reported |
| --- | --- | --- |
| `smell-console-log` (minor) | JavaScript, TypeScript and template scripts: `console.log`, `debug`, `info`, `trace`, `dir`, `table`, `count`, `time`, `group` and `profile` calls. Java: `System.out` / `System.err` printing. Python: `print()` and `pprint()` (low confidence) | `console.error` and `console.warn`; `print(..., file=...)`; files under `scripts/`, `bin/`, `tools/`, `cli/`, `tests/`, `examples/` or `docs/`; tests, build and config files; files that start with `#!`; Java files that declare `main`; Python files that import `argparse`, `click`, `typer`, `fire` or `docopt`; code inside `if __name__ == '__main__':` and functions named `main` or `cli` |
| `smell-alert-dialog` | `alert()` (minor), `confirm()` and `prompt()` (info), also as `window.alert()` and in inline `on...=` HTML handlers | Method calls such as `Alert.alert()` or `this.alert()`, functions and methods named `alert`, and text inside strings |
| `smell-debug-statement` | Also PHP `print_r()` and `var_export()` without the return flag | `print_r($value, true)` |
| `smell-commented-out-code` | Also commented-out calls without a semicolon (`// console.log(user)`, `// fetchData().then(render)`), code inside `/* ... */`, and commented-out markup in HTML, Vue, Svelte and JSP templates (`<!-- <div>...</div> -->`) | Prose, URLs, task markers, licence headers |

Calls inside comments are reported once, as commented-out code.

## Dependency and SBOM detection

`parse_dependencies()` reads declarations and lockfiles without invoking a
package manager, installing dependencies, or running build hooks.

| Ecosystem | Supported inventory inputs |
| --- | --- |
| Python | Recognized requirements `.txt`/`.in` files, selected `pyproject.toml` declarations, `Pipfile.lock`, `poetry.lock`, `uv.lock` |
| npm | `package.json`, `package-lock.json`, `npm-shrinkwrap.json` |
| PHP / Packagist | `composer.lock` |
| Rust | `Cargo.lock` |
| Go | `go.mod` |
| Ruby | `Gemfile.lock` |
| NuGet | `packages.lock.json`, `packages.config` |
| Maven | `pom.xml` (declarations only, see below) |

Maven `pom.xml` files are read as declarations. Explicit versions, single-version
requirements such as `[1.2.3]`, `${property}` references defined in the POM
(including `project.version` and `project.parent.version`), and versions supplied by
the POM's own `dependencyManagement` resolve to exact versions and are queried as
`groupId:artifactId` in the OSV `Maven` ecosystem. Versions inherited from a parent
POM (for example `spring-boot-starter-parent`) or an imported BOM, version ranges,
profile activation, plugin dependencies and transitive dependencies are not
resolved, because that needs the Maven build. Those entries are listed as
unresolved with a warning. Dependencies in the project's own `groupId`, `SNAPSHOT`
versions, `system` scope, and POMs that declare non-Central `<repositories>` are
never queried. For resolved and transitive Maven versions, generate a CycloneDX
SBOM in the build (for example
`mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom`) and use **SBOM import**.

Yarn/pnpm locks and recognized declarations such as Gradle files,
`.csproj`, `composer.json`, `Pipfile`, `Gemfile`, and `go.sum` do not have full
inventory parsers in this implementation. Their presence can produce incomplete
inventory warnings. Supported lockfiles can supply resolved transitive versions;
the scanner does not reconstruct an installed dependency tree from ranges.

### Deprecated, end-of-life and outdated dependencies

`DependencyHealth` in [modules/dependency_health.py](modules/dependency_health.py)
runs after the inventory, on every source and SBOM scan, with its own engine row
(`dependency-health`).

1. **Deprecated packages.** Each inventory entry is compared with a curated
   table of packages their maintainers deprecated or abandoned, keyed by
   ecosystem and canonical name (NuGet names case-insensitively), plus prefixes
   such as `zendframework/`. A match creates `dependency-deprecated` with the
   maintained replacement. The deprecated `openjdk` Docker image is handled the
   same way.
2. **End of life.** Framework packages (Django, AngularJS, Angular, Vue,
   Bootstrap, jQuery, Laravel, Rails) are mapped to a release-line table. The
   release line comes from the exact version, or from a range that stays on one
   line: `^2.6` floats the minor version, so it is end of life only when every
   2.x line has ended. Runtimes are read from `.nvmrc`/`.node-version` (including
   `lts/gallium`), `.python-version`, `.ruby-version`, `.tool-versions`,
   `runtime.txt`, `.csproj`/`.props` target frameworks (`net6.0`, `netcoreapp3.1`,
   `net461`), `global.json`, serverless, SAM, Terraform and App Engine `runtime`
   values (`nodejs14.x`, `python38`), and CI `python-version`/`node-version`
   matrices. Images come from `FROM` lines and YAML `image:` values; the
   operating system in a tag (`-buster`, `-alpine3.15`) is checked separately.
   Spring Boot is read from the `pom.xml` parent and the Gradle plugin.
3. **Severity.** HIGH more than 365 days after the end-of-life date, MEDIUM
   within that year, LOW in the 90 days before it, and nothing earlier. Tables
   can cap a product (Bootstrap and jQuery at MEDIUM); CI versions are capped at
   MEDIUM. A version older than every listed line is reported as ending "no later
   than" the oldest listed date.
4. **Outdated (online).** With online lookup selected and
   `DEPENDENCY_FRESHNESS_ENABLED` on, `RegistryClient` reads the latest stable
   version of each direct dependency: npm `/-/package/<name>/dist-tags`, the PyPI
   release RSS feed, RubyGems `latest.json` and the NuGet flat container index.
   Whole major versions behind create `dependency-outdated` (LOW for one, MEDIUM
   for two or more) and every package records `latest_version`. Only names are
   sent. Transitive entries, unresolved scoped npm names and exact versions the
   inventory left unresolved (private or local sources) are never sent. The client
   shares the OSV client's limits: HTTPS only, no redirects, no ambient proxy or
   netrc, a 30-second total budget, 1 MiB answers, at most 300 names, and six
   parallel requests. A failed lookup makes the engine `partial`, not clean.

All three rules map to **A03:2025** and CWE-1104. The tables carry a review date
(`TABLES_REVIEWED`) shown in the engine row; vendor schedules change, so update
them with each scanner release.

### Optional known-advisory lookup

1. Build the source-located package inventory, capped at 1,000 occurrences.
2. Separate exact public-registry identities from ranges, private/local/Git
   sources, and other unresolved entries.
3. When online lookup is enabled, deduplicate exact ecosystem/name/version
   queries and submit them to OSV's HTTPS `/querybatch` endpoint.
4. Fetch matching advisory details, group related advisory aliases, and attach
   findings to the corresponding source occurrences.
5. Preserve advisory IDs, CVE aliases when supplied, affected ranges, reported
   fixes, references, severity metadata, counters, and UTC lookup time.

For example, `example-package>=1.0` is unresolved; it does not identify an
installed version to query. An exact supported lock entry can be queried. A
matching advisory creates `dependency-known-vulnerability`, mapped to
**A03:2025**. This demonstrates an advisory match for the supplied version,
without establishing runtime reachability or the version deployed in production.

Only package ecosystem, name, and exact version are sent in advisory queries;
source code and file paths are not sent. The client verifies TLS, rejects
redirects, disables ambient proxy/netrc handling, and bounds request size,
pagination, response size, and runtime. Offline inventory still works with
online lookup disabled.

Missing advisory severity is retained as `severity_label: UNKNOWN`; `INFO` is
its display bucket, not a determination of low impact. This distinction matters
when interpreting severity-based CI gates.

### CycloneDX handling

SBOM upload accepts UTF-8 CycloneDX JSON versions 1.4-1.7, up to 8 MiB. The
importer supports selected exact package URLs for PyPI, npm, NuGet, Maven, Go,
RubyGems, crates.io, and Packagist. Unsupported, missing/conflicting version, or
qualified/subpath identities remain unassessed. External references are not
fetched.

SBOM assessment does not run source rules on the application; the source engine
is `not_applicable`. Export produces CycloneDX 1.6, groups known identities, and
preserves locations and assessment properties. It does not invent missing
dependency graph edges or attest to artifact provenance/deployed versions.

## Additional local engines

`ToolScanner` writes only accepted text files to a temporary source directory
and launches trusted executable paths without a shell. Uploaded scanner
configuration and suppression files are excluded from this external-engine
workspace. Server-controlled configuration and a cleaned environment determine
the actual commands.

| Engine | Invocation and detection | Boundary |
| --- | --- | --- |
| Semgrep | `scan` with trusted local rules and JSON output; normalizes rule, location, severity, and metadata | Coverage depends on the selected rules. Metrics, version checks, uploaded suppression authority, autofix, and secret validation are disabled |
| Gitleaks | `dir` with trusted configuration and redacted JSON; identifies secret patterns in accepted files | No excluded Git history, recursive archive scan, or proof that a credential is live |
| Trivy | `config` with trusted configuration/checks and JSON output | IaC/configuration checks only; no container image, host OS, or dependency-vulnerability scan in this adapter |

Each engine records status, version where available, rule/config digest,
timestamps, scanned-file count, finding count, and warnings. The default process
timeout is 90 seconds; default output/report allowance is 8 MiB. Missing tools,
nonzero exits, malformed output, timeouts, output limits, and parser warnings
remain visible instead of becoming empty successful results.

Temporary directories and process limits do not provide an operating-system
sandbox. See the roadmap for isolated workers before accepting public uploads.

## Network and URL diagnostics

`GET /network-scan` serves the dedicated IP/URL page; `POST /scan-network`
submits a single-target job through the existing owned job store. Requests must
confirm `authorized: true`. The target can be an IPv4 address, IPv6 address,
hostname, or HTTP(S) URL. CIDR ranges, multiple hosts, embedded credentials,
invalid ports, and control characters are rejected. Port selection uses the
`common`, `web`, or `custom` profile, with at most 128 selected TCP ports.

The built-in engine uses the operating-system resolver in a bounded child process,
preserving hosts-file and VPN DNS behavior. A bounded dnspython fallback records
partial resolution explicitly. The engine records the returned addresses, then
connects to one recorded address with bounded concurrency and timeouts. It
distinguishes accepted connections, refused connections, timeouts, errors, and
unassessed ports. A timeout is not proof that a firewall filtered a port.
Port-number service names are identification hints, not detected versions.

The optional Nmap adapter uses a trusted server-configured executable
(`NMAP_PATH` or the server's `PATH`) without a shell. Its bounded TCP connect
scan adds light service/version probes. Product, version, extra information,
service method/confidence, and CPE values come from Nmap output when present;
they are not inferred from the port number. Uploaded tool arguments, NSE
scripts, and configuration are not accepted. Nmap's service identification is
not an advisory database match or proof that a particular CVE is exploitable.

HTTP diagnostics follow up to three redirects within the same hostname or its
www alias on the pinned address and port, including standard HTTP-to-HTTPS upgrades.
HEAD responses with status 405 or 501 and HEAD self-redirects receive a GET retry.
Response bodies and cookie values are discarded. TLS diagnostics
record certificate validation and available connection/certificate metadata.
Missing headers and certificate problems are review findings; unavailable or
failed requests remain visible. Optional ZAP uses the same passive single-URL
adapter described below, with its existing limits. No active ZAP scan is added.

`POST /network-preflight` checks target resolution and selected local engine
availability before a scan. HTTP and TLS failures carry a structured failure reason
and an operating-system error code when available. Permission denial, refusal,
timeouts, and TLS failures remain visible in the owned result and report.

Network results retain this structure in owned jobs and JSON reports:

| Field | Contents |
| --- | --- |
| `network.host`, `addresses`, `scanned_address` | Requested host, resolved address inventory, and address selected for the scan |
| `network.ports` | TCP port, protocol, state, service hint/identity, detail, and any Nmap product/version/CPE metadata |
| `network.dns` | Resolution status and diagnostic detail |
| `network.http` | Assessment status, URL, HTTP status code, selected header presence/values, server, and detail |
| `network.tls` | Assessment status, protocol/cipher, certificate subject/issuer, expiry and remaining days where available, and detail |
| `summary`, `engines`, `warnings`, `limitations` | Finding counts, assessed port/URL totals, completion state, and scope caveats |

HTML reports render this inventory and diagnostic metadata as escaped text.
An open port is not automatically a vulnerability. No UDP scan, subnet scan,
comprehensive CVE feed assessment, authenticated route coverage, or complete TLS
configuration review is claimed by this workflow.

### Service CVE intelligence

`cve_lookup: true` is an explicit opt-in on `/scan-network` and requires the
Nmap engine. `vulnerability_intelligence` records provider, UTC lookup time,
status, counters, per-service coverage, warnings, and limitations. Only open
services with probed, exact-version CPE identities are candidates for NVD
queries. Port-number labels, missing/ambiguous versions, and unsupported CPEs
remain unresolved rather than receiving guessed advisory matches. CPEs are
normalized for the NVD CVE API's applicability lookup; a product-name substring
is not sufficient evidence of an affected version.

The adapter queries the official HTTPS NVD endpoint and retrieves CISA's KEV
catalog with bounded requests and output. Detected CPE names and versions are
sent to NVD; target addresses/URLs, uploaded source, and scanner credentials
are not sent. `NVD_API_KEY` is optional server configuration. Missing or
rate-limited data, timeouts, bounded pagination/service limits, and unresolved
versions produce visible incomplete status. No completed lookup establishes
that every advisory or vulnerability was found.

Each correlation candidate retains `cve_ids`, available
`cvss: {score, vector, version, source}`, `port`, `service`, `cpe`, safe advisory
references, and `detection_method: "version_correlation"`. A missing CVSS score
has `severity_label: "UNKNOWN"` and INFO as its display bucket. A matched CVE
is not a check of patch backports, vendor builds, required features, compound
platform applicability, or exploitability. Remediation should verify the
affected release and actual exposure against the vendor advisory.

`known_exploited` is true for a retrieved KEV-listed CVE, false when it was not
listed in the retrieved catalog, or null when the check was unavailable.
`priority` expresses the app's triage ordering separately from CVSS severity.
KEV metadata can include the catalog date, required action, and due date. A
catalog due date is source context, not a determination that that deadline
legally applies to this user. KEV describes exploitation observed elsewhere;
it does not identify compromise of the scanned host or prove that an unlisted
CVE has never been exploited. CISA describes KEV as a catalog of known
exploitation in its [vulnerability response guidance](https://www.cisa.gov/sites/default/files/2024-05/Final%20approved%20CSSO-VDP%20Platform-FAQ-Final.pdf).

This product uses the NVD API but is not endorsed or certified by the NVD.
The integration follows the [NVD vulnerability API documentation](https://nvd.nist.gov/developers/vulnerabilities);
it is not a Qualys knowledge-base connection.

### Offline Qualys report import

`POST /import-qualys` accepts one supported UTF-8 Qualys VM scan-results JSON
or CSV file (maximum 8 MiB). The JSON adapter follows the extended scan-results
structure and classification fields in the [official field reference](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-scan/appendix/scan_results_json.htm)
and [sample](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-scan/appendix/scan_results_json_ex.htm).
This is data import only: no Qualys login, API key, live scan, external-reference
fetch, or target connection occurs. WAS XML and arbitrary Qualys product/report
schemas are not supported.

The normalized `scan_type: "qualys"` result includes `qualys_import` with
`status`, `source_format`, source scan reference/status/date, host inventory,
summary counters, warnings, limitations, and the display severity mapping.
Source report findings retain QID, original severity number/label, original
type, `qualys_classification` (confirmed/potential/information), affected
host/port/protocol, CVE IDs, available CVSS data/scores, evidence, impact, and
solution. Findings identify `detection_method: "imported_qualys"` and
`verification_status: "third_party_report"`. Imported confirmed findings
remain source claims rather than independently revalidated detections.

Qualys severity 1/2/3/4/5 maps to LOW/MEDIUM/HIGH/CRITICAL/CRITICAL for this app's
display; source values remain available. Information-gathered records use INFO
independently of their source severity. Incomplete scan metadata or omitted/
unclassified rows makes the import partial. Brief JSON records lacking source
classification remain in `qualys_import.unassessed_records` and are counted
separately instead of becoming invented vulnerability findings. Empty results,
unassessed hosts, and old scan dates do not establish present security.

Owned jobs and reports preserve normalized imported evidence, source provenance,
and unresolved records. HTML renders all source descriptions and results as
escaped text. JSON keeps their structured values. Advisory links use absolute
HTTP(S) URLs only. Uploaded reports can contain sensitive host and evidence
data; the existing local session/retention model applies.

These local workflows cover a subset of enterprise vulnerability-management
needs. The [Qualys VMDR product description](https://www.qualys.com/apps/vulnerability-management-detection-response/)
also covers enterprise sensors, continuous asset monitoring, risk management,
and remediation integrations; this application does not implement those services.

## Website detection

The built-in `/scan` workflow is synchronous and separate from passive ZAP.
`ScannerCore` uses `requests.Session` and BeautifulSoup. With crawling enabled,
the route requests depth 2 and at most 20 pages, following discovered links
whose `netloc` matches the target. It does not execute page JavaScript.

An empty `scan_types` list enables crawl, SQL, XSS/header, and CSRF checks.
Reconnaissance runs only when explicitly selected. HTTP requests use a
10-second per-request timeout and validate target TLS certificates by default.
`WEBSITE_TLS_VERIFY` accepts a CA bundle path for a private CA, or `false` to
turn validation off for a lab target with a self-signed certificate; with
validation on, an untrusted certificate makes the page fail to load rather
than be scanned. Link filtering does not strictly confine
redirects or external form actions. Review the actual target scope and test
data before running checks that submit forms.

| Check | Detection criterion | What the result cannot establish |
| --- | --- | --- |
| SQL injection | Insert configured quote, tautology, comment, and UNION payloads into query strings/forms; search response text for database error signatures | No boolean/time-based blind SQL inference or verified database access; generic/pre-existing errors can match |
| Reflected XSS | Send configured script/event-handler/JavaScript-URL payloads; require exact unescaped payload reflection in response text | No browser execution, executable-context proof, DOM analysis, or stored-XSS follow-up |
| Security headers | Check presence of CSP, `X-Content-Type-Options`, `X-Frame-Options`, and HSTS when XSS checks are selected | No validation of policy strength or complete route coverage |
| CSRF indicators | Flag POST/PUT/PATCH/DELETE forms missing hidden field names containing `csrf`, `xsrf`, `token`, or `nonce` | No cross-origin replay or server-side token-validation test; a token-shaped field can suppress a warning even if ineffective |
| Reconnaissance | Connect to 14 configured common ports; resolve configured subdomains and selected DNS record types | Open ports/DNS records are inventory, not automatically vulnerabilities |

For example, an injected quote followed by a response containing a recognized
SQL syntax error can create a SQL-injection candidate. The scanner does not
first establish a reliable differential baseline, so the response and endpoint
need review. Query mutation uses simple string replacement rather than robust
one-parameter-at-a-time testing. Some URL checks skip HTTP error responses
because of response-truthiness handling.

CSRF candidates have MEDIUM severity and LOW confidence. GET forms are excluded,
and the presence or absence of response `Origin`/`Referer` headers does not
manufacture a CSRF finding. Website evidence uses URLs and response excerpts;
the scanner cannot infer the server's source file or line.

### Authentication endpoint

`POST /test-auth` locates the first form with username/email-like and
password-like field names, submits ten common credential pairs, and infers
success from response markers or redirects without known failure markers. It
also checks returned cookies for missing Secure/HttpOnly attributes.

These are heuristics without robust authenticated-state verification, account
lockout/MFA handling, or a complete session lifecycle assessment. Custom field
arguments are accepted, but form discovery currently still uses name heuristics.
The module's password-policy helper is not called by this route. Credential
attempts and repeated form payloads can change application state. Legacy
authentication results/logs can include tested credentials; combined source
secret redaction does not cover every workflow.

## Passive ZAP detection

`POST /scan-zap` requires `authorized: true` and an exact HTTP/HTTPS target.
`mode` defaults to `"passive"`; any other value is rejected. The adapter accepts
only a trusted loopback ZAP API service.

1. Create a temporary context scoped to the exact target URL and exclusions.
2. Snapshot existing alert identifiers.
3. Ask ZAP to request the URL once, with redirect following disabled.
4. Wait for passive processing, within the configured timeout.
5. Read newly observed alerts for that exact URL, normalize their metadata, and
   remove the temporary context.

There is no spider, active attack, form submission, or authenticated-session
setup. Default path exclusions include `/logout`, `/signout`, `/delete`, and
`/remove` and their descendants. Up to 46 additional literal excluded paths
are accepted. Exclusions cannot identify every state-changing route by meaning.

ZAP severity/confidence come from alert metadata. Category mapping uses explicit
2025 tags or selected CWE mappings; unmapped alerts remain `UNMAPPED`.
Stored/displayed query values are redacted, and raw bodies, attack values, and
raw alert evidence are omitted. No source location is invented.

A shared daemon can merge alerts or process unrelated traffic, so attribution
or queue completeness can be partial. API errors, missing alert identifiers,
pagination limits, and cleanup failures are reported. Default scan timeout is
60 seconds; API responses are limited to 2 MiB and alert retrieval to 1,000.

## Findings, category coverage, and engine status

A source finding includes these fields:

| Fields | Meaning |
| --- | --- |
| `type`, `rule_id`, `engine`, `related_rules` | What matched and which checks contributed |
| `severity`, `confidence`, `cwe` | Rule/advisory impact classification, confidence when available, and weakness identity |
| `owasp_category`, `owasp_name` | Defensible category mapping; unmapped external rules remain explicit |
| `file_path`, `page`, `line_number` | Original relative file, basename, and 1-based location |
| `code_line`, `code_context`, `evidence` | Flagged source and nearby lines/evidence, with truncation indicators when needed |
| `description`, `recommendation` | Why the pattern matters and how to review/remediate it |
| `fingerprint` | Stable hash of selected identity fields for comparisons |

Dependency findings add package/version, ecosystem, advisory IDs/aliases,
severity source, references, and reported fixed versions. HTTP findings use URL
evidence instead of fabricated source locations. Available fields differ across
engines and workflows.

### Merging and identity

`_deduplicate()` merges findings sharing a file, line, valid CWE, and matching
dependency/advisory identity when present. It retains the highest severity and
the contributing `related_rules`. Other findings use a fingerprint key. Engine
finding counts describe engine output before combined deduplication, so their
sum can exceed the final unique total.

`input_digest()` hashes sorted accepted path/text pairs with SHA-256 and length
prefixes. It identifies the accepted input, rather than every original ZIP
byte. Identical inputs can produce different results after tool, rule, or feed
updates; retain engine metadata alongside artifacts.

`finding_fingerprint()` hashes file/line/URL, CWE, rule, package/version, and
advisory identifiers, excluding explanatory prose. Moving a finding to another
line or changing its rule can make a baseline show one resolved and one new
finding. A resolved fingerprint alone does not prove a security fix.

### Reading status correctly

| Status | Interpretation |
| --- | --- |
| `completed` | The engine completed its configured scope; inspect findings and limits |
| `disabled` | The engine or online lookup was not selected |
| `unavailable` | The required tool/service was missing or could not be reached |
| `failed` | Execution or safe interpretation failed |
| `timeout` | The configured process runtime was exceeded |
| `partial` | Only incomplete results are available; inspect warnings |
| `no_dependencies` | No supported package entries were found, not proof that dependencies are absent |
| `not_applicable` | This engine/check does not apply to the input, such as source rules for SBOM-only input |

Dependency rows additionally distinguish unresolved versions, lookup failures,
known advisory matches, and no known advisories from the particular lookup.

Source coverage always lists all ten OWASP Top 10:2025 categories, with
applicable rule counts, finding counts, limitations, and `findings_detected`,
`no_findings`, or `not_applicable`. A category row is a record of applied checks,
not certification that the category has been comprehensively assessed.

## Classification, analytics, and triage

[modules/professional.py](modules/professional.py) runs after every source/SBOM
scan, on every stored result when it is read (so triage decisions apply), and
before report generation. It is deterministic and idempotent and never changes
a finding's own `severity` or `confidence`.

### Per-finding classification

[modules/taxonomy.py](modules/taxonomy.py) adds:

| Field | Values and rule |
| --- | --- |
| `issue_type` | `VULNERABILITY`, `SECURITY_HOTSPOT` (security-sensitive code needing review: configured hotspot rules or low-confidence static findings below critical), `BUG`, `CODE_SMELL`, `PERFORMANCE` |
| `sonar_severity`, `impacts` | CRITICAL→BLOCKER, HIGH→CRITICAL, MEDIUM→MAJOR, LOW→MINOR, INFO→INFO, with a software-quality impact |
| `fortify` | Impact (CRITICAL 5, HIGH 4, MEDIUM 2, LOW 1, INFO 0.5) and likelihood (confidence HIGH 4, MEDIUM 3, LOW 1.5; +1 when the evidence shows request-controlled input or the finding was observed over HTTP). Priority: Critical if both ≥ 2.5, High if only impact, Medium if only likelihood, else Low. Kingdom from the Seven Pernicious Kingdoms plus Environment |
| `zap` | Risk (High, Medium, Low, Informational), confidence, ZAP alert reference for equivalent checks (for example 10020 for `X-Frame-Options`), WASC ID |
| `burp` | Severity (High, Medium, Low, Information) and confidence (Certain for observed HTTP configuration, Firm, Tentative) |
| `cwe_top25_rank` | Rank in the 2024 CWE Top 25 when the finding's CWE is listed |
| `effort_minutes`, `clean_code_attribute` | Remediation effort and SonarQube clean-code attribute |
| `remediation_key` | Key into `result['knowledge_base']` (topic or rule, plus language) |

[modules/remediation.py](modules/remediation.py) maps rules, finding types, and
CWEs to about 50 topics. Each topic has an issue background, remediation
background, steps, non-compliant and compliant examples for several languages,
and references to OWASP cheat sheets and CWE pages. Entries are shared by every
finding with the same key, so they contain no per-finding data.

### Analytics

[modules/analytics.py](modules/analytics.py) computes `result['analytics']`:

- Ratings: security, reliability, and performance from the worst open issue (A none, B minor, C major, D critical, E blocker). Maintainability from the debt ratio (A ≤ 5 %, B ≤ 10 %, C ≤ 20 %, D ≤ 50 %, E above). Security review from the share of hotspots reviewed (A ≥ 80 %, B ≥ 70 %, C ≥ 50 %, D ≥ 30 %). Ratings that need source analysis are `null` for website or network scans.
- Technical debt per area, in minutes and SonarQube's 8-hour-day format.
- Quality gate: default conditions fail on a rating worse than C, duplication above 5 %, or any open BLOCKER vulnerability. `QUALITY_GATE` replaces them with a list of `{metric, op, error, title}` conditions; `op` is `GT` or `LT`, and ratings compare by letter.
- Risk matrix (severity × confidence), Fortify priority and kingdom counts, ZAP risk counts, Burp severity and confidence counts, and hotspot review status.
- Compliance: OWASP Top 10:2025 rows and CWE Top 25 (2024) counts.
- Alert groups: one entry per rule with risk, confidence, CWE, WASC, instance count, and up to 10 locations.
- Remediation plan: open issues grouped by fix into Immediate (critical and high priority security), Short term (other security, bugs, significant performance), and Planned (the rest), ordered by priority, severity, and effort per occurrence.

### Triage

`ScanStore.triage()` stores one decision per finding fingerprint in the `triage`
table: `open`, `confirmed`, `false_positive`, `accepted`, or `fixed`, with a
note of up to 1,000 characters. Fingerprints are validated against the stored
result. Setting `open` without a note deletes the decision. False positives,
accepted risks, and fixed findings are not open: they are excluded from
ratings, debt, the gate, and the remediation plan. Decisions are deleted with
their scan.

### Exports

[modules/exports.py](modules/exports.py) writes:

- SARIF 2.1.0: one rule per rule ID with help text and markdown from the knowledge base, `security-severity` for security rules, precision from confidence, file/line locations with snippets (URLs without query strings for HTTP findings), `partialFingerprints`, and `suppressions` for false positives and accepted risks.
- SonarQube generic external issues (10.3+ format): rules with `cleanCodeAttribute` and `impacts`, issues with `effortMinutes` and file/line locations. Findings without a file are skipped. `PERFORMANCE` maps to `CODE_SMELL` / `MAINTAINABILITY` and `SECURITY_HOTSPOT` to `VULNERABILITY`, because the format has no such types.

Exports read the stored result, which has already been redacted.

## Jobs, storage, reports, and data handling

Web source/performance/SBOM/ZAP/network/import jobs use a two-thread executor and a semaphore allowing four
total queued/running background jobs. Excess submissions return HTTP 429.
Synchronous requests bypass that background semaphore. Jobs progress from
`queued` to `running`, then `completed` or `failed`; these states are separate
from individual engine status.

`.security_state/scans.sqlite3` stores owner identifiers, job/input metadata,
immutable automated result snapshots, separate reviewer notes, report ownership,
and events. Full uploaded archives are not stored there. Accepted source text
is held in memory and temporary engine workspaces; evidence excerpts remain in
the results. Completed records survive restarts, while unfinished jobs are
marked failed and need resubmission.

Finished records expire 24 hours after creation, with a maximum of 50 finished
records. Cleanup runs during later store operations and deletes associated
registered reports. The CLI's chosen output directory is outside web-job
retention.

The browser has a signed session containing an owner identifier. Job lookup,
review, comparison, and report downloads require matching ownership. Without an
environment override, the signing key persists in `.security_state/session-key`.
The app restricts access to localhost hostnames and rejects mismatched Origin
headers on mutating requests when an Origin is supplied. These controls do not
provide production account authentication or worker isolation.

Detected built-in secret literals and Gitleaks redaction metadata are applied
across the combined source/SBOM result before storage. Redaction covers detected
values; reports and notes can still contain other sensitive data. Keep
`.security_state/`, `.tools/`, and report artifacts private.

HTML rendering escapes source, filenames, target strings, and evidence. The PDF
is rendered from that HTML; every text node is escaped again for ReportLab's
paragraph markup, colors come only from validated hex values, and links are
created only for report anchors and absolute http(s) URLs. The
download route validates report filenames, checks session ownership, and adds a
sandbox Content Security Policy. JSON retains structured finding values for
automation. Stored-job report generation uses server-owned evidence; a legacy
caller-supplied report path remains available for compatibility and is not the
same trust model.

Manual review has six checklist items covering threat modeling, access control,
business logic, authentication, monitoring, and remediation. Statuses are
`pending`, `passed`, `failed`, or `not_applicable`, with notes up to 2,000
characters each. Save the complete checklist before exporting. Human assertions
remain separate from automated findings; existing report files do not change.

## API and CI integration

| Endpoint | Purpose |
| --- | --- |
| `GET /scanner-health` | Tool/service version availability; cached for 30 seconds |
| `POST /scan-codebase` | ZIP assessment; optional background execution |
| `POST /scan-file` | One supported source/configuration/dependency file; optional background execution |
| `GET /performance` | Separate codebase performance page |
| `POST /scan-performance` | Offline ZIP performance analysis; optional background execution |
| `POST /scan-sbom` | CycloneDX package assessment; optional background execution |
| `POST /scan-zap` | Authorized single-URL passive assessment; background by default |
| `POST /scan-network` | Authorized single-host TCP/HTTP/TLS assessment; optional Nmap, NVD/KEV correlation, and passive ZAP |
| `POST /import-qualys` | Offline supported Qualys JSON/CSV import with source provenance and classification |
| `GET /network-scan` | Dedicated IP/URL diagnostics page |
| `POST /scan-network` | Authorized single-host TCP, HTTP, and TLS diagnostics; optional Nmap and passive ZAP |
| `GET /scan-jobs/{id}` | Owned job state, progress, and completed result |
| `DELETE /scan-jobs/{id}` | Delete a finished owned job and its registered reports |
| `GET` / `PUT /scan-jobs/{id}/review` | Load/save reviewer evidence |
| `GET /scan-jobs/{id}/sbom` | Download a completed source/SBOM inventory |
| `GET /scan-jobs/{id}/compare/{baseline}` | Compare two owned completed scans by fingerprint |
| `POST /scan`, `POST /test-auth` | Synchronous built-in website/authentication checks |
| `POST /generate-report` | Render HTML, JSON or PDF; prefer `{ "scan_id": "...", "format": "html" }`. Optional `sections` (list) and `min_severity` produce a partial report |
| `GET /download-report/{filename}` | Download a registered owned report |

Automated web clients must retain cookies between submission, polling, review,
and report requests. HTTP 202 indicates accepted background work; 400 indicates
invalid input, 413 an oversized request, 429 a full background queue, and 409 an
operation that conflicts with job state. Missing or unowned jobs return 404.

The CLI uses the same source/SBOM pipeline:

```powershell
.\.venv\Scripts\python.exe scripts/security_scan.py --path . --output reports/ci --engines semgrep,gitleaks,trivy --require-engines --fail-on HIGH
.\.venv\Scripts\python.exe scripts/security_scan.py --path Example.cpp --output reports/single-file --fail-on HIGH
.\.venv\Scripts\python.exe scripts/security_scan.py --path config.json --input-type source --output reports/config
```

It writes HTML, JSON, and `sbom.cdx.json`. `--online` enables OSV queries;
`--baseline previous-report.json` adds new/resolved/unchanged counts.
`--exclude GLOB` (directory input only, repeatable) skips matching relative
paths, such as `tests/**`, and records each pattern and the number of skipped
files in the report limitations.
`--input-type auto` preserves standalone `.json` as CycloneDX SBOM input;
use `--input-type source` to scan a JSON configuration or dependency manifest
such as `package.json`. `--input-type sbom` explicitly selects CycloneDX JSON.

- Exit `0`: no findings met the configured threshold, subject to scope/warnings.
- Exit `1`: at least one finding met or exceeded `--fail-on` (default HIGH).
- Exit `2`: invalid input or an incomplete selected engine required by
  `--require-engines`. With `--online`, that option also checks dependency
  assessment status; `no_dependencies` is accepted by the implementation.

The baseline does not change the severity gate to new findings only. An unknown
advisory severity displayed as INFO may fall below a HIGH gate, so review unknown
severity and unresolved-package counts separately.

## Validation and practical review

The offline suite covers source sink locations and safe variants, malicious
archives, supported inventories, mocked advisory responses/outages, tool-output
normalization, redaction, job ownership/retention, reports, ZAP scope, and CLI
gates. Frontend tests exercise browser-side behavior using Node's built-in
facilities, including `node tests/test_frontend.js` and
`node tests/test_performance_frontend.js`. Run the commands in
[RUNNING.md](RUNNING.md#command-line-scans-and-verification).
The optional smoke script checks installed native tools and ZAP with synthetic
files and a local HTTP fixture; neither test approach establishes coverage of a
real target application.

For an actual assessment, first check accepted/skipped inputs and engine
completion, then verify each finding against the code or HTTP behavior. Confirm
the affected version and actual exposure, implement a compatible fix, run the
application's own tests, and repeat the relevant scan. Keep manual review for
object ownership, business logic, recovery paths, deployed configuration, and
monitoring. The [roadmap](SECURITY_ROADMAP.md) records the remaining work on
production isolation, broader coverage, active runtime testing, and triage.
