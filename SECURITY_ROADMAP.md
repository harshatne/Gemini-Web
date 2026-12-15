# Security assessment layers and remaining work

Use [RUNNING.md](RUNNING.md) for installation, startup, configuration, and scan
instructions. [TECHNICAL_GUIDE.md](TECHNICAL_GUIDE.md) explains the current
architecture, detection algorithms, source examples, result processing, and
implementation limits. This roadmap distinguishes implemented capabilities
from future work.

The application now integrates the main automated layers below through a
shared result model. An integration being present does not mean its executable,
rule/check feed, or local service is installed and available. Review **Scanner
availability** and each engine result. These layers do not find every security
issue or establish OWASP compliance.

## Implemented integrations

| Layer | Implemented behavior | Practical boundary |
| --- | --- | --- |
| Built-in source rules | Python AST and selected multi-language source/configuration patterns mapped to OWASP Top 10:2025, with file/line/context evidence. | Limited framework and data-flow understanding; review findings and skipped inputs. |
| [Semgrep](https://semgrep.dev/docs/semgrep-code/overview) | Local source analysis with server-controlled rules, normalized findings, engine/rule identity, and process limits. | The selected rule pack determines coverage. Uploaded rules, ignores, and hooks are not authoritative. Missing executables or failed scans are explicit. |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Local secret-pattern checks in the provided accepted files. Detected values are redacted from combined findings before storage/reporting. | Excluded Git history is not scanned. Detection/redaction does not prove every credential was found. Confirm exposures and rotate affected secrets. |
| [Trivy](https://trivy.dev/latest/docs/) | Supported IaC/configuration misconfiguration checks on accepted files. | This workflow does not scan running containers, image layers, Kubernetes clusters, or the host OS. Required tool/check availability is reported. |
| [OSV](https://google.github.io/osv.dev/quickstart/) | Optional online known-advisory lookup for resolved package versions from supported manifests/locks and imported SBOM identities. | No installation/version resolution, provenance guarantee, or runtime reachability assessment. Private/unresolved identities and incomplete lookups remain visible. |
| CycloneDX SBOM | JSON import/export of supported package identities, versions, and locations. | The supplied document is not an installed-environment attestation. Missing dependency edges are not invented; SPDX import is not implemented. |
| Built-in website checks | HTTP payload checks for SQL error signatures and raw XSS reflection, form-token CSRF indicators, header presence, and optional DNS/socket inventory. A separate authentication endpoint tests common credentials and cookie attributes. | Synchronous, heuristic checks can submit forms and change state. Redirects/form actions are not strictly confined to the target; no browser execution, blind SQL inference, or source file/line identification. |
| [ZAP](https://www.zaproxy.org/docs/api/) | Passive assessment of an authorized URL through a server-configured local ZAP service. | Active crawling and attacks are unavailable in this integration because strict redirect/scope isolation requires a separate staging setup. No source file/line is invented for an HTTP alert. |
| Manual review | Stored checklist decisions and reviewer evidence for design, access control, business rules, recovery/failure paths, and logging/alerting. | These are human assertions separate from automated findings, not certifications. |
| Jobs, stored reports, and CLI | Session-owned background jobs with identifiers/input hashes, immutable result snapshots, retained reviewer notes, report deletion, fingerprint baseline comparison, and command-line severity/required-engine gates for CI. | The local service is not a durable multi-user production worker platform. Review deployment requirements below. |

## Using the layers together

1. Provision the tools with `scripts/setup_security_tools.ps1`, start the local
   ZAP service when needed, and confirm availability in the application.
2. Scan a ZIP containing source, templates, configuration, and supported
   manifests/lockfiles. Keep the built-in rules and select the extra engines
   relevant to the project. Enable OSV lookup when metadata sharing is intended.
3. Read the engine status and scope before counting findings. An unavailable,
   failed, timed-out, disabled, or partial engine has not established a clean
   assessment. Resolve missing tools/feeds and skipped inputs, then rescan.
4. Review findings against the original code and actual exposure. For a
   dependency fix, update to a supported compatible unaffected version,
   regenerate the lockfile, test the application, and repeat the advisory scan.
5. Use the separate passive ZAP workflow for authorized deployed URLs. Active,
   authenticated, destructive, or stateful tests belong in a separately
   isolated staging workflow with explicit target scope and test data.
6. Record architecture/business-rule review evidence in the checklist. Export
   HTML/JSON reports and CycloneDX inventories as needed; retain them according
   to the sensitivity of their source excerpts and reviewer notes.
7. Run the CLI in CI, preserve scan artifacts, review severity gates and
   required-engine failures, and repeat checks after code, dependency, rule,
   and advisory-feed updates.

## Remaining work, in priority order

- **Production isolation:** add isolated worker/container execution with
  operating-system CPU/memory/network limits, a durable external job queue,
  cancellation, and worker crash recovery. Native scanner subprocess limits
  and temporary directories are not a full operating-system sandbox.
- **Multi-user deployment:** add authentication, tenant-aware authorization,
  audited access, and explicit source/report retention/deletion policies before
  exposing the service beyond localhost. Keep scanner credentials and API keys
  outside uploads and redact sensitive information in access logs.
- **Coverage expansion:** add tested support for more lockfile formats and
  language/framework rule packs, SBOM dependency relationships/attestations,
  image and OS-package checks, and reachability analysis. Preserve explicit
  unknown/unassessed states whenever the installed environment is not known.
- **Runtime assessment:** implement a dedicated isolated ZAP staging worker
  with exact allowlisted origins/routes, verified redirect behavior, scoped
  test accounts/session handling, rate limits, excluded actions, and controlled
  test fixtures before enabling active attacks.
- **Remediation tracking:** extend the implemented fingerprint baseline comparison with accepted-risk
  decisions with expiry, authenticated reviewer identity, duplicate/related-finding triage,
  and scheduled advisory refresh between code changes.
- **Security validation:** keep malicious archive, malformed engine output,
  service outage, trusted-rule enforcement, redaction, and representative
  secure/vulnerable fixtures in regression testing. Test the scanner itself
  alongside the applications it assesses.

The [OWASP Web Security Testing Framework](https://wstg.owasp.org/latest/3-The_OWASP_Testing_Framework/0-The_Web_Security_Testing_Framework/)
supports combining build-time analysis, runtime testing, configuration review,
and manual testing throughout development. A package advisory does not prove
that vulnerable code is reachable, and no advisory match does not rule out an
unpublished weakness or compromised artifact. Keep the evidence and remaining
uncertainty visible when deciding what to fix and how to verify it.
