# Hackend Features

Hackend is a defensive security assessment dashboard for authorized website and source-code checks. It combines passive scanning, local AI explanations, remediation guidance, and scan history.

## Website Security Assessment

- Enter a website URL from the Overview or Website Scanner.
- Confirm that you own the target or have permission to assess it.
- Inspect the response for common HTTP security headers, cookie attributes, observed CORS policy, HTTPS usage, mixed content, and public server/framework information disclosure.
- Advanced website intelligence can also report TLS certificate details, DNS and email-security posture, page metadata, and optional external OSINT.
- The scanner performs passive checks; it does not exploit findings, crawl authenticated areas, or run attack payloads.

## Finding Classification and Triage

- **Confirmed observation:** The scanner directly observed a response or configuration condition. This does not prove that the condition is exploitable.
- **Potential vulnerability:** A static or heuristic code match that requires manual review and runtime context.
- Filter findings by classification, severity, and status. Findings can be marked Open, Reviewing, Resolved, or False Positive.
- Finding details include the observed evidence, severity, recommended remediation, and—where available—configuration examples and documentation links.

## AI Security Translator

- Use the configured local Ollama model to explain a finding's evidence, possible impact, severity, and remediation steps.
- The default model is `qwen2.5-coder:3b`; another locally installed model can be selected in Settings.
- AI output is advisory and is instructed to distinguish observed evidence from unverified impact. It does not replace scanner evidence or manual review.

## Guided Remediation and Verification

- Review suggested configuration examples and relevant documentation for supported website findings.
- Adapt examples to the application's framework and test configuration changes before deployment.
- Run a new, explicitly confirmed website scan to verify a fix. The new scan is saved to history for comparison.

## Source Code and Software Scanning

- Scan a ZIP archive, multiple individual source files, a selected folder, or a pasted code snippet.
- ZIP inspection is bounded and performed in memory; source code is never executed.
- Static checks look for common risky code patterns and exposed secrets. ZIP scans also identify dependency manifests and parse supported package lists.
- Direct file/folder uploads support up to 50 files and 5 MB combined. ZIP uploads have separate archive limits shown in the scanner.
- The snippet inspector is intended for fast, focused review of a function or short file. It reports matching lines and evidence; it does not validate runtime behavior or prove exploitability.

## Managed Project Workspaces and Patch Review

- Create a persistent managed copy of supported source files by uploading files or a ZIP archive. Projects can be browsed and scanned again without re-uploading.
- Project uploads accept up to 50 non-empty UTF-8 source/manifest files, 1 MB per file, and 5 MB combined. ZIP input is capped at 20 MB compressed, 500 entries, 10 MB uncompressed, and the same 5 MB combined supported-file limit. Unsafe paths, duplicate entries, symlinks, encrypted entries, and unsupported file types are rejected or excluded.
- Managed project files are stored locally outside the repository by default (`%LOCALAPPDATA%\Hackend\projects` on Windows or `~/.local/share/Hackend/projects` elsewhere). Set `HACKEND_PROJECTS_DIR` to choose another storage directory. If `HACKEND_DB` is set, the default project directory is next to that database.
- Code suggestions are saved as reviewable patches. Approving a patch explicitly updates only the managed project copy; stale patches are rejected, and an approved patch can be reverted only if the file has not changed since approval. Patch suggestions are not applied automatically.
- The optional OpenCode investigation asks a local OpenCode server to review finding evidence in Plan mode. It is disabled unless OpenCode is running at the default `http://127.0.0.1:4096` or a loopback-only `OPENCODE_URL` is configured. `OPENCODE_PASSWORD` can provide server authentication. The integration sends the selected finding and managed project directory to that local service; it blocks shell commands and file edits, and only allows explicit approval of read-only permission requests.

## AI Control Center

- Discover available models from Ollama, Magnitude, or a custom OpenAI-compatible provider. Provider endpoints must use loopback addresses. Provider inventory settings are stored in the browser; API credentials are not stored there.
- Assign models to Security Analyst, Code Reviewer, Second Opinion, and Report Writer roles. Finding analysis and scan explanations use assignments when configured and retain their existing defaults otherwise.
- Run a repeatable model benchmark against the built-in training-code lab and compare stored benchmark results. It measures rule-detection accuracy, false-positive rate, and valid-JSON reliability; it is a small, synthetic evaluation rather than a general model-quality or security guarantee.
- Review inference latency and approximate token throughput in the local telemetry view. Token counts are estimates when provider-reported usage is unavailable.

## Continuous Improvement and Reports

- SQLite stores scan history and normalized findings.
- Website scan comparisons use the preceding scan for the same URL and list newly detected, resolved, and repeated findings, along with tracked configuration changes.
- Export scan reports as PDF, Markdown, or JSON.

## Vulnerability and Dependency Intelligence

- The Vulnerability Lab provides sample code targets, explanations of common security issues, remediation examples, and custom threat entries.
- Correlate findings to CWE/OWASP categories.
- Search the NIST NVD for CVEs and check package versions with OSV.dev.
- The AI & Hugging Face area supports local model discovery, provider checks, and model safety/hardware compatibility information.

## Safety Notes

- Only assess websites, files, and archives you own or are explicitly authorized to inspect.
- Website targets must resolve to public IP addresses; local/private targets are rejected.
- AI inference endpoints are restricted to loopback addresses.
- Scanner results are advisory. Review findings in context before making security or deployment decisions.
