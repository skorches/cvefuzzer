# Initial static analysis adapter

Run `cvefuzz static PATH --semgrep /absolute/path/to/semgrep --output .cvefuzz/static.json --html .cvefuzz/static.html`. Install a trusted Semgrep CE executable separately on a supported system. Native Windows execution with Semgrep 1.187.0 is validated against positive and negative Python, JavaScript, TypeScript, and Go fixtures. Validation also covers a rescan with explicit suppressions. Linux execution remains untested.

Ruleset **4** contains seven API-use rules and one Python taint rule. All eight produce low-confidence static warnings. API-use rules can match constant expressions and miss indirect calls. The taint rule uses Semgrep CE's local data-flow analysis. CVEFuzz ships original rules under CC0-1.0 and uses Semgrep CE under its separate LGPL-2.1 license. [CC0-1.0 terms](https://creativecommons.org/publicdomain/zero/1.0/) · [Semgrep taint analysis](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)

| Rule ID suffix | Languages | Matches | Review/remediation |
| --- | --- | --- | --- |
| `dynamic-eval` (separate Python and JavaScript rule IDs) | Python, JS, TS | `eval(value)` | Review the evaluated value; replace dynamic evaluation when possible. CWE-95. |
| `python.subprocess-shell` | Python | `subprocess.run`, `Popen`, `call`, `check_call`, `check_output` with literal `shell=True` | Prefer argument arrays and `shell=False`; inspect untrusted command inputs. CWE-78. |
| `python.requests-no-verify` | Python | Requests `get`, `post`, `put`, `patch`, `delete`, `head`, `options`, `request` with literal `verify=False` | Enable verification or supply a trusted CA bundle. CWE-295. |
| `javascript.innerhtml-assignment` | JS, TS | Assignment to `.innerHTML` | Prefer `textContent` for text; review HTML sanitization where markup is required. CWE-79. |
| `python.environment-secret-logging` | Python | Credential-like environment value flowing to a positional argument of `logging.debug`, `info`, `warning`, `error`, `exception`, or `critical` | Omit the value from logs. Log a fixed status or a non-sensitive identifier. CWE-532. |
| `go.tls-skip-verify` | Go | `crypto/tls.Config` composite literal with `InsecureSkipVerify: true` | Keep default certificate and hostname verification enabled. Configure `RootCAs` for a private CA and review any custom verification. CWE-295. |
| `go.tls-legacy-min-version` | Go | `crypto/tls.Config` composite literal with `MinVersion` set to `VersionTLS10` or `VersionTLS11` from the same package | Set `MinVersion` to `tls.VersionTLS12` or `tls.VersionTLS13`. CWE-327. |

All IDs have the `cvefuzz.` prefix. Reports use each rule's own message, remediation, CWE reference, and ruleset version. CWE references describe the potential weakness category. Constant or sanitized HTML assignments and constant shell commands can generate warnings. Computed flags, Requests sessions, and indirect calls are outside these explicit API-use patterns. The HTML rule matches assignments. Fixtures validate all five subprocess APIs, all eight Requests APIs, enabled/default/custom-CA verification, explicit/default shell settings, and HTML reads and text assignments.

The logging rule recognizes literal keys in `os.getenv`, `os.environ.get`, and `os.environ[...]`. It looks for case-insensitive names ending in `API_KEY`, `ACCESS_TOKEN`, `AUTH_TOKEN`, `PASSWORD`, `CLIENT_SECRET`, or `SECRET_KEY`, optionally following an underscore-separated prefix. Coverage is limited to local flows to the listed module-level logging methods. Logger instances, logging wrappers, dynamic keys, and keyword logging arguments are outside that scope. Variable names are heuristic, and the rule has no sanitizer model. [Python environment access](https://docs.python.org/3/library/os.html#os.getenv) · [Python logging](https://docs.python.org/3/library/logging.html) · [CWE-532](https://cwe.mitre.org/data/definitions/532.html)

The Go rules cover value and pointer composite literals with default or aliased `crypto/tls` imports. Go's default TLS settings, runtime configuration changes, numeric versions, and dot imports are outside the rule scope. Go files, including `*_test.go`, are scanned as source. [Go TLS configuration](https://pkg.go.dev/crypto/tls#Config) · [TLS 1.0 and 1.1 deprecation](https://www.rfc-editor.org/rfc/rfc8996)

On Windows Semgrep 1.187.0, the nine fixture files produce 28 expected warnings at their specified locations. The Python logging cases cover direct reads, assignments, f-strings, and format arguments. The Go cases verify both TLS rules, default and modern TLS settings, and packages with the same `tls` name. The fixtures are used only as scanner inputs.

The API concerns follow the [Python subprocess security considerations](https://docs.python.org/3/library/subprocess.html#security-considerations), [Requests TLS verification documentation](https://requests.readthedocs.io/en/stable/user/advanced/#ssl-cert-verification), and [MDN innerHTML security considerations](https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML#security_considerations).

Source bytes are checked against inventory hashes and copied into the ignored scan artifact directory. The snapshot contains supported source copies and an empty CVEFuzz-owned `.semgrepignore` so Semgrep's built-in test exclusions do not override the inventory. Inline `nosemgrep` suppressions are disabled. `--exclude DIRECTORY_NAME` uses the inventory directory-basename exclusions. Custom rule configuration remains deferred. Source copies and raw scanner outputs may contain sensitive code; manage `.cvefuzz` artifacts accordingly.

To suppress a reviewed warning, copy its fingerprint from the current JSON report into an explicitly selected JSON file:

```json
[
  {"fingerprint": "<64 lowercase hex characters from the current finding>", "reason": "Reviewed: constant expression used only by this fixture"}
]
```

Pass `--suppressions path/to/suppressions.json` to `static`. No file is auto-discovered. Every record requires exactly `fingerprint` and a nonempty `reason`; duplicate fingerprints, wildcards, and invalid records are rejected before analyzer execution. Matching warnings move from `findings` to `suppressed_findings`, retaining full normalized evidence and the supplied reason in JSON, HTML, and SQLite. Raw Semgrep output remains unchanged. The report configuration retains the applied fingerprint/reason mapping. Exit finding policy counts active warnings; suppressions never hide operational/coverage errors. Unmatched entries make the scan incomplete (exit 2), so stale reviews must be removed or renewed.

Static fingerprints bind the rule ID, ruleset version, file path, whole-file content hash, and source range. Any edit to a file invalidates its prior static suppressions, so changed code at the same location requires a fresh review. Upgrading to ruleset 4 also invalidates prior static suppressions. Regenerate the report and review them again. Older saved reports may omit the optional `suppressed_findings` field.

The adapter sets local JSON rules, CE-only mode, metrics off, version checks off, one job, a 10-second per-rule/file timeout, a 512 MB engine memory setting, and a configurable whole CLI timeout (default 120 seconds, plus up to 15 seconds for version detection). It accepts at most 1000 source files, 1 MB per file, and 20 MB total. These are adapter/engine controls, not an OS sandbox: hard process-tree CPU, memory, and output-storage enforcement is not implemented. Captured output is not size-bounded. No repository source, dependency installers, or build scripts are executed.

Reports record engine version and license, rule ID, license and version, severity source, source range, confidence, and `analysis_mode` (`search` or `taint`). Both modes use the `static-warning` evidence label. The `dataflow` field preserves a trace when the engine supplies one. Semgrep CE 1.187.0 logged-out JSON omits traces, so `dataflow` is `null` in that configuration. [Semgrep 1.187.0 JSON output](https://raw.githubusercontent.com/semgrep/semgrep/v1.187.0/src/osemgrep/reporting/Cli_json_output.ml)

Tool failure, timeout, malformed output, changed or oversized files, unsupported recognized source languages, and unconfirmed file coverage make the scan incomplete. Unknown file types remain visible in inventory without analysis. Exit codes are 0 for a completed check without warnings (or `--fail-on never`), 1 for warnings, and 2 for incomplete/error; `--fail-on never` does not hide errors. Dependency analysis and fuzzing remain skipped in a `static` run.

| Language | Inventory | Dependencies | Static adapter | Reachability/build/fuzzing |
| --- | --- | --- | --- | --- |
| Python | Yes | Plain pinned requirements | Eval, subprocess shell, Requests TLS, environment values in logs (Windows 1.187.0 validated) | No |
| JavaScript/TypeScript | Yes | npm v2/v3 bounded provenance | Eval, innerHTML assignment; Windows 1.187.0 validated | No |
| Go | Yes | Explicitly unsupported | TLS configuration (Windows 1.187.0 validated) | No |
| C/C++, Java, Rust | Yes | Explicitly unsupported | Explicitly unsupported | No |

To run the two opt-in live fixture tests, set `CVEFUZZ_SEMGREP` to a trusted Semgrep executable and run `python -m unittest discover -s tests -v`. The deterministic adapter tests also run without this variable.

Contracts checked against the [Semgrep CLI reference](https://docs.semgrep.dev/cli-reference), [rule testing guide](https://docs.semgrep.dev/writing-rules/testing-rules), and [Semgrep engine terms](https://semgrep.dev/legal/terms). Broader language/rule support and live acceptance are separate remaining work.
