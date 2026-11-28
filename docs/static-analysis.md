# Initial static analysis adapter

Run `cvefuzz static PATH --semgrep /absolute/path/to/semgrep --output .cvefuzz/static.json --html .cvefuzz/static.html`. Install a trusted Semgrep CE executable separately on a supported system; CVEFuzz does not install or bundle the analyzer. Native Windows execution with Semgrep 1.187.0 is validated against positive/negative Python, JavaScript, and TypeScript fixtures and a second scan with explicit suppressions. Linux execution remains untested.

The first rules flag `eval(...)` in Python, JavaScript, and TypeScript. They are intentionally broad, low-confidence API-use warnings: constant expressions can match, aliases can be missed, and no input flow or exploitability is established. This is a small adapter increment, not a general security ruleset. No registry rules are downloaded. These original CVEFuzz rule definitions are dedicated to the public domain under [CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/). Semgrep CE is separately licensed under LGPL-2.1; registry rules have separate terms and are not redistributed here.

Source bytes are checked against inventory hashes and copied into the ignored scan artifact directory. Only supported source copies are given to Semgrep; repository configuration and ignore files are not copied. Inline `nosemgrep` suppressions are disabled. `--exclude DIRECTORY_NAME` uses the inventory directory-basename exclusions. Custom rule configuration remains deferred. Source copies and raw scanner outputs may contain sensitive code; manage `.cvefuzz` artifacts accordingly.

To suppress a reviewed warning, copy its fingerprint from the current JSON report into an explicitly selected JSON file:

```json
[
  {"fingerprint": "<64 lowercase hex characters from the current finding>", "reason": "Reviewed: constant expression used only by this fixture"}
]
```

Pass `--suppressions path/to/suppressions.json` to `static`. No file is auto-discovered. Every record requires exactly `fingerprint` and a nonempty `reason`; duplicate fingerprints, wildcards, and invalid records are rejected before analyzer execution. Matching warnings move from `findings` to `suppressed_findings`, retaining full normalized evidence and the supplied reason in JSON, HTML, and SQLite. Raw Semgrep output remains unchanged. The report configuration retains the applied fingerprint/reason mapping. Exit finding policy counts active warnings; suppressions never hide operational/coverage errors. Unmatched entries make the scan incomplete (exit 2), so stale reviews must be removed or renewed.

Static fingerprints now bind the rule ID, ruleset version, file path, whole-file content hash, and source range. Any edit to that file invalidates its prior suppressions, including unrelated edits; this conservative behavior prevents changed code at the same location from inheriting an old suppression. Fingerprints from the initial position-only adapter also require a fresh report. Dependency fingerprints and advisory refresh behavior are unchanged. `suppressed_findings` is an additive optional scan-report field; older saved reports may omit it.

The adapter sets local JSON rules, CE-only mode, metrics off, version checks off, one job, a 10-second per-rule/file timeout, a 512 MB engine memory setting, and a configurable whole CLI timeout (default 120 seconds, plus up to 15 seconds for version detection). It accepts at most 1000 source files, 1 MB per file, and 20 MB total. These are adapter/engine controls, not an OS sandbox: hard process-tree CPU, memory, and output-storage enforcement is not implemented. Captured output is not size-bounded. No repository source, dependency installers, or build scripts are executed.

Reports record engine version/license, rule ID/license/version, severity source, source range, confidence, and any returned data-flow trace. Findings retain `static-warning` evidence labels. Tool failure, timeout, malformed output, changed or oversized files, unsupported recognized source languages, and unconfirmed file coverage make the scan incomplete. Unknown file types remain visible in inventory without analysis. Exit codes are 0 for a completed check without warnings (or `--fail-on never`), 1 for warnings, and 2 for incomplete/error; `--fail-on never` does not hide errors. Dependency analysis and fuzzing remain skipped in a `static` run.

| Language | Inventory | Dependencies | Static adapter | Reachability/build/fuzzing |
| --- | --- | --- | --- | --- |
| Python | Yes | Plain pinned requirements | Initial eval rule; Windows 1.187.0 validated | No |
| JavaScript/TypeScript | Yes | npm v2/v3 bounded provenance | Initial eval rule; Windows 1.187.0 validated | No |
| C/C++, Go, Java, Rust | Yes | Explicitly unsupported | Explicitly unsupported | No |

To run the opt-in positive/negative rule test, set `CVEFUZZ_SEMGREP` to a trusted Semgrep executable and run `python -m unittest discover -s tests -v`. The fixture code is generated locally and never executed. Without the environment variable this one test is skipped; deterministic adapter tests still run.

Contracts checked against the [Semgrep CLI reference](https://docs.semgrep.dev/cli-reference), [rule testing guide](https://docs.semgrep.dev/writing-rules/testing-rules), and [Semgrep engine terms](https://semgrep.dev/legal/terms). Broader language/rule support and live acceptance are separate remaining work.
