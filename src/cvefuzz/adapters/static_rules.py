"""Original CC0-1.0 static analysis rules."""

RULESET_VERSION = "4"


def rule(identifier, languages, message, remediation, cwe, **patterns):
    return {"id": identifier, "languages": languages, "message": message,
            "severity": "WARNING", "metadata": {"license": "CC0-1.0", "confidence": "LOW",
            "ruleset_version": RULESET_VERSION, "cwe": cwe, "remediation": remediation}, **patterns}


def go_tls_config(*config_patterns, default_patterns=()):
    # Match the import path as well as the qualifier to distinguish packages named tls.
    import_scope = 'package $PACKAGE\n...\nimport {}"crypto/tls"\n...'
    return {
        "options": {"constant_propagation": False},
        "pattern-either": [
            {"patterns": [
                {"pattern-inside": import_scope.format("")},
                {"pattern-not-inside": import_scope.format("$ALIAS ")},
                *(default_patterns or config_patterns),
                {"metavariable-regex": {"metavariable": "$TLS", "regex": "^tls$"}},
            ]},
            {"patterns": [
                {"pattern-inside": import_scope.format("$TLS ")},
                *config_patterns,
            ]},
        ],
    }


RULES = [rule(f"cvefuzz.{language}.dynamic-eval", languages,
              "Dynamic evaluation can execute code; review the origin of this value.",
              "Review the evaluated value and replace dynamic evaluation when possible.", "CWE-95",
              pattern="eval($VALUE)")
         for language, languages in (("python", ["python"]), ("javascript", ["javascript", "typescript"]))]

RULES += [
    rule("cvefuzz.python.subprocess-shell", ["python"],
         "A subprocess uses shell=True; review whether untrusted values enter the command.",
         "Prefer argument arrays with shell=False; validate inputs if a shell is required.", "CWE-78",
         **{"pattern-either": [{"pattern": f"subprocess.{function}(..., shell=True, ...)"}
                               for function in ("run", "Popen", "call", "check_call", "check_output")]}),
    rule("cvefuzz.python.requests-no-verify", ["python"],
         "Requests certificate verification is disabled for this call.",
         "Keep verification enabled; configure a trusted CA bundle for private certificates.", "CWE-295",
         **{"pattern-either": [{"pattern": f"requests.{function}(..., verify=False, ...)"}
                               for function in ("get", "post", "put", "patch", "delete", "head", "options", "request")]}),
    rule("cvefuzz.javascript.innerhtml-assignment", ["javascript", "typescript"],
         "An innerHTML assignment parses HTML; review the value's origin and sanitization.",
         "Prefer textContent for plain text; use reviewed sanitization when HTML is required.", "CWE-79",
         pattern="$ELEMENT.innerHTML = $VALUE"),
    rule(
        "cvefuzz.python.environment-secret-logging", ["python"],
        "A value from a credential-like environment variable can reach a logging argument.",
        "Omit the value from logs. Log a fixed status message or a non-sensitive identifier.",
        "CWE-532",
        mode="taint",
        **{
            "pattern-sources": [{
                "patterns": [
                    {"pattern-either": [
                        {"pattern": "os.getenv($NAME, ...)"},
                        {"pattern": "os.environ.get($NAME, ...)"},
                        {"pattern": "os.environ[$NAME]"},
                    ]},
                    {"metavariable-regex": {
                        "metavariable": "$NAME",
                        "regex": (r'''(?i)^["'](?:[a-z0-9]+_)*'''
                                  r'''(?:api_key|access_token|auth_token|password|client_secret|secret_key)["']$'''),
                    }},
                ],
                "exact": True,
            }],
            "pattern-sinks": [{
                "patterns": [
                    {"pattern": "logging.$LEVEL(..., $VALUE, ...)"},
                    {"metavariable-regex": {
                        "metavariable": "$LEVEL",
                        "regex": r"^(debug|info|warning|error|exception|critical)$",
                    }},
                    {"focus-metavariable": "$VALUE"},
                ],
                "exact": True,
            }],
        },
    ),
    rule("cvefuzz.go.tls-skip-verify", ["go"],
         "This Go TLS configuration disables default certificate and hostname verification.",
         "Keep standard verification enabled and set RootCAs when a private CA is required. Review any custom verification.",
         "CWE-295", **go_tls_config({"pattern": "$TLS.Config{..., InsecureSkipVerify: true, ...}"})),
    rule("cvefuzz.go.tls-legacy-min-version", ["go"],
         "This Go TLS configuration sets the minimum protocol version to TLS 1.0 or TLS 1.1.",
         "Set MinVersion to tls.VersionTLS12 or tls.VersionTLS13.",
         "CWE-327", **go_tls_config(
             {"pattern": "$TLS.Config{..., MinVersion: $QUALIFIER.$VERSION, ...}"},
             {"metavariable-regex": {"metavariable": "$VERSION", "regex": r"^VersionTLS1[01]$"}},
             {"metavariable-comparison": {"metavariable": "$QUALIFIER", "comparison": "str($TLS) == str($QUALIFIER)"}},
             # Match the full expression to keep Semgrep's import equivalences from rewriting its qualifier.
             default_patterns=(
                 {"pattern": "$TLS.Config{..., MinVersion: $VALUE, ...}"},
                 {"metavariable-regex": {"metavariable": "$VALUE", "regex": r"^tls\s*\.\s*VersionTLS1[01]$"}},
             ),
         )),
]
