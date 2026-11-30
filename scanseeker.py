#!/usr/bin/env python3
"""ScanSeeker — a free, local-first security scanner CLI.

ScanSeeker scans code (a file, a directory, a repo, or a git diff) for
security bugs, validates each finding with file/line evidence, suggests a
patch, verifies the fix by re-scanning, drafts a SECURITY.md, summarises a
threat model, and exports findings as SARIF / JSON / CSV. It also imports
third-party findings from a simple JSON file.

Everything runs locally with a deterministic rules engine — no API key, no
account, no network calls at runtime. An optional ``--ai`` mode can ask a
local Ollama model for a second opinion; it is never required and the tool
works fully without it.

> **AUTHORIZED USE ONLY — scan only code you own or have written
> permission to test.** A clean scan does **not** mean the code is safe.

Credit: ScanSeeker is an original, from-scratch reimplementation of the
*idea* behind `openai/codex-security
<https://github.com/openai/codex-security>`_ (Apache-2.0, TypeScript,
14,487 stars) — a CLI + SDK that finds, validates and fixes
vulnerabilities in code. No code was copied from it. The upgrade ScanSeeker
makes: the original is locked to a paid OpenAI API key / login, while
ScanSeeker is free and local-first — a deterministic offline rules engine
is the core, with an optional local-model (Ollama) second opinion.
"""

import argparse
import csv
import difflib
import io
import json
import os
import re
import subprocess
import sys
import urllib.request
import urllib.error
from dataclasses import dataclass, field, asdict

VERSION = "1.0.0"
TOOL_NAME = "ScanSeeker"
ORIGINAL_URL = "https://github.com/openai/codex-security"

AUTH_NOTE = (
    "AUTHORIZED USE ONLY — scan only code you own or have written "
    "permission to test."
)

# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


@dataclass
class Finding:
    """One validated security finding."""

    rule_id: str
    name: str
    severity: str
    cwe: str
    owasp: str
    file: str
    line: int
    column: int
    snippet: str
    evidence: str
    confidence: str  # high / medium / low
    fix: str
    status: str = "open"  # open | fixed | remaining | new
    source: str = "scanseeker"

    def key(self):
        return (self.rule_id, self.file, self.line)

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, data):
        known = {f.name for f in cls.__dataclass_fields__.values()}
        clean = {k: v for k, v in data.items() if k in known}
        return cls(**clean)


# ---------------------------------------------------------------------------
# Deterministic rules engine
# ---------------------------------------------------------------------------
#
# Each rule is a dict:
#   id, name, cwe, owasp, severity, description, fix, extensions,
#   patterns: list of (regex, evidence-template, confidence, fix-old->new)
# A pattern may also carry an ``auto_fix`` pair (old regex, replacement)
# used by ``patch --apply`` — only for unambiguous, safe replacements.
#
# ``tainted`` is a list of regexes that mark a line as user-controlled
# input. A sink hit on a tainted line (or on a variable that was assigned
# from a tainted source earlier in the same file) is reported with high
# confidence; a bare sink with no visible user input is still reported,
# at medium confidence, because the call itself is dangerous.

TAINTED_SOURCES = [
    r"request\.(args|form|values|data|json|cookies|headers|files|query_string)",
    r"request\.get_data\(",
    r"input\s*\(",
    r"sys\.argv",
    r"os\.environ",
    r"flask\.request\.",
    r"req\.(body|query|params|headers)",
    r"process\.argv",
    r"document\.location",
    r"location\.search",
    r"window\.location",
    r"$_GET",
    r"$_POST",
    r"$_REQUEST",
    r"$_COOKIE",
    r"prompt\s*\(",
]

TAINTED_RE = re.compile("|".join(TAINTED_SOURCES))

# Assignment of a tainted value to a variable, e.g. ``name = request.args['x']``
TAINT_ASSIGN_RE = re.compile(
    r"(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\+=)\s*.*?(?:"
    + "|".join(TAINTED_SOURCES)
    + r")"
)


def _rule(rule_id, name, cwe, owasp, severity, description, fix,
          extensions, patterns, guard=None):
    return {
        "id": rule_id, "name": name, "cwe": cwe, "owasp": owasp,
        "severity": severity, "description": description, "fix": fix,
        "extensions": extensions, "patterns": patterns, "guard": guard,
    }


def _parameterised_query_guard(line):
    """True when the line is a parameterised query, not string-built SQL.

    ``cursor.execute("SELECT ... WHERE id = %s", (user_id,))`` passes the
    values as a separate argument — that is the safe pattern, so the
    SQL-injection rule must not fire on it.
    """
    return bool(re.search(r"[\"']\s*,\s*\(", line)
                and ("%s" in line or "%(" in line))


RULES = [
    _rule(
        "SC-001", "Server-Side Template Injection (SSTI)", "CWE-94",
        "A03:2021 Injection", "high",
        "A template is rendered from a string that can contain user input. "
        "An attacker can inject template syntax and execute code server-side.",
        "Never render a template from user input. Use a fixed template file "
        "with render_template() and pass user data as variables only. If a "
        "dynamic template is unavoidable, render it in a sandbox with no "
        "access to Python internals.",
        {".py", ".html", ".jinja", ".jinja2"},
        [
            (r"render_template_string\s*\(\s*(f[\"']|.*\+|.*%|.*\.format\()",
             "template string built from user data", "high", None),
            (r"render_template_string\s*\(",
             "render_template_string called (check the argument)",
             "medium", None),
            (r"Template\s*\(\s*.*(?:request|input|argv)",
             "Template() built from user-controlled input", "high", None),
            (r"jinja2\.Template\s*\(",
             "raw jinja2.Template used (no sandbox)", "medium", None),
            (r"from_string\s*\(.*(?:request|input|argv)",
             "template built from user-controlled input", "high", None),
        ],
    ),
    _rule(
        "SC-002", "SQL Injection", "CWE-89",
        "A03:2021 Injection", "high",
        "SQL is built by string formatting / concatenation with user input "
        "instead of parameterised queries. An attacker can alter the query.",
        "Use parameterised queries (placeholders) and never interpolate "
        "user input into SQL: cursor.execute(\"SELECT ... WHERE id = %s\", "
        "(user_id,)). Validate identifiers against an allow-list.",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"},
        [
            (r"(execute|executemany|query|raw)\s*\(\s*f[\"']",
             "SQL built with an f-string", "high", None),
            (r"(execute|executemany|query|raw)\s*\(\s*[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*\+",
             "SQL built by string concatenation", "high", None),
            (r"(execute|executemany|query|raw)\s*\(\s*[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*%",
             "SQL built with % formatting", "high", None),
            (r"(execute|executemany|query|raw)\s*\(\s*[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*\.format\s*\(",
             "SQL built with .format()", "high", None),
            (r"(execute|query)\s*\(\s*[\"'].*(?:SELECT|INSERT|UPDATE|DELETE)\b",
             "SQL executed from a plain string literal", "medium", None),
        ],
        guard=_parameterised_query_guard,
    ),
    _rule(
        "SC-003", "Cross-Site Scripting (XSS)", "CWE-79",
        "A03:2021 Injection", "medium",
        "User-controlled data is written into HTML / the DOM without "
        "escaping, letting an attacker run JavaScript in a victim's browser.",
        "Escape output for the context it lands in (HTML-encode text, "
        "JS-encode in scripts), use textContent instead of innerHTML, and "
        "set a Content-Security-Policy. In React, never use "
        "dangerouslySetInnerHTML with untrusted data.",
        {".py", ".js", ".ts", ".jsx", ".tsx", ".html", ".php"},
        [
            (r"innerHTML\s*=.*(?:request|input|location|document\.|user|data)",
             "innerHTML assigned from user-controlled data", "high", None),
            (r"innerHTML\s*=",
             "innerHTML assignment (check the source)", "medium", None),
            (r"document\.write\s*\(.*(?:request|input|location|user)",
             "document.write with user-controlled data", "high", None),
            (r"dangerouslySetInnerHTML",
             "dangerouslySetInnerHTML bypasses React escaping", "medium",
             None),
            (r"Markup\s*\(.*(?:request|input|user|format)",
             "Markup() marks untrusted data as safe HTML", "high", None),
            (r"\|\s*safe\b",
             "Jinja 'safe' filter disables auto-escaping", "medium", None),
        ],
    ),
    _rule(
        "SC-004", "Server-Side Request Forgery (SSRF)", "CWE-918",
        "A10:2021 SSRF", "high",
        "The server fetches a URL that the user controls. An attacker can "
        "make the server reach internal services or cloud metadata.",
        "Never fetch a user-supplied URL directly. Validate it against an "
        "allow-list of hosts/schemes, block private/reserved IP ranges and "
        "localhost, disable redirects to internal hosts, and set a timeout.",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"},
        [
            (r"(?:requests|httpx)\.(?:get|post|put|delete|head|patch)\s*\(\s*.*(?:request|input|argv|url\s*=)",
             "outbound request to a user-controlled URL", "high", None),
            (r"urlopen\s*\(\s*[^)]*(?:request|input|argv)",
             "urlopen() with user-controlled URL", "high", None),
            (r"(?:requests|httpx)\.(?:get|post|put|delete|head)\s*\(\s*url\s*[,)]",
             "requests call with a variable named 'url' (check its source)",
             "medium", None),
            (r"(?:fetch|axios)\s*(?:\.(?:get|post))?\s*\(\s*.*(?:request|input|argv)",
             "fetch/axios call with user-controlled URL", "high", None),
        ],
    ),
    _rule(
        "SC-005", "Path Traversal", "CWE-22",
        "A01:2021 Broken Access Control", "high",
        "A file path is built from user input without validation, so an "
        "attacker can read or write files outside the intended directory.",
        "Resolve the path and check it stays inside the intended base "
        "directory (os.path.realpath + commonpath), strip '..' segments, "
        "and use an allow-list of file names/extensions.",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"},
        [
            (r"open\s*\(.*(?:request|input|argv|filename|path)",
             "open() with a user-controlled path", "medium", None),
            (r"(send_file|send_from_directory|FileResponse|res\.sendFile)\s*\(.*(?:request|input|argv|filename)",
             "file served from a user-controlled path", "high", None),
            (r"\.\./",
             "'..' path segment (traversal attempt or unsafe join)",
             "medium", None),
            (r"os\.path\.join\s*\(.*(?:request|input|argv)",
             "path joined from user-controlled input", "medium", None),
        ],
    ),
    _rule(
        "SC-006", "Command Injection", "CWE-78",
        "A03:2021 Injection", "critical",
        "User input reaches a shell command. An attacker can run arbitrary "
        "commands on the server.",
        "Never pass user input to a shell. Use subprocess.run() with a list "
        "of arguments and shell=False, and validate/allow-list the input. "
        "Remove os.system / os.popen / eval / exec entirely.",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".sh"},
        [
            (r"os\.system\s*\(.*(?:request|input|argv|\+|%|f[\"'])",
             "os.system() with user-controlled input", "high", None),
            (r"os\.system\s*\(",
             "os.system() used (shell command)", "medium", None),
            (r"subprocess\.(call|run|Popen|check_output)\s*\(.*shell\s*=\s*True",
             "subprocess with shell=True", "high", None),
            (r"os\.popen\s*\(",
             "os.popen() used (shell command)", "medium", None),
            (r"\beval\s*\(.*(?:request|input|argv)",
             "eval() on user-controlled input", "high", None),
            (r"\beval\s*\(",
             "eval() used (arbitrary code execution)", "medium", None),
            (r"\bexec\s*\(.*(?:request|input|argv)",
             "exec() on user-controlled input", "high", None),
            (r"child_process\.exec\s*\(",
             "child_process.exec() used (shell command)", "medium", None),
        ],
    ),
    _rule(
        "SC-007", "Hardcoded Secret / Credential", "CWE-798",
        "A07:2021 Identification and Authentication Failures", "high",
        "A password, API key, token or private key is written directly in "
        "the code, so anyone who reads the code (or the repo) gets it.",
        "Move secrets to environment variables or a secret manager and load "
        "them at runtime (os.environ.get(\"API_KEY\")). Rotate any secret "
        "that was ever committed.",
        {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb",
         ".php", ".yaml", ".yml", ".json", ".env", ".ini", ".cfg"},
        [
            (r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|pwd)\s*[:=]\s*[\"'][A-Za-z0-9_\-./+=]{8,}[\"']",
             "secret-looking value assigned in code", "high", None),
            (r"(?i)[\"']?(api[_-]?key|secret[_-]?key)[\"']?\s*\]\s*[:=]\s*[\"'][^\"']{8,}[\"']",
             "secret assigned via config/dict key in code", "high", None),
            (r"(?i)(aws_secret_access_key|private[_-]?key)\s*[:=]\s*[\"'][^\"']{8,}[\"']",
             "AWS / private key assigned in code", "high", None),
            (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
             "private key embedded in source", "critical", None),
            (r"(?i)Authorization\s*[:=]\s*[\"']Bearer [A-Za-z0-9_\-.]{16,}[\"']",
             "hardcoded Bearer token", "high", None),
        ],
    ),
    _rule(
        "SC-008", "Weak Cryptography", "CWE-327",
        "A02:2021 Cryptographic Failures", "medium",
        "Broken or weak crypto is used: MD5/SHA1 for passwords, DES/ECB, "
        "predictable randomness for tokens, or a hardcoded key/IV.",
        "Use a proper password hash (bcrypt/argon2/scrypt), AES-GCM with a "
        "random key and IV from the secrets module, and "
        "secrets.token_urlsafe() for tokens — never random.random().",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"},
        [
            (r"hashlib\.(md5|sha1)\s*\(",
             "MD5/SHA1 used (broken for passwords/integrity)", "medium",
             None),
            (r"(?i)(DES|3DES|RC4|ECB)\b",
             "weak cipher or mode (DES/RC4/ECB)", "medium", None),
            (r"random\.random\s*\(\)",
             "random.random() is not suitable for security tokens",
             "medium", None),
            (r"random\.randint\s*\(.*(?:token|secret|password|otp)",
             "predictable random used for a secret", "high", None),
            (r"(?i)(key|iv)\s*=\s*[\"'][A-Za-z0-9_\-+/=]{8,}[\"']",
             "hardcoded crypto key/IV", "high", None),
        ],
    ),
    _rule(
        "SC-009", "Insecure Deserialization", "CWE-502",
        "A08:2021 Software and Data Integrity Failures", "high",
        "Untrusted data is deserialized with a format that can execute "
        "code (pickle, unsafe YAML, marshal). An attacker can get code "
        "execution by sending a crafted payload.",
        "Never deserialize untrusted data with pickle/marshal. Use "
        "yaml.safe_load() for YAML and json.loads() for JSON, and validate "
        "the resulting object before use.",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"},
        [
            (r"pickle\.(loads|load|Unpickler)\s*\(",
             "pickle deserialization (arbitrary code execution)", "high",
             (r"pickle\.loads?\s*\(", "json.loads(")),
            (r"yaml\.load\s*\(.*\)",
             "yaml.load() without SafeLoader", "medium",
             (r"yaml\.load\s*\(", "yaml.safe_load(")),
            (r"yaml\.unsafe_load\s*\(",
             "yaml.unsafe_load() used", "high", None),
            (r"marshal\.loads?\s*\(",
             "marshal deserialization (arbitrary code execution)", "high",
             None),
            (r"ObjectInputStream",
             "Java deserialization (check the source of the stream)",
             "medium", None),
        ],
    ),
    _rule(
        "SC-010", "XML External Entity (XXE)", "CWE-611",
        "A05:2021 Security Misconfiguration", "high",
        "An XML parser is configured to resolve external entities, so an "
        "attacker can read local files or probe internal services.",
        "Use a parser that disables DTDs and external entities "
        "(defusedxml in Python, or set resolve_entities=False), and never "
        "parse untrusted XML with a default parser.",
        {".py", ".java", ".xml"},
        [
            (r"XMLParser\s*\(.*resolve_entities\s*=\s*True",
             "XML parser resolves external entities", "high", None),
            (r"etree\.XMLParser\s*\(\)",
             "lxml XMLParser with default settings (entities on)",
             "medium", None),
            (r"etree\.parse\s*\(.*(?:request|input|argv|data)",
             "XML parsed from user-controlled data", "medium", None),
            (r"DocumentBuilderFactory",
             "Java XML parsing (check DTD/external-entity settings)",
             "medium", None),
            (r"simplexml_load_string\s*\(.*(?:\$_|request|input)",
             "simplexml_load_string on user-controlled XML", "high", None),
        ],
    ),
    _rule(
        "SC-011", "Broken Authentication / Session Handling", "CWE-287",
        "A07:2021 Identification and Authentication Failures", "high",
        "Authentication or session handling is weak: JWTs accepted without "
        "verification, cookies without Secure/HttpOnly, TLS verification "
        "disabled, or a hardcoded session secret.",
        "Verify JWT signatures and expiry with a trusted library, set "
        "cookies Secure + HttpOnly + SameSite, never disable TLS "
        "verification, and store the session secret in the environment.",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"},
        [
            (r"jwt\.decode\s*\(.*verify\s*=\s*False",
             "JWT decoded without signature verification", "high", None),
            (r"jwt\.decode\s*\(.*options\s*=\s*\{[^}]*verify_signature[^}]*False",
             "JWT signature verification disabled", "high", None),
            (r"verify\s*=\s*False",
             "TLS certificate verification disabled", "high",
             (r"verify\s*=\s*False", "verify=True")),
            (r"verify=False",
             "TLS certificate verification disabled", "high",
             (r"verify=False", "verify=True")),
            (r"(?i)session[_-]?secret\s*[:=]\s*[\"'][^\"']{4,}[\"']",
             "hardcoded session secret", "high", None),
            (r"(?i)secret[_-]?key\s*[:=]\s*[\"'][A-Za-z0-9_\-]{8,}[\"']",
             "hardcoded Flask/Django SECRET_KEY", "high", None),
            (r"(?i)[\"']?secret[_-]?key[\"']?\s*\]\s*[:=]\s*[\"'][^\"']{8,}[\"']",
             "hardcoded SECRET_KEY assigned via config/dict key", "high",
             None),
            (r"set_cookie\s*\(.*secure\s*=\s*False",
             "cookie set without the Secure flag", "medium", None),
        ],
    ),
    _rule(
        "SC-012", "Insecure Default / Debug Mode", "CWE-489",
        "A05:2021 Security Misconfiguration", "medium",
        "Debug mode or an insecure default is left on, exposing stack "
        "traces, an interactive debugger, or verbose errors in production.",
        "Disable debug mode in production (DEBUG=False, app.run(debug=False)) "
        "and serve errors through a generic handler that leaks no internals.",
        {".py", ".js", ".ts", ".java", ".go", ".rb", ".php"},
        [
            (r"app\.run\s*\(.*debug\s*=\s*True",
             "Flask debug mode enabled", "high",
             (r"debug\s*=\s*True", "debug=False")),
            (r"DEBUG\s*=\s*True",
             "DEBUG=True left on", "medium",
             (r"DEBUG\s*=\s*True", "DEBUG=False")),
            (r"debug\s*=\s*True",
             "debug mode enabled", "medium",
             (r"debug\s*=\s*True", "debug=False")),
            (r"app\.listen\s*\(.*(?:0\.0\.0\.0)",
             "server bound to all interfaces (check it is intended)",
             "low", None),
        ],
    ),
]

RULE_BY_ID = {r["id"]: r for r in RULES}

# File types the scanner reads, and directories it always skips.
SCAN_EXTENSIONS = set()
for _r in RULES:
    SCAN_EXTENSIONS |= _r["extensions"]
SCAN_EXTENSIONS |= {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go",
                    ".rb", ".php", ".html", ".xml", ".yaml", ".yml",
                    ".json", ".sh", ".c", ".cpp", ".h", ".cs"}

SKIP_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv",
             "venv", ".tox", ".pytest_cache", "dist", "build", ".idea",
             ".vscode", "vendor", "target", ".next", "out"}

MAX_FILE_BYTES = 2 * 1024 * 1024  # skip files larger than 2 MB


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Scanner:
    """Walks paths and runs the deterministic rules engine."""

    def __init__(self, min_severity="low"):
        self.min_severity = min_severity
        self.findings = []
        self.files_scanned = 0
        self.lines_scanned = 0

    def _severity_ok(self, severity):
        return SEVERITY_ORDER[severity] <= SEVERITY_ORDER[self.min_severity]

    def scan_path(self, path):
        """Scan a file or a directory (recursively)."""
        if os.path.isfile(path):
            self._scan_file(path)
        elif os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in sorted(files):
                    self._scan_file(os.path.join(root, name))
        else:
            raise FileNotFoundError(f"path not found: {path}")
        return self.findings

    def _scan_file(self, path):
        ext = os.path.splitext(path)[1].lower()
        if ext not in SCAN_EXTENSIONS:
            return
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                return
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except (OSError, UnicodeError):
            return
        self.files_scanned += 1
        self.lines_scanned += len(lines)
        self._scan_lines(path, lines)

    def _scan_lines(self, path, lines, only_lines=None):
        """Run every applicable rule over the lines of one file.

        ``only_lines`` restricts reporting to a set of 1-based line numbers
        (used for diff scans).
        """
        ext = os.path.splitext(path)[1].lower()
        applicable = [r for r in RULES if ext in r["extensions"]]
        if not applicable:
            return
        tainted_vars = self._collect_tainted_vars(lines)
        for lineno, line in enumerate(lines, start=1):
            if only_lines is not None and lineno not in only_lines:
                continue
            for rule in applicable:
                if not self._severity_ok(rule["severity"]):
                    continue
                if rule.get("guard") and rule["guard"](line):
                    continue
                for pattern, evidence, confidence, auto_fix in rule["patterns"]:
                    match = re.search(pattern, line)
                    if not match:
                        continue
                    # Raise confidence when the line (or a variable in it)
                    # is user-controlled.
                    if TAINTED_RE.search(line):
                        confidence = "high"
                    elif any(v in line for v in tainted_vars):
                        confidence = "high"
                    finding = Finding(
                        rule_id=rule["id"],
                        name=rule["name"],
                        severity=rule["severity"],
                        cwe=rule["cwe"],
                        owasp=rule["owasp"],
                        file=path,
                        line=lineno,
                        column=match.start() + 1,
                        snippet=line.strip()[:200],
                        evidence=evidence,
                        confidence=confidence,
                        fix=rule["fix"],
                    )
                    self.findings.append(finding)
                    break  # one finding per rule per line

    @staticmethod
    def _collect_tainted_vars(lines):
        """Variables assigned from a user-controlled source in this file."""
        tainted = set()
        for line in lines:
            m = TAINT_ASSIGN_RE.search(line)
            if m:
                tainted.add(m.group("var"))
        return tainted

    def scan_diff(self, diff_text):
        """Scan only the added lines of a unified diff.

        Returns findings whose file/line refer to the new file.
        """
        findings = []
        current_file = None
        new_line = 0
        added = {}  # (file, line) -> line text
        for raw in diff_text.splitlines():
            line = raw.rstrip("\n")
            if line.startswith("+++ b/"):
                current_file = line[6:]
                continue
            if line.startswith("+++ "):
                current_file = line[4:]
                continue
            if line.startswith("@@"):
                m = re.search(r"\+(\d+)(?:,(\d+))?", line)
                if m:
                    new_line = int(m.group(1))
                continue
            if current_file is None:
                continue
            if line.startswith("+") and not line.startswith("+++"):
                added[(current_file, new_line)] = line[1:]
                new_line += 1
            elif line.startswith("-"):
                continue
            else:
                new_line += 1
        # Group added lines per file and run the engine on them.
        by_file = {}
        for (fname, lineno), text in sorted(added.items()):
            by_file.setdefault(fname, {})[lineno] = text
        for fname, lines_map in by_file.items():
            max_line = max(lines_map)
            lines = [lines_map.get(i, "") for i in range(1, max_line + 1)]
            sub = Scanner(min_severity=self.min_severity)
            sub._scan_lines(fname, lines, only_lines=set(lines_map))
            findings.extend(sub.findings)
            self.files_scanned += 1
            self.lines_scanned += len(lines)
        self.findings.extend(findings)
        return findings


def sort_findings(findings):
    return sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id),
    )


def dedupe_findings(findings):
    seen = set()
    out = []
    for f in findings:
        if f.key() not in seen:
            seen.add(f.key())
            out.append(f)
    return out

# ---------------------------------------------------------------------------
# Patch suggestions (scan -> validate -> patch -> verify)
# ---------------------------------------------------------------------------

def patch_text(finding, context_lines=None):
    """Build a unified-diff style patch suggestion for one finding."""
    rule = RULE_BY_ID.get(finding.rule_id)
    if rule is None:
        return None
    auto = None
    for pattern, _ev, _conf, auto_fix in rule["patterns"]:
        if re.search(pattern, finding.snippet):
            auto = auto_fix
            break
    header = (
        f"# {finding.rule_id} {finding.name} [{finding.severity}] "
        f"{finding.file}:{finding.line} ({finding.cwe})\n"
        f"# Evidence: {finding.evidence}\n"
        f"# Fix: {finding.fix}\n"
    )
    if auto is not None:
        old_re, new_text = auto
        new_line = re.sub(old_re, new_text, finding.snippet, count=1)
        body = (
            f"--- a/{finding.file}\n"
            f"+++ b/{finding.file}\n"
            f"@@ -{finding.line},1 +{finding.line},1 @@\n"
            f"-{finding.snippet}\n"
            f"+{new_line}\n"
        )
        return header + body, new_line
    # No safe one-line replacement: suggest the fix in words.
    body = (
        f"--- a/{finding.file} (manual fix needed)\n"
        f" {finding.line}: {finding.snippet}\n"
        f"# Suggested change: {finding.fix}\n"
    )
    return header + body, None


def generate_patches(findings):
    """Return a list of (finding, patch_text, new_line_or_None)."""
    out = []
    for f in sort_findings(findings):
        text, new_line = patch_text(f)
        out.append((f, text, new_line))
    return out


def apply_patches(findings, dry_run=True):
    """Apply only the safe one-line auto-fixes.

    Returns (applied, skipped) as lists of (finding, new_line).
    A fix is applied only when the exact line in the file still matches
    the finding's recorded snippet. Nothing else is ever rewritten.
    """
    applied, skipped = [], []
    by_file = {}
    for f in sort_findings(findings):
        by_file.setdefault(f.file, []).append(f)
    for path, file_findings in by_file.items():
        if not os.path.isfile(path):
            skipped.extend((f, None) for f in file_findings)
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines(keepends=True)
        changed = False
        for f in file_findings:
            _text, new_line = patch_text(f)
            if new_line is None:
                skipped.append((f, None))
                continue
            idx = f.line - 1
            if idx < 0 or idx >= len(lines):
                skipped.append((f, None))
                continue
            current = lines[idx].rstrip("\n")
            if current.strip() != f.snippet.strip():
                # The file changed since the scan — do not touch it.
                skipped.append((f, None))
                continue
            if not dry_run:
                ending = "\n" if lines[idx].endswith("\n") else ""
                lines[idx] = new_line + ending
                changed = True
            applied.append((f, new_line))
        if changed and not dry_run:
            with open(path, "w", encoding="utf-8") as fh:
                fh.writelines(lines)
    return applied, skipped


# ---------------------------------------------------------------------------
# Verify: re-scan and compare against a baseline findings file
# ---------------------------------------------------------------------------

def verify_against_baseline(paths, baseline_findings, min_severity="low"):
    """Re-scan ``paths`` and compare with a baseline.

    Returns (fixed, remaining, new) findings lists.
    """
    scanner = Scanner(min_severity=min_severity)
    for p in paths:
        scanner.scan_path(p)
    current = dedupe_findings(scanner.findings)
    base_keys = {f.key() for f in baseline_findings}
    current_keys = {f.key() for f in current}
    fixed = [f for f in baseline_findings if f.key() not in current_keys]
    remaining = [f for f in current if f.key() in base_keys]
    new = [f for f in current if f.key() not in base_keys]
    for f in fixed:
        f.status = "fixed"
    for f in remaining:
        f.status = "remaining"
    for f in new:
        f.status = "new"
    return fixed, remaining, new


# ---------------------------------------------------------------------------
# SECURITY.md draft
# ---------------------------------------------------------------------------

SECURITY_MD_TEMPLATE = """# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| {version} | :white_check_mark: |

## Reporting a Vulnerability

If you find a security vulnerability, **do not open a public issue**.
Email the maintainer privately with:

- a description of the vulnerability,
- steps to reproduce it,
- the affected version / commit,
- any proof-of-concept you have (please keep it minimal).

You should receive an acknowledgement within 3 working days. We will
coordinate a fix and a disclosure date with you before anything is
published.

## Scope

This policy covers the code in this repository only. Please do not test
systems you do not own or do not have written permission to test.

## Automated Checks

This repository is scanned with **ScanSeeker** (a free, local-first
security scanner). The scan covers: {rules}.

> Generated by ScanSeeker {version} — review and adapt this policy
> before publishing it. A scan is not a substitute for a manual review.
"""

SECURITY_MD_PLACEHOLDER_VERSION = "1.0.x"


def draft_security_md(project_name, version=SECURITY_MD_PLACEHOLDER_VERSION):
    rules = ", ".join(f"{r['id']} {r['name']}" for r in RULES)
    text = SECURITY_MD_TEMPLATE.format(version=version, rules=rules)
    return text.replace("# Security Policy",
                        f"# Security Policy — {project_name}", 1)


# ---------------------------------------------------------------------------
# Threat-model summary
# ---------------------------------------------------------------------------

ENTRY_POINT_PATTERNS = [
    (r"@app\.route|@router\.(get|post|put|delete)|add_url_rule", "HTTP route"),
    (r"def (get|post|put|delete|handle|main)\s*\(", "handler / entry point"),
    (r"socket\.|listen\s*\(|serve_forever|uvicorn\.run|app\.run", "network listener"),
    (r"argparse|sys\.argv", "CLI entry point"),
    (r"input\s*\(", "interactive input"),
]

DATA_STORE_PATTERNS = [
    (r"sqlite3|psycopg2|pymongo|mysql\.connector|sqlalchemy", "database"),
    (r"open\s*\(.*[\"']w[\"']", "file write"),
    (r"requests\.|httpx\.|urlopen", "outbound HTTP"),
    (r"pickle\.|yaml\.load|json\.load", "deserialization"),
    (r"subprocess|os\.system", "shell execution"),
]


def threat_model(paths, findings):
    """Summarise a threat model from the scanned code and findings."""
    assets = {"entry_points": set(), "data_stores": set()}
    scanned_files = set()
    for p in paths:
        if os.path.isfile(p):
            scanned_files.add(p)
        elif os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for name in files:
                    if os.path.splitext(name)[1].lower() in SCAN_EXTENSIONS:
                        scanned_files.add(os.path.join(root, name))
    for path in sorted(scanned_files):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        for pattern, label in ENTRY_POINT_PATTERNS:
            if re.search(pattern, text):
                assets["entry_points"].add(f"{label} ({os.path.basename(path)})")
        for pattern, label in DATA_STORE_PATTERNS:
            if re.search(pattern, text):
                assets["data_stores"].add(f"{label} ({os.path.basename(path)})")
    by_severity = {}
    by_rule = {}
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    top_threats = sorted(by_rule.items(), key=lambda kv: -kv[1])[:5]
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "files_scanned": len(scanned_files),
        "findings_total": len(findings),
        "by_severity": by_severity,
        "entry_points": sorted(assets["entry_points"]),
        "data_stores": sorted(assets["data_stores"]),
        "top_threats": [
            {"rule_id": rid, "name": RULE_BY_ID[rid]["name"], "count": n,
             "cwe": RULE_BY_ID[rid]["cwe"],
             "mitigation": RULE_BY_ID[rid]["fix"]}
            for rid, n in top_threats if rid in RULE_BY_ID
        ],
        "trust_boundaries": [
            "Internet <-> application (untrusted input: HTTP, CLI args)",
            "Application <-> data stores (database, files, outbound HTTP)",
            "Application <-> OS (shell, subprocess)",
        ],
    }


def format_threat_model(model):
    lines = [
        f"# Threat Model — ScanSeeker {model['version']}",
        "",
        f"Files scanned: {model['files_scanned']} | "
        f"Findings: {model['findings_total']}",
        "",
        "## Findings by severity",
    ]
    for sev in ("critical", "high", "medium", "low", "info"):
        if sev in model["by_severity"]:
            lines.append(f"- {sev}: {model['by_severity'][sev]}")
    lines += ["", "## Entry points (attack surface)"]
    lines += [f"- {e}" for e in model["entry_points"]] or ["- none detected"]
    lines += ["", "## Data stores"]
    lines += [f"- {d}" for d in model["data_stores"]] or ["- none detected"]
    lines += ["", "## Trust boundaries"]
    lines += [f"- {b}" for b in model["trust_boundaries"]]
    lines += ["", "## Top threats"]
    for t in model["top_threats"]:
        lines.append(f"- {t['rule_id']} {t['name']} ({t['cwe']}) x{t['count']}")
        lines.append(f"  Mitigation: {t['mitigation']}")
    if not model["top_threats"]:
        lines.append("- none — no findings")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Exporters: JSON / SARIF / CSV
# ---------------------------------------------------------------------------

def findings_report(findings, target):
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "target": target,
        "findings": [f.to_dict() for f in sort_findings(findings)],
    }


def to_sarif(findings, target):
    rules = []
    for r in RULES:
        rules.append({
            "id": r["id"],
            "name": r["name"],
            "shortDescription": {"text": r["description"]},
            "fullDescription": {"text": r["description"]},
            "help": {"text": r["fix"]},
            "properties": {"cwe": r["cwe"], "owasp": r["owasp"],
                           "severity": r["severity"]},
            "defaultConfiguration": {"level": SARIF_LEVEL[r["severity"]]},
        })
    results = []
    for f in sort_findings(findings):
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.name}: {f.evidence}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {
                        "startLine": f.line,
                        "startColumn": f.column,
                        "snippet": {"text": f.snippet},
                    },
                }
            }],
            "properties": {"cwe": f.cwe, "confidence": f.confidence,
                           "status": f.status, "fix": f.fix},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": TOOL_NAME,
                "version": VERSION,
                "informationUri": ORIGINAL_URL,
                "rules": rules,
            }},
            "invocations": [{
                "executionSuccessful": True,
                "toolExecutionNotifications": [],
            }],
            "results": results,
            "properties": {"target": target},
        }],
    }


def to_csv(findings):
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["rule_id", "name", "severity", "cwe", "owasp", "file",
                     "line", "column", "confidence", "status", "evidence",
                     "snippet", "fix"])
    for f in sort_findings(findings):
        writer.writerow([f.rule_id, f.name, f.severity, f.cwe, f.owasp,
                         f.file, f.line, f.column, f.confidence, f.status,
                         f.evidence, f.snippet, f.fix])
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Importer: third-party findings (simple JSON)
# ---------------------------------------------------------------------------
# Accepted shape:
#   {"findings": [{"rule": "SC-002", "file": "app.py", "line": 12,
#                  "severity": "high", "message": "..."}]}
# or a bare list of such objects. Unknown rule ids are kept with
# rule_id "EXT-001" (external finding) so nothing is silently dropped.

def import_findings(data):
    if isinstance(data, dict):
        items = data.get("findings", [])
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("expected a JSON object with a 'findings' list "
                         "or a bare list of findings")
    out = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("each finding must be a JSON object")
        rule_id = str(item.get("rule") or item.get("rule_id") or "EXT-001")
        rule = RULE_BY_ID.get(rule_id)
        out.append(Finding(
            rule_id=rule_id,
            name=rule["name"] if rule else str(item.get("name") or "External finding"),
            severity=str(item.get("severity") or "medium").lower(),
            cwe=rule["cwe"] if rule else str(item.get("cwe") or "CWE-unknown"),
            owasp=rule["owasp"] if rule else "",
            file=str(item.get("file") or "unknown"),
            line=int(item.get("line") or 0),
            column=int(item.get("column") or 1),
            snippet=str(item.get("snippet") or ""),
            evidence=str(item.get("message") or item.get("evidence") or ""),
            confidence=str(item.get("confidence") or "medium"),
            fix=rule["fix"] if rule else str(item.get("fix") or ""),
            source=str(item.get("source") or "external"),
        ))
    return out


# ---------------------------------------------------------------------------
# Optional local-model second opinion (Ollama — never required)
# ---------------------------------------------------------------------------

DEFAULT_AI_URL = "http://localhost:11434"
DEFAULT_AI_MODEL = "llama3.1"


def ai_review(findings, model=DEFAULT_AI_MODEL, base_url=DEFAULT_AI_URL,
              timeout=30):
    """Ask a local Ollama model to rank the findings.

    Returns a short text summary, or None when Ollama is unreachable.
    The deterministic scan results are never changed by this step.
    """
    if not findings:
        return "No findings to review."
    prompt = (
        "You are a security reviewer. Rank these static-analysis findings "
        "by real-world risk and say in one line each whether each is a true "
        "positive or a likely false positive. Keep the answer short.\n\n"
    )
    for f in sort_findings(findings)[:20]:
        prompt += (f"- {f.rule_id} {f.name} [{f.severity}] "
                   f"{f.file}:{f.line}: {f.snippet}\n")
    payload = json.dumps({
        "model": model,
        "prompt": prompt,
        "stream": False,
    }).encode("utf-8")
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            OSError, ValueError) as exc:
        sys.stderr.write(
            f"warning: local AI model unavailable ({exc}); "
            "continuing with deterministic results only.\n")
        return None
    return data.get("response", "").strip() or None

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def format_text(findings, target, scanner=None):
    lines = [f"{TOOL_NAME} {VERSION} — scan of {target}",
             f"{AUTH_NOTE}", ""]
    if scanner is not None:
        lines.append(f"Files scanned: {scanner.files_scanned} | "
                     f"Lines scanned: {scanner.lines_scanned}")
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{s}: {counts[s]}" for s in
                        ("critical", "high", "medium", "low", "info")
                        if s in counts)
    lines.append(f"Findings: {len(findings)}"
                 + (f" ({summary})" if summary else ""))
    lines.append("")
    if not findings:
        lines.append("No findings. This does not mean the code is safe — "
                     "review it manually too.")
        return "\n".join(lines) + "\n"
    for f in sort_findings(findings):
        lines.append(f"[{f.severity.upper()}] {f.rule_id} {f.name} "
                     f"({f.cwe}) — {f.file}:{f.line}")
        lines.append(f"  Evidence: {f.evidence} "
                     f"(confidence: {f.confidence})")
        lines.append(f"  Code: {f.snippet}")
        lines.append(f"  Fix: {f.fix}")
        lines.append("")
    return "\n".join(lines)


def load_findings_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict) and "findings" in data:
        return [Finding.from_dict(d) for d in data["findings"]]
    if isinstance(data, list):
        return [Finding.from_dict(d) for d in data]
    raise ValueError(f"unrecognised findings file: {path}")


def save_report(findings, target, fmt, output):
    if fmt == "json":
        text = json.dumps(findings_report(findings, target), indent=2)
    elif fmt == "sarif":
        text = json.dumps(to_sarif(findings, target), indent=2)
    elif fmt == "csv":
        text = to_csv(findings)
    else:  # text
        text = format_text(findings, target)
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text)
        return None
    return text


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _add_common_scan_args(p):
    p.add_argument("path", nargs="?", default=".",
                   help="file or directory to scan (default: current dir)")
    p.add_argument("--diff", metavar="FILE",
                   help="scan only the added lines of a unified diff file "
                        "('-' reads stdin)")
    p.add_argument("--git-diff", action="store_true",
                   help="scan the current unstaged git diff")
    p.add_argument("--format", choices=["text", "json", "sarif", "csv"],
                   default="text", help="output format (default: text)")
    p.add_argument("--output", metavar="FILE",
                   help="write the report to a file instead of stdout")
    p.add_argument("--severity", choices=list(SEVERITY_ORDER),
                   default="low", help="minimum severity to report")
    p.add_argument("--ai", action="store_true",
                   help="also ask a local Ollama model for a second opinion "
                        "(optional; needs Ollama running locally)")
    p.add_argument("--ai-model", default=DEFAULT_AI_MODEL,
                   help=f"Ollama model for --ai (default: {DEFAULT_AI_MODEL})")
    p.add_argument("--ai-url", default=DEFAULT_AI_URL,
                   help=f"Ollama base URL for --ai (default: {DEFAULT_AI_URL})")


def _run_scan(args):
    scanner = Scanner(min_severity=args.severity)
    target = args.path
    if args.diff:
        diff_text = (sys.stdin.read() if args.diff == "-"
                     else open(args.diff, "r", encoding="utf-8").read())
        scanner.scan_diff(diff_text)
        target = f"diff {args.diff}"
    elif args.git_diff:
        proc = subprocess.run(["git", "diff"], capture_output=True,
                              text=True, check=False)
        if proc.returncode != 0:
            sys.stderr.write("error: 'git diff' failed — are you in a git "
                             "repo?\n")
            return 2
        scanner.scan_diff(proc.stdout)
        target = "git diff"
    else:
        scanner.scan_path(args.path)
    findings = dedupe_findings(scanner.findings)
    text = save_report(findings, target, args.format, args.output)
    if text is not None:
        print(text, end="" if text.endswith("\n") else "\n")
    if args.output:
        print(f"Report written to {args.output} "
              f"({len(findings)} findings).")
    if args.ai:
        review = ai_review(findings, model=args.ai_model,
                           base_url=args.ai_url)
        if review:
            print("\n--- Local AI second opinion (Ollama) ---\n")
            print(review)
    return 0 if not findings else 1


def _run_validate(args):
    findings = load_findings_file(args.findings)
    scanner = Scanner(min_severity="info")
    checked = []
    for f in findings:
        rule = RULE_BY_ID.get(f.rule_id)
        if rule is None:
            f.evidence = (f.evidence + " [rule not in ScanSeeker — "
                          "external finding, not re-validated]")
            checked.append(f)
            continue
        if not os.path.isfile(f.file):
            f.evidence = f.evidence + " [file not found — cannot re-check]"
            checked.append(f)
            continue
        with open(f.file, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        if 1 <= f.line <= len(lines):
            line = lines[f.line - 1]
            hit = any(re.search(p, line)
                      for p, _e, _c, _a in rule["patterns"])
            f.evidence = (f.evidence +
                          (" [re-validated: pattern still present]"
                           if hit else
                           " [not reproduced on re-check — may be fixed]"))
            if not hit:
                f.status = "fixed"
        checked.append(f)
    print(format_text(checked, f"validation of {args.findings}"))
    return 0


def _run_patch(args):
    findings = load_findings_file(args.findings)
    patches = generate_patches(findings)
    if args.apply:
        applied, skipped = apply_patches(findings, dry_run=False)
        print(f"Applied {len(applied)} safe fix(es), "
              f"skipped {len(skipped)} (manual fix needed or file changed).")
        for f, new_line in applied:
            print(f"  FIXED {f.rule_id} {f.file}:{f.line} -> {new_line}")
        for f, _ in skipped:
            print(f"  SKIP  {f.rule_id} {f.file}:{f.line} — {f.fix}")
        return 0
    for _f, text, _new in patches:
        print(text)
    return 0


def _run_verify(args):
    baseline = load_findings_file(args.baseline)
    fixed, remaining, new = verify_against_baseline(
        args.path, baseline, min_severity=args.severity)
    print(f"Baseline: {len(baseline)} findings")
    print(f"Fixed: {len(fixed)} | Remaining: {len(remaining)} | "
          f"New: {len(new)}")
    for f in sort_findings(fixed):
        print(f"  FIXED     {f.rule_id} {f.file}:{f.line}")
    for f in sort_findings(remaining):
        print(f"  REMAINING {f.rule_id} {f.file}:{f.line} [{f.severity}]")
    for f in sort_findings(new):
        print(f"  NEW       {f.rule_id} {f.file}:{f.line} [{f.severity}]")
    if args.output:
        report = findings_report(remaining + new, " ".join(args.path))
        with open(args.output, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        print(f"Current findings written to {args.output}.")
    return 0 if not remaining and not new else 1


def _run_security(args):
    name = args.name or os.path.basename(os.path.abspath(args.path))
    text = draft_security_md(name)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"SECURITY.md draft written to {args.output} — review it "
              "before publishing.")
    else:
        print(text)
    return 0


def _run_threat_model(args):
    scanner = Scanner(min_severity=args.severity)
    for p in args.path:
        scanner.scan_path(p)
    findings = dedupe_findings(scanner.findings)
    model = threat_model(args.path, findings)
    if args.format == "json":
        text = json.dumps(model, indent=2)
    else:
        text = format_threat_model(model)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Threat model written to {args.output}.")
    else:
        print(text)
    return 0


def _run_export(args):
    findings = load_findings_file(args.input)
    text = save_report(findings, args.input, args.format, args.output)
    if text is not None:
        print(text, end="" if text.endswith("\n") else "\n")
    if args.output:
        print(f"Exported {len(findings)} findings to {args.output} "
              f"({args.format}).")
    return 0


def _run_import(args):
    with open(args.input, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    findings = import_findings(data)
    text = save_report(findings, args.input, args.format, args.output)
    if text is not None:
        print(text, end="" if text.endswith("\n") else "\n")
    if args.output:
        print(f"Imported {len(findings)} findings to {args.output}.")
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="scanseeker",
        description=f"{TOOL_NAME} {VERSION} — free, local-first security "
                    "scanner. Scan -> validate -> patch -> verify. "
                    f"{AUTH_NOTE}")
    p.add_argument("--version", action="version",
                   version=f"{TOOL_NAME} {VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a path, repo or diff")
    _add_common_scan_args(p_scan)
    p_scan.set_defaults(func=_run_scan)

    p_val = sub.add_parser("validate",
                           help="re-check findings in a findings JSON file "
                                "against the current code")
    p_val.add_argument("findings", help="findings JSON file (from scan)")
    p_val.set_defaults(func=_run_validate)

    p_patch = sub.add_parser("patch", help="suggest (or apply) patches for "
                             "findings in a findings JSON file")
    p_patch.add_argument("findings", help="findings JSON file (from scan)")
    p_patch.add_argument("--apply", action="store_true",
                         help="apply only the safe one-line auto-fixes; "
                              "everything else is printed, never rewritten")
    p_patch.set_defaults(func=_run_patch)

    p_verify = sub.add_parser("verify", help="re-scan and compare against a "
                              "baseline findings file (fixed/remaining/new)")
    p_verify.add_argument("baseline", help="baseline findings JSON file")
    p_verify.add_argument("path", nargs="+", default=["."],
                          help="paths to re-scan")
    p_verify.add_argument("--severity", choices=list(SEVERITY_ORDER),
                          default="low")
    p_verify.add_argument("--output", metavar="FILE",
                          help="write current findings (remaining+new) as JSON")
    p_verify.set_defaults(func=_run_verify)

    p_sec = sub.add_parser("security", help="draft a SECURITY.md for a project")
    p_sec.add_argument("path", nargs="?", default=".",
                       help="project directory (default: current dir)")
    p_sec.add_argument("--name", help="project name for the SECURITY.md")
    p_sec.add_argument("--output", metavar="FILE",
                       help="write to a file (default: stdout)")
    p_sec.set_defaults(func=_run_security)

    p_tm = sub.add_parser("threat-model", help="summarise a threat model for "
                          "a path")
    p_tm.add_argument("path", nargs="+", default=["."],
                      help="paths to analyse")
    p_tm.add_argument("--format", choices=["text", "json"], default="text")
    p_tm.add_argument("--severity", choices=list(SEVERITY_ORDER),
                      default="low")
    p_tm.add_argument("--output", metavar="FILE")
    p_tm.set_defaults(func=_run_threat_model)

    p_exp = sub.add_parser("export", help="convert a findings JSON file to "
                           "SARIF / JSON / CSV")
    p_exp.add_argument("input", help="findings JSON file")
    p_exp.add_argument("--format", choices=["json", "sarif", "csv"],
                       default="sarif")
    p_exp.add_argument("--output", metavar="FILE")
    p_exp.set_defaults(func=_run_export)

    p_imp = sub.add_parser("import", help="import third-party findings from "
                           "a simple JSON file and normalise them")
    p_imp.add_argument("input", help="JSON file with third-party findings")
    p_imp.add_argument("--format", choices=["text", "json", "sarif", "csv"],
                       default="text")
    p_imp.add_argument("--output", metavar="FILE")
    p_imp.set_defaults(func=_run_import)

    p_rules = sub.add_parser("rules", help="list the built-in detection rules")
    p_rules.set_defaults(func=_run_rules)
    return p


def _run_rules(_args):
    for r in RULES:
        print(f"{r['id']} [{r['severity']}] {r['name']} ({r['cwe']}, "
              f"{r['owasp']})")
        print(f"  {r['description']}")
        print(f"  Fix: {r['fix']}")
        print(f"  Files: {', '.join(sorted(r['extensions']))}")
    print(f"\n{len(RULES)} rules. {AUTH_NOTE}")
    return 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except FileNotFoundError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    except (ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
