# ScanSeeker

A free, local-first security scanner CLI. It scans code (a file, a
directory, a repo, or a git diff) for security bugs and runs the full
**scan → validate → patch → verify** loop — with **zero API cost, no API
key, and no network calls at runtime**.

> **AUTHORIZED USE ONLY — scan only code you own or have written
> permission to test.** A clean scan does **not** mean the code is safe.

## Credit

ScanSeeker is an original, from-scratch reimplementation of the *idea*
behind **[openai/codex-security](https://github.com/openai/codex-security)**
(Apache-2.0, TypeScript, 14,487 stars) — a CLI + SDK that finds,
validates and fixes vulnerabilities in code. No code or rules were copied
from it. The upgrade ScanSeeker makes:

- **Free/offline is the core, not an add-on.** The original is locked to a
  paid OpenAI API key / login; ScanSeeker runs a deterministic offline
  rules engine, so it costs nothing and works anywhere, including CI
  runners with no network.
- **Full loop in one tool:** scan → validate (re-check against current
  code) → patch (suggested diffs, with safe one-line auto-fixes) →
  verify (fixed / remaining / new against a baseline).
- **Extras the original charges for:** SECURITY.md drafting, a
  threat-model summary, SARIF / JSON / CSV export, and third-party
  findings import — all local and free.
- **Optional local AI:** `--ai` asks a local Ollama model for a second
  opinion. It is a bonus, never required; the deterministic engine is
  always the source of truth.

## Install

Requires Python 3.10+ and nothing else — standard library only.

```bash
git clone https://github.com/CyberBoy50/ScanSeeker.git
cd ScanSeeker
python3 scanseeker.py --help
```

## Usage

```bash
# Scan a file or directory (text report; exit 1 when findings exist)
python3 scanseeker.py scan app.py
python3 scanseeker.py scan ./my-project

# Scan only the added lines of a diff, or the current git diff
python3 scanseeker.py scan --diff changes.diff
python3 scanseeker.py scan --git-diff

# JSON / SARIF / CSV output (SARIF is for CI: GitHub code scanning, etc.)
python3 scanseeker.py scan --format json --output baseline.json ./my-project
python3 scanseeker.py scan --format sarif --output report.sarif ./my-project

# Only show high severity and above
python3 scanseeker.py scan --severity high ./my-project

# Re-check the findings in a report against the current code
python3 scanseeker.py validate baseline.json

# Print patch suggestions for every finding
python3 scanseeker.py patch baseline.json

# Apply ONLY the safe one-line auto-fixes (yaml.load -> safe_load,
# verify=False -> True, debug=True -> False, pickle.loads -> json.loads);
# everything else is printed, never rewritten
python3 scanseeker.py patch --apply baseline.json

# Verify the fixes: re-scan and compare with the baseline
python3 scanseeker.py verify baseline.json ./my-project

# Draft a SECURITY.md for a project
python3 scanseeker.py security --output SECURITY.md ./my-project

# Summarise a threat model (entry points, data stores, top threats)
python3 scanseeker.py threat-model ./my-project
python3 scanseeker.py threat-model --format json ./my-project

# Convert a findings file between formats
python3 scanseeker.py export --format sarif --output report.sarif baseline.json
python3 scanseeker.py export --format csv --output report.csv baseline.json

# Import third-party findings (simple JSON) and normalise them
python3 scanseeker.py import external-findings.json

# List the built-in rules
python3 scanseeker.py rules

# Optional local-model second opinion (needs Ollama running locally)
python3 scanseeker.py scan --ai ./my-project
python3 scanseeker.py scan --ai --ai-model llama3.1 ./my-project
```

## Example output

```text
$ python3 scanseeker.py scan app.py
ScanSeeker 1.0.0 — scan of app.py
AUTHORIZED USE ONLY — scan only code you own or have written permission to test.

Findings: 7 (high: 5, medium: 2)

[HIGH] SC-001 Server-Side Template Injection (SSTI) (CWE-94) — app.py:9
  Evidence: template string built from user data (confidence: high)
  Code: return render_template_string(f"<h1>Hello {name}</h1>")
  Fix: Never render a template from user input. ...

[HIGH] SC-002 SQL Injection (CWE-89) — app.py:14
  Evidence: SQL built by string formatting (confidence: high)
  Code: cursor.execute(f"SELECT * FROM users WHERE id = '{uid}'")
  Fix: Use parameterised queries (placeholders) ...

[HIGH] SC-009 Insecure Deserialization (CWE-502) — app.py:18
  Evidence: pickle deserialization (arbitrary code execution)
  Code: return pickle.loads(data)
  Fix: Never deserialize untrusted data with pickle/marshal. ...

[MEDIUM] SC-008 Weak Cryptography (CWE-327) — app.py:21
  Evidence: MD5/SHA1 used (broken for passwords/integrity)
  Code: return hashlib.md5(pw.encode()).hexdigest() == "abc123"
  Fix: Use a proper password hash (bcrypt/argon2/scrypt), ...
```

And the verify step after patching:

```text
$ python3 scanseeker.py verify baseline.json app.py
Baseline: 7 findings
Fixed: 2 | Remaining: 5 | New: 0
  FIXED     SC-009 app.py:18
  FIXED     SC-012 app.py:24
  REMAINING SC-001 app.py:9 [high]
  ...
```

## Rules (12, all deterministic — regex + context checks)

| ID | Rule | CWE | Severity |
|----|------|-----|----------|
| SC-001 | Server-Side Template Injection (SSTI) | CWE-94 | high |
| SC-002 | SQL Injection | CWE-89 | high |
| SC-003 | Cross-Site Scripting (XSS) | CWE-79 | medium |
| SC-004 | Server-Side Request Forgery (SSRF) | CWE-918 | high |
| SC-005 | Path Traversal | CWE-22 | high |
| SC-006 | Command Injection | CWE-78 | critical |
| SC-007 | Hardcoded Secret / Credential | CWE-798 | high |
| SC-008 | Weak Cryptography | CWE-327 | medium |
| SC-009 | Insecure Deserialization | CWE-502 | high |
| SC-010 | XML External Entity (XXE) | CWE-611 | high |
| SC-011 | Broken Authentication / Session Handling | CWE-287 | high |
| SC-012 | Insecure Default / Debug Mode | CWE-489 | medium |

How the engine works:

- **Regex + context, not just keywords.** A sink (e.g. `execute()`,
  `open()`, `requests.get()`) is reported with *high* confidence when
  the line — or a variable assigned from `request.*`, `input()`,
  `sys.argv`, `os.environ`, `$_GET`/`$_POST` and similar sources —
  is user-controlled. A bare dangerous call is still reported, at
  medium confidence, because the call itself is risky.
- **Parameterised queries are not flagged.** `cursor.execute("SELECT
  ... WHERE id = %s", (user_id,))` is recognised as the safe pattern
  and skipped; f-strings, concatenation, `%` formatting and
  `.format()` SQL are flagged.
- **Scanned file types:** Python, JS/TS, JSX/TSX, Java, Go, Ruby, PHP,
  HTML, XML, YAML, JSON, shell, C/C++, C#. Ignored: `.git`,
  `node_modules`, `__pycache__`, `.venv`, `dist`, `build`, and files
  over 2 MB.

## Third-party import format

```json
{
  "findings": [
    {"rule": "SC-002", "file": "app.py", "line": 12,
     "severity": "high", "message": "SQL injection in login handler"},
    {"rule": "CUSTOM-1", "file": "x.py", "line": 3,
     "severity": "low", "message": "custom check"}
  ]
}
```

A bare list of findings works too. Findings with an unknown rule id are
kept as external findings — nothing is silently dropped.

## Tests

71 unit tests, no network access (everything local, Ollama calls mocked):

```bash
python3 -m unittest discover -s tests -v
```

## Known limits

- **Static analysis only.** ScanSeeker reads code; it does not run it.
  It cannot see runtime data flow across files, frameworks that build
  queries dynamically, or vulnerabilities that only appear at runtime.
- **Regex-based, not a full parser.** Obfuscated or heavily
  meta-programmed code can be missed, and a few patterns (e.g. a plain
  string-literal SQL query) are reported at medium confidence for a
  human to check.
- **`patch --apply` is deliberately narrow.** Only unambiguous one-line
  replacements are applied, and only when the file still matches the
  scan exactly. Real fixes (SSTI, SQLi, secrets) need a human.
- **The `--ai` mode needs Ollama running locally** and only re-ranks
  findings; it never adds or removes deterministic findings.
- **A clean scan does not mean the code is safe.** Always review
  manually, especially authentication, authorisation and business logic.

## License

Apache-2.0 — Copyright (c) 2026 CyberBoy50. See `LICENSE`.
