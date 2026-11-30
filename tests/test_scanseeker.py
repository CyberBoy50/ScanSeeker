#!/usr/bin/env python3
"""Unit tests for ScanSeeker. No network access — everything is local.

Run:  python3 -m unittest discover -s tests -v
"""

import csv
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scanseeker as ss


def scan_snippet(code, filename="app.py", min_severity="info"):
    """Scan one snippet of code held in memory."""
    scanner = ss.Scanner(min_severity=min_severity)
    scanner._scan_lines(filename, code.splitlines())
    return scanner.findings


def rule_ids(findings):
    return {f.rule_id for f in findings}


class TestRulesFire(unittest.TestCase):
    def test_ssti_fstring(self):
        f = scan_snippet(
            'return render_template_string(f"<h1>Hello {name}</h1>")')
        self.assertIn("SC-001", rule_ids(f))
        self.assertEqual(f[0].severity, "high")

    def test_ssti_plain_call_medium(self):
        f = scan_snippet('return render_template_string("hello.html")')
        self.assertIn("SC-001", rule_ids(f))

    def test_sqli_fstring(self):
        f = scan_snippet(
            'cursor.execute(f"SELECT * FROM users WHERE id = \'{uid}\'")')
        self.assertIn("SC-002", rule_ids(f))

    def test_sqli_concat(self):
        f = scan_snippet(
            'cursor.execute("SELECT * FROM t WHERE id = \'" + uid + "\'")')
        self.assertIn("SC-002", rule_ids(f))

    def test_sqli_percent_format(self):
        f = scan_snippet(
            'cursor.execute("SELECT * FROM t WHERE id = \'%s\'" % uid)')
        self.assertIn("SC-002", rule_ids(f))

    def test_parameterised_query_is_clean(self):
        # The safe pattern must NOT fire.
        f = scan_snippet(
            'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))')
        self.assertNotIn("SC-002", rule_ids(f))

    def test_xss_innerhtml(self):
        f = scan_snippet('el.innerHTML = user_input', filename="app.js")
        self.assertIn("SC-003", rule_ids(f))

    def test_xss_dangerously_set(self):
        f = scan_snippet(
            '<div dangerouslySetInnerHTML={{__html: bio}} />',
            filename="app.jsx")
        self.assertIn("SC-003", rule_ids(f))

    def test_ssrf_user_url(self):
        f = scan_snippet(
            'requests.get(request.args.get("url"))')
        self.assertIn("SC-004", rule_ids(f))
        self.assertEqual(f[0].confidence, "high")

    def test_ssrf_plain_url_variable(self):
        f = scan_snippet('requests.get(url)')
        self.assertIn("SC-004", rule_ids(f))

    def test_path_traversal_open(self):
        f = scan_snippet('open(request.args.get("f"))')
        self.assertIn("SC-005", rule_ids(f))

    def test_path_traversal_dotdot(self):
        f = scan_snippet('path = "../etc/passwd"')
        self.assertIn("SC-005", rule_ids(f))

    def test_command_injection_os_system(self):
        f = scan_snippet('os.system("ls " + user_input)')
        self.assertIn("SC-006", rule_ids(f))
        self.assertEqual(f[0].severity, "critical")

    def test_command_injection_shell_true(self):
        f = scan_snippet('subprocess.run(cmd, shell=True)')
        self.assertIn("SC-006", rule_ids(f))

    def test_command_injection_eval(self):
        f = scan_snippet('eval(request.args.get("code"))')
        self.assertIn("SC-006", rule_ids(f))

    def test_hardcoded_secret(self):
        f = scan_snippet('api_key = "sk-1234567890abcdef"')
        self.assertIn("SC-007", rule_ids(f))

    def test_hardcoded_secret_config_key(self):
        f = scan_snippet('app.config["SECRET_KEY"] = "hardcoded-secret-12345"')
        self.assertIn("SC-007", rule_ids(f))

    def test_private_key(self):
        f = scan_snippet('KEY = "-----BEGIN RSA PRIVATE KEY-----"')
        self.assertIn("SC-007", rule_ids(f))

    def test_weak_crypto_md5(self):
        f = scan_snippet('hashlib.md5(pw.encode()).hexdigest()')
        self.assertIn("SC-008", rule_ids(f))

    def test_weak_crypto_random(self):
        f = scan_snippet('token = random.random()')
        self.assertIn("SC-008", rule_ids(f))

    def test_insecure_deserialization_pickle(self):
        f = scan_snippet('return pickle.loads(data)')
        self.assertIn("SC-009", rule_ids(f))

    def test_insecure_deserialization_yaml_load(self):
        f = scan_snippet('data = yaml.load(f)')
        self.assertIn("SC-009", rule_ids(f))

    def test_yaml_safe_load_is_clean(self):
        f = scan_snippet('data = yaml.safe_load(f)')
        self.assertNotIn("SC-009", rule_ids(f))

    def test_xxe_resolve_entities(self):
        f = scan_snippet(
            'parser = etree.XMLParser(resolve_entities=True)')
        self.assertIn("SC-010", rule_ids(f))

    def test_xxe_default_parser(self):
        f = scan_snippet('parser = etree.XMLParser()')
        self.assertIn("SC-010", rule_ids(f))

    def test_jwt_no_verify(self):
        f = scan_snippet('jwt.decode(token, verify=False)')
        self.assertIn("SC-011", rule_ids(f))

    def test_tls_verify_false(self):
        f = scan_snippet('requests.get(url, verify=False)')
        self.assertIn("SC-011", rule_ids(f))

    def test_debug_true(self):
        f = scan_snippet('app.run(debug=True)')
        self.assertIn("SC-012", rule_ids(f))

    def test_clean_code_no_findings(self):
        clean = '''
import hashlib, json, os, secrets, subprocess
import yaml

def get_user(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

def load_config(path):
    with open("config.yaml") as fh:
        return yaml.safe_load(fh)

def check(pw, stored):
    return hashlib.sha256(pw.encode()).hexdigest() == stored

def token():
    return secrets.token_hex(16)

def data(blob):
    return json.loads(blob)

def run():
    subprocess.run(["ls", "-l"], shell=False)
'''
        f = scan_snippet(clean)
        self.assertEqual(f, [], f"unexpected findings: {f}")

    def test_tainted_variable_raises_confidence(self):
        code = ('name = request.args.get("name")\n'
                'return render_template_string(name)')
        f = scan_snippet(code)
        self.assertIn("SC-001", rule_ids(f))
        self.assertEqual(f[0].confidence, "high")

    def test_finding_fields(self):
        f = scan_snippet('os.system("id")')
        self.assertEqual(len(f), 1)
        one = f[0]
        self.assertEqual(one.file, "app.py")
        self.assertEqual(one.line, 1)
        self.assertTrue(one.snippet.startswith("os.system"))
        self.assertTrue(one.cwe.startswith("CWE-"))
        self.assertTrue(one.fix)

    def test_severity_filter(self):
        code = ('os.system("id")\n'
                'x = hashlib.md5(b"a")\n')
        f = scan_snippet(code, min_severity="critical")
        self.assertEqual({x.rule_id for x in f}, {"SC-006"})
        f2 = scan_snippet(code, min_severity="low")
        self.assertIn("SC-008", rule_ids(f2))

    def test_one_finding_per_rule_per_line(self):
        f = scan_snippet('eval(os.system("id"))')
        self.assertEqual(len([x for x in f if x.rule_id == "SC-006"]), 1)


class TestScannerPaths(unittest.TestCase):
    def test_scan_directory_skips_ignored_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, ".git"))
            os.makedirs(os.path.join(tmp, "node_modules"))
            with open(os.path.join(tmp, ".git", "bad.py"), "w") as fh:
                fh.write('os.system("id")\n')
            with open(os.path.join(tmp, "node_modules", "bad.js"), "w") as fh:
                fh.write('eval("x")\n')
            with open(os.path.join(tmp, "good.py"), "w") as fh:
                fh.write('x = 1\n')
            scanner = ss.Scanner()
            scanner.scan_path(tmp)
            self.assertEqual(scanner.files_scanned, 1)
            self.assertEqual(scanner.findings, [])

    def test_scan_missing_path_raises(self):
        scanner = ss.Scanner()
        with self.assertRaises(FileNotFoundError):
            scanner.scan_path("/nonexistent/path/xyz")

    def test_scan_diff_only_added_lines(self):
        diff = (
            "diff --git a/app.py b/app.py\n"
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,2 +1,3 @@\n"
            " x = 1\n"
            "-os.system(\"old\")\n"
            "+os.system(\"new\")\n"
        )
        scanner = ss.Scanner()
        findings = scanner.scan_diff(diff)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].line, 2)
        self.assertIn("new", findings[0].snippet)

    def test_dedupe(self):
        f1 = ss.Finding("SC-006", "x", "critical", "CWE-78", "A03",
                        "a.py", 1, 1, "os.system(1)", "e", "high", "fix")
        f2 = ss.Finding("SC-006", "x", "critical", "CWE-78", "A03",
                        "a.py", 1, 1, "os.system(1)", "e", "high", "fix")
        self.assertEqual(len(ss.dedupe_findings([f1, f2])), 1)

    def test_sort_findings(self):
        low = ss.Finding("SC-008", "x", "medium", "CWE-327", "A02",
                         "a.py", 1, 1, "s", "e", "medium", "fix")
        crit = ss.Finding("SC-006", "x", "critical", "CWE-78", "A03",
                          "a.py", 2, 1, "s", "e", "high", "fix")
        self.assertEqual(ss.sort_findings([low, crit])[0].rule_id, "SC-006")


class TestPatchAndVerify(unittest.TestCase):
    def _findings_file(self, tmp, code='yaml.load(f)\napp.run(debug=True)\n'):
        path = os.path.join(tmp, "app.py")
        with open(path, "w") as fh:
            fh.write(code)
        scanner = ss.Scanner()
        scanner.scan_path(path)
        findings = ss.dedupe_findings(scanner.findings)
        report = os.path.join(tmp, "findings.json")
        with open(report, "w") as fh:
            json.dump(ss.findings_report(findings, path), fh)
        return path, report, findings

    def test_patch_text_auto_fix(self):
        f = scan_snippet('data = yaml.load(f)')[0]
        text, new_line = ss.patch_text(f)
        self.assertIn("yaml.safe_load(", new_line)
        self.assertIn("--- a/app.py", text)
        self.assertIn("+++ b/app.py", text)

    def test_patch_text_manual_fix(self):
        f = scan_snippet(
            'return render_template_string(f"<h1>{name}</h1>")')[0]
        text, new_line = ss.patch_text(f)
        self.assertIsNone(new_line)
        self.assertIn("manual fix needed", text)

    def test_apply_patches_dry_run_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, _report, findings = self._findings_file(tmp)
            applied, skipped = ss.apply_patches(findings, dry_run=True)
            self.assertEqual(len(applied), 2)
            with open(path) as fh:
                self.assertIn("yaml.load(f)", fh.read())

    def test_apply_patches_real(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, _report, findings = self._findings_file(tmp)
            applied, skipped = ss.apply_patches(findings, dry_run=False)
            self.assertEqual(len(applied), 2)
            with open(path) as fh:
                content = fh.read()
            self.assertIn("yaml.safe_load(f)", content)
            self.assertIn("app.run(debug=False)", content)

    def test_apply_skips_changed_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, _report, findings = self._findings_file(tmp)
            with open(path, "w") as fh:
                fh.write('yaml.load(g)\napp.run(debug=True)\n')
            applied, skipped = ss.apply_patches(findings, dry_run=False)
            self.assertEqual(len(applied), 1)  # only the debug line matches
            self.assertEqual(len(skipped), 1)

    def test_verify_fixed_remaining_new(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, report, findings = self._findings_file(tmp)
            # Fix one finding by hand, add a new one.
            with open(path, "w") as fh:
                fh.write('data = yaml.safe_load(f)\n'
                         'app.run(debug=True)\n'
                         'os.system("id")\n')
            baseline = ss.load_findings_file(report)
            fixed, remaining, new = ss.verify_against_baseline(
                [path], baseline)
            self.assertEqual(len(fixed), 1)
            self.assertEqual(fixed[0].rule_id, "SC-009")
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0].rule_id, "SC-012")
            self.assertEqual(len(new), 1)
            self.assertEqual(new[0].rule_id, "SC-006")
            self.assertEqual(fixed[0].status, "fixed")
            self.assertEqual(remaining[0].status, "remaining")
            self.assertEqual(new[0].status, "new")

    def test_load_findings_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            _path, report, findings = self._findings_file(tmp)
            loaded = ss.load_findings_file(report)
            self.assertEqual(len(loaded), len(findings))
            self.assertEqual(loaded[0].rule_id, findings[0].rule_id)


class TestReports(unittest.TestCase):
    def _sample(self):
        return scan_snippet('os.system("id")\n'
                            'x = hashlib.md5(b"a")\n')

    def test_json_report_structure(self):
        report = ss.findings_report(self._sample(), "app.py")
        self.assertEqual(report["tool"], "ScanSeeker")
        self.assertEqual(report["version"], ss.VERSION)
        self.assertEqual(len(report["findings"]), 2)
        self.assertEqual(report["findings"][0]["rule_id"], "SC-006")

    def test_sarif_structure(self):
        sarif = ss.to_sarif(self._sample(), "app.py")
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "ScanSeeker")
        self.assertEqual(len(run["tool"]["driver"]["rules"]), len(ss.RULES))
        self.assertEqual(len(run["results"]), 2)
        first = run["results"][0]
        self.assertEqual(first["ruleId"], "SC-006")
        self.assertEqual(first["level"], "error")
        self.assertEqual(
            first["locations"][0]["physicalLocation"]["region"]["startLine"],
            1)

    def test_csv_output(self):
        text = ss.to_csv(self._sample())
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(rows[0][0], "rule_id")
        self.assertEqual(len(rows), 3)  # header + 2 findings
        self.assertEqual(rows[1][0], "SC-006")

    def test_text_format_empty(self):
        text = ss.format_text([], "app.py")
        self.assertIn("No findings", text)
        self.assertIn("AUTHORIZED USE ONLY", text)

    def test_security_md_draft(self):
        text = ss.draft_security_md("MyProject")
        self.assertIn("MyProject", text)
        self.assertIn("Reporting a Vulnerability", text)
        self.assertIn("SC-001", text)
        self.assertIn("ScanSeeker", text)

    def test_threat_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "app.py")
            with open(path, "w") as fh:
                fh.write('@app.route("/x")\ndef x():\n'
                         '    return open(request.args.get("f")).read()\n')
            scanner = ss.Scanner()
            scanner.scan_path(path)
            model = ss.threat_model([tmp], scanner.findings)
            self.assertEqual(model["findings_total"], len(scanner.findings))
            self.assertTrue(any("HTTP route" in e
                                for e in model["entry_points"]))
            self.assertTrue(model["top_threats"])
            text = ss.format_threat_model(model)
            self.assertIn("Threat Model", text)
            self.assertIn("Trust boundaries", text)

    def test_threat_model_empty(self):
        model = ss.threat_model([], [])
        self.assertEqual(model["findings_total"], 0)
        self.assertEqual(model["top_threats"], [])
        self.assertIn("none", ss.format_threat_model(model))


class TestImport(unittest.TestCase):
    def test_import_list_shape(self):
        data = [{"rule": "SC-002", "file": "app.py", "line": 5,
                 "severity": "high", "message": "sqli here"}]
        out = ss.import_findings(data)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].rule_id, "SC-002")
        self.assertEqual(out[0].name, "SQL Injection")
        self.assertEqual(out[0].source, "external")

    def test_import_dict_shape(self):
        data = {"findings": [{"rule_id": "SC-006", "file": "x.py",
                              "line": 1, "severity": "critical"}]}
        out = ss.import_findings(data)
        self.assertEqual(out[0].rule_id, "SC-006")

    def test_import_unknown_rule_kept(self):
        data = [{"rule": "CUSTOM-1", "file": "a.py", "line": 2,
                 "severity": "low", "message": "custom"}]
        out = ss.import_findings(data)
        self.assertEqual(out[0].rule_id, "CUSTOM-1")
        self.assertEqual(out[0].name, "External finding")

    def test_import_bad_shape_raises(self):
        with self.assertRaises(ValueError):
            ss.import_findings("not json")
        with self.assertRaises(ValueError):
            ss.import_findings([42])


class TestAI(unittest.TestCase):
    def test_ai_unavailable_returns_none(self):
        with mock.patch("urllib.request.urlopen",
                        side_effect=OSError("no ollama")):
            result = ss.ai_review(scan_snippet('os.system("id")'))
        self.assertIsNone(result)

    def test_ai_success(self):
        body = json.dumps({"response": "SC-006 is a true positive."}).encode()
        fake = mock.MagicMock()
        fake.read.return_value = body
        fake.__enter__.return_value = fake
        fake.__exit__.return_value = False
        with mock.patch("urllib.request.urlopen", return_value=fake):
            result = ss.ai_review(scan_snippet('os.system("id")'))
        self.assertIn("true positive", result)

    def test_ai_empty_findings(self):
        self.assertEqual(ss.ai_review([]), "No findings to review.")


class TestCLI(unittest.TestCase):
    def test_scan_cli_clean_exit_zero(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "clean.py")
            with open(path, "w") as fh:
                fh.write('x = 1\n')
            rc = ss.main(["scan", path])
            self.assertEqual(rc, 0)

    def test_scan_cli_findings_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write('os.system("id")\n')
            rc = ss.main(["scan", path])
            self.assertEqual(rc, 1)

    def test_scan_cli_json_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write('os.system("id")\n')
            out = os.path.join(tmp, "out.json")
            rc = ss.main(["scan", "--format", "json", "--output", out, path])
            self.assertEqual(rc, 1)
            with open(out) as fh:
                data = json.load(fh)
            self.assertEqual(data["tool"], "ScanSeeker")
            self.assertEqual(len(data["findings"]), 1)

    def test_scan_cli_missing_path(self):
        rc = ss.main(["scan", "/nonexistent/path/xyz"])
        self.assertEqual(rc, 2)

    def test_rules_cli(self):
        rc = ss.main(["rules"])
        self.assertEqual(rc, 0)

    def test_security_cli_stdout(self):
        rc = ss.main(["security", "."])
        self.assertEqual(rc, 0)

    def test_threat_model_cli_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write('os.system("id")\n')
            rc = ss.main(["threat-model", "--format", "json", tmp])
            self.assertEqual(rc, 0)

    def test_export_cli_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write('os.system("id")\n')
            findings = os.path.join(tmp, "f.json")
            ss.main(["scan", "--format", "json", "--output", findings, path])
            sarif = os.path.join(tmp, "r.sarif")
            rc = ss.main(["export", "--format", "sarif", "--output", sarif,
                          findings])
            self.assertEqual(rc, 0)
            with open(sarif) as fh:
                data = json.load(fh)
            self.assertEqual(data["version"], "2.1.0")

    def test_validate_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write('os.system("id")\n')
            findings = os.path.join(tmp, "f.json")
            ss.main(["scan", "--format", "json", "--output", findings, path])
            rc = ss.main(["validate", findings])
            self.assertEqual(rc, 0)

    def test_patch_cli_print(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.py")
            with open(path, "w") as fh:
                fh.write('data = yaml.load(f)\n')
            findings = os.path.join(tmp, "f.json")
            ss.main(["scan", "--format", "json", "--output", findings, path])
            rc = ss.main(["patch", findings])
            self.assertEqual(rc, 0)

    def test_import_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            ext = os.path.join(tmp, "ext.json")
            with open(ext, "w") as fh:
                json.dump([{"rule": "SC-002", "file": "a.py", "line": 3,
                            "severity": "high", "message": "x"}], fh)
            rc = ss.main(["import", ext])
            self.assertEqual(rc, 0)

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            ss.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
