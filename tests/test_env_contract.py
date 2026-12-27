from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from env_contract import (
    detect_drift,
    find_undeclared_vars,
    generate_example,
    parse_dotenv,
    scan_directory,
    shannon_entropy,
    validate_env,
)
from env_contract.cli import main


class TestEnvContract(unittest.TestCase):
    def test_parse_dotenv_complex(self) -> None:
        raw = """
        # leading comment
        export APP_NAME="my app"
        DATABASE_URL=postgres://user:pass@localhost:5432/db?sslmode=disable # inline comment
        EMPTY=
        RAW_HASH=abc#notcomment
        SINGLE='literal \\n value'
        DOUBLE="line1\\nline2\\t\\""
        WITH_EQUALS=a=b=c
        """
        parsed = parse_dotenv(raw)
        self.assertEqual(parsed["APP_NAME"], "my app")
        self.assertEqual(parsed["DATABASE_URL"], "postgres://user:pass@localhost:5432/db?sslmode=disable")
        self.assertEqual(parsed["EMPTY"], "")
        self.assertEqual(parsed["RAW_HASH"], "abc#notcomment")
        self.assertEqual(parsed["SINGLE"], "literal \\n value")
        self.assertEqual(parsed["DOUBLE"], 'line1\nline2\t"')
        self.assertEqual(parsed["WITH_EQUALS"], "a=b=c")

    def test_parse_dotenv_multiline_quoted(self) -> None:
        raw = 'CERT="line1\nline2\nline3"\nAFTER=ok\n'
        parsed = parse_dotenv(raw)
        self.assertEqual(parsed["CERT"], "line1\nline2\nline3")
        self.assertEqual(parsed["AFTER"], "ok")

    def test_parse_dotenv_unterminated_quote_raises(self) -> None:
        with self.assertRaises(ValueError):
            parse_dotenv('BROKEN="abc\n')

    def test_validate_str_int_float_bool_types(self) -> None:
        schema = {
            "NAME": {"type": "str"},
            "WORKERS": {"type": "int"},
            "RATIO": {"type": "float"},
            "DEBUG": {"type": "bool"},
        }
        good = {"NAME": "api", "WORKERS": "4", "RATIO": "0.75", "DEBUG": "yes"}
        self.assertEqual(validate_env(good, schema), [])

        bad = {"NAME": "api", "WORKERS": "four", "RATIO": "nan", "DEBUG": "maybe"}
        issues = validate_env(bad, schema)
        self.assertEqual({i.key for i in issues}, {"WORKERS", "RATIO", "DEBUG"})

    def test_validate_port_url_email_types(self) -> None:
        schema = {
            "PORT": {"type": "port"},
            "API_URL": {"type": "url"},
            "ADMIN_EMAIL": {"type": "email"},
        }
        good = {"PORT": "8080", "API_URL": "https://api.example.com", "ADMIN_EMAIL": "ops@example.com"}
        self.assertEqual(validate_env(good, schema), [])

        bad = {"PORT": "70000", "API_URL": "not-a-url", "ADMIN_EMAIL": "invalid"}
        issues = validate_env(bad, schema)
        self.assertEqual({i.key for i in issues}, {"PORT", "API_URL", "ADMIN_EMAIL"})

    def test_validate_enum_and_regex_types(self) -> None:
        schema = {
            "ENV": {"type": "enum", "values": ["dev", "staging", "prod"]},
            "VERSION": {"type": "regex", "pattern": r"v\d+\.\d+"},
        }
        good = {"ENV": "prod", "VERSION": "v1.4"}
        self.assertEqual(validate_env(good, schema), [])

        bad = {"ENV": "qa", "VERSION": "1.4"}
        issues = validate_env(bad, schema)
        self.assertEqual({i.key for i in issues}, {"ENV", "VERSION"})

    def test_validate_required_and_optional_with_default(self) -> None:
        schema = {
            "REQUIRED_KEY": {"type": "str", "required": True},
            "OPTIONAL_KEY": {"type": "str", "required": False},
            "DEFAULTED_KEY": {"type": "int", "default": 10},
        }
        issues = validate_env({}, schema)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].key, "REQUIRED_KEY")
        self.assertEqual(issues[0].rule, "required")

    def test_shannon_entropy_calculation(self) -> None:
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertEqual(shannon_entropy("aaaaaaaa"), 0.0)
        self.assertAlmostEqual(shannon_entropy("ab"), 1.0)
        self.assertGreater(shannon_entropy("xK9#mP2$vL7@qR4!"), 3.5)

    def test_reject_known_weak_secret(self) -> None:
        schema = {"JWT_SECRET": {"type": "str", "secret": True}}
        issues = validate_env({"JWT_SECRET": "password"}, schema)
        self.assertEqual(len(issues), 1)
        self.assertEqual(issues[0].rule, "secret")

    def test_reject_low_entropy_secret(self) -> None:
        schema = {"JWT_SECRET": {"type": "str", "secret": True, "min_entropy": 3.0}}
        issues = validate_env({"JWT_SECRET": "aaaaaaaab"}, schema)
        self.assertTrue(any(i.rule == "entropy" for i in issues))

        strong = "xK9#mP2$vL7@qR4!nT8&"
        self.assertEqual(validate_env({"JWT_SECRET": strong}, schema), [])

    def test_detect_drift(self) -> None:
        env = {"A": "1", "B": "2", "EXTRA": "3"}
        example = {"A": "1", "B": "2", "MISSING": "4"}
        drift = detect_drift(env, example)
        self.assertTrue(drift.has_drift)
        self.assertEqual(drift.missing_in_env, ["MISSING"])
        self.assertEqual(drift.extra_in_env, ["EXTRA"])

    def test_generate_example_masks_secrets(self) -> None:
        schema = {
            "API_KEY": {"type": "str", "secret": True, "description": "External API token"},
            "PORT": {"type": "port", "default": 3000},
            "ENV": {"type": "enum", "values": ["dev", "prod"]},
            "DEBUG": {"type": "bool"},
        }
        rendered = generate_example(schema)
        self.assertIn("# External API token", rendered)
        self.assertIn("API_KEY=<secret>", rendered)
        self.assertIn("PORT=3000", rendered)
        self.assertIn("ENV=dev", rendered)
        self.assertIn("DEBUG=false", rendered)

    def test_scan_python_and_js_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "import os\n"
                "a = os.environ['DB_HOST']\n"
                "b = os.getenv('API_TOKEN')\n"
                "c = os.environ.get('LOG_LEVEL', 'INFO')\n",
                encoding="utf-8",
            )
            (root / "web.ts").write_text(
                "const u = process.env.PUBLIC_URL;\n"
                "const k = process.env['FEATURE_FLAG'];\n"
                "const m = import.meta.env.VITE_MODE;\n",
                encoding="utf-8",
            )
            usages = scan_directory(root)
            names = {u.name for u in usages}
            self.assertEqual(
                names,
                {"DB_HOST", "API_TOKEN", "LOG_LEVEL", "PUBLIC_URL", "FEATURE_FLAG", "VITE_MODE"},
            )
            undeclared = find_undeclared_vars(usages, {"DB_HOST", "LOG_LEVEL", "PUBLIC_URL"})
            self.assertEqual({u.name for u in undeclared}, {"API_TOKEN", "FEATURE_FLAG", "VITE_MODE"})

    def test_cli_check_passes_when_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            example_file = root / ".env.example"
            schema_file = root / "env.schema.json"
            env_file.write_text("PORT=8080\nSECRET=xK9#mP2$vL7@qR4!\n", encoding="utf-8")
            example_file.write_text("PORT=8080\nSECRET=<secret>\n", encoding="utf-8")
            schema_file.write_text(
                json.dumps({
                    "PORT": {"type": "port"},
                    "SECRET": {"type": "str", "secret": True},
                }),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["check", "--env", str(env_file), "--schema", str(schema_file), "--example", str(example_file)])
            self.assertEqual(code, 0)
            self.assertIn("OK:", buf.getvalue())

    def test_cli_check_fails_on_drift_and_outputs_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_file = root / ".env"
            example_file = root / ".env.example"
            schema_file = root / "env.schema.json"
            env_file.write_text("PORT=8080\nEXTRA=1\n", encoding="utf-8")
            example_file.write_text("PORT=8080\nOTHER=2\n", encoding="utf-8")
            schema_file.write_text(json.dumps({"PORT": {"type": "port"}}), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([
                    "check",
                    "--env",
                    str(env_file),
                    "--schema",
                    str(schema_file),
                    "--example",
                    str(example_file),
                    "--format",
                    "json",
                ])
            self.assertEqual(code, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["drift"]["missing_in_env"], ["OTHER"])
            self.assertEqual(payload["drift"]["extra_in_env"], ["EXTRA"])

    def test_cli_generate_example_and_scan_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schema_file = root / "env.schema.json"
            out_file = root / ".env.example"
            schema_file.write_text(
                json.dumps({"API_KEY": {"type": "str", "secret": True}}),
                encoding="utf-8",
            )
            self.assertEqual(main(["generate-example", "--schema", str(schema_file), "--output", str(out_file)]), 0)
            self.assertIn("API_KEY=<secret>", out_file.read_text(encoding="utf-8"))

            (root / "svc.py").write_text("import os\nos.getenv('UNDECLARED_VAR')\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(["scan", "--dir", str(root), "--schema", str(schema_file)])
            self.assertEqual(code, 1)
            self.assertIn("UNDECLARED_VAR", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
