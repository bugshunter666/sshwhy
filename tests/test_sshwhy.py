import io
import json
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from sshwhy.cli import as_json, main, render
from sshwhy.diagnose import diagnose
from sshwhy.parser import parse

FIX = Path(__file__).parent / "fixtures"

CASES = {
    "keys_rejected.log": "keys-rejected",
    "no_keys_offered.log": "no-keys-offered",
    "too_many.log": "too-many-keys",
    "bad_perms.log": "key-permissions",
    "hostkey_changed.log": "hostkey-changed",
    "network.log": "network",
    "success.log": "success",
    "key_type_rejected.log": "key-type-rejected",
    "publickey_disabled.log": "publickey-disabled",
}


def load(name):
    return parse((FIX / name).read_text(encoding="utf-8"))


class FixtureTests(unittest.TestCase):
    def test_each_fixture_gets_its_cause(self):
        for name, code in CASES.items():
            with self.subTest(fixture=name):
                self.assertEqual(diagnose(load(name)).code, code)

    def test_every_failure_has_a_cause_and_a_fix(self):
        for name in CASES:
            with self.subTest(fixture=name):
                v = diagnose(load(name))
                self.assertTrue(v.cause.strip())
                if v.code not in ("success", "unknown"):
                    self.assertGreaterEqual(len(v.fix), 1)

    def test_evidence_quotes_the_real_line(self):
        for name in CASES:
            with self.subTest(fixture=name):
                s = load(name)
                for e in diagnose(s).evidence:
                    self.assertGreaterEqual(e.no, 1)
                    self.assertLessEqual(e.no, len(s.lines))
                    self.assertEqual(s.lines[e.no - 1].strip(), e.text.strip())

    def test_success_is_recognised(self):
        s = load("success.log")
        v = diagnose(s)
        self.assertTrue(s.success is not None)
        self.assertIn("publickey", v.cause)

    def test_garbage_is_unknown_and_says_so(self):
        v = diagnose(parse("hello\nworld\n"))
        self.assertEqual(v.code, "unknown")
        self.assertEqual(v.confidence, "low")

    def test_truncated_log_does_not_crash(self):
        text = (FIX / "keys_rejected.log").read_text().splitlines()
        for n in range(0, len(text)):
            with self.subTest(lines=n):
                diagnose(parse("\n".join(text[:n])))


class OutputTests(unittest.TestCase):
    def test_json_shape(self):
        s = load("keys_rejected.log")
        payload = as_json(s, diagnose(s), "deploy@deploy.example.com")
        for key in ("tool", "version", "code", "cause", "fix", "evidence", "config", "success"):
            self.assertIn(key, payload)
        self.assertEqual(payload["tool"], "sshwhy")
        self.assertFalse(payload["success"])
        self.assertTrue(payload["evidence"][0]["line"] >= 1)

    def test_render_has_cause_then_fix(self):
        s = load("keys_rejected.log")
        out = render(s, diagnose(s), "deploy@deploy.example.com")
        self.assertIn("CAUSE", out)
        self.assertIn("FIX", out)
        self.assertIn("FROM YOUR OUTPUT", out)
        self.assertLess(out.index("CAUSE"), out.index("FIX"))
        self.assertLess(out.index("FIX"), out.index("FROM YOUR OUTPUT"))

    def test_cli_reads_a_log_and_exits_nonzero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--log", str(FIX / "keys_rejected.log")])
        self.assertEqual(code, 1)
        self.assertIn("server rejected", buf.getvalue())

    def test_cli_success_exits_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--log", str(FIX / "success.log")])
        self.assertEqual(code, 0)

    def test_cli_json_is_valid_json(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["--log", str(FIX / "network.log"), "--json"])
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["code"], "network")


class ExitCodeTests(unittest.TestCase):
    def test_bad_flag_exits_three(self):
        import contextlib
        import io
        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                main(["--nonsense-flag"])
        self.assertEqual(caught.exception.code, 3)


if __name__ == "__main__":
    unittest.main()
