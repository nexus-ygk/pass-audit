#!/usr/bin/env python3
"""Unit tests for Pass Audit. No network: the Pwned Passwords API is mocked."""

import contextlib
import csv
import hashlib
import io
import json
import math
import os
import string
import tempfile
import unittest
from unittest import mock

import pass_audit as pa

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE = os.path.join(HERE, "sample_export.csv")


def fake_range_body(password_counts, padding=5):
    """Build an API response containing the given passwords plus padding rows."""
    lines = []
    for pw, count in password_counts.items():
        lines.append("{}:{}".format(pa.sha1_hex(pw)[5:], count))
    for i in range(padding):
        lines.append("{:035X}:0".format(i + 1))
    return "\r\n".join(lines)


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def make_urlopen(password_counts):
    """Return a mock urlopen answering every prefix from a known password map."""
    calls = []

    def _urlopen(req, timeout=None):
        calls.append(req)
        prefix = req.full_url.rsplit("/", 1)[1]
        matching = {pw: n for pw, n in password_counts.items() if pa.sha1_hex(pw).startswith(prefix)}
        return FakeResponse(fake_range_body(matching).encode())

    _urlopen.calls = calls
    return _urlopen


def write_csv(rows, header):
    fd, path = tempfile.mkstemp(suffix=".csv")
    with os.fdopen(fd, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    return path


class TestHashing(unittest.TestCase):
    def test_sha1_known_value(self):
        self.assertEqual(pa.sha1_hex("password123"), "CBFDAC6008F9CAB4083784CBD1874F76618D2A97")

    def test_split_hash(self):
        prefix, suffix = pa.split_hash("password123")
        self.assertEqual(prefix, "CBFDA")
        self.assertEqual(len(prefix) + len(suffix), 40)

    def test_parse_range_drops_padding_and_junk(self):
        body = "AAA:5\r\nBBB:0\r\n\r\nnot-a-line\r\nCCC:x\r\nddd:12"
        self.assertEqual(pa.parse_range_response(body), {"AAA": 5, "DDD": 12})


class TestPwnedClient(unittest.TestCase):
    def test_breach_count_and_k_anonymity(self):
        fake = make_urlopen({"password123": 2266677})
        with mock.patch("urllib.request.urlopen", fake):
            client = pa.PwnedClient()
            self.assertEqual(client.breach_count("password123"), 2266677)
        req = fake.calls[0]
        self.assertEqual(req.full_url, "https://api.pwnedpasswords.com/range/CBFDA")
        self.assertNotIn("password123", req.full_url)
        self.assertNotIn(pa.sha1_hex("password123")[5:], req.full_url)
        self.assertEqual(req.get_header("Add-padding"), "true")
        self.assertIsNone(req.data)

    def test_not_found_returns_zero(self):
        with mock.patch("urllib.request.urlopen", make_urlopen({})):
            self.assertEqual(pa.PwnedClient().breach_count("unique-" + "x" * 30), 0)

    def test_prefix_cache(self):
        fake = make_urlopen({"password123": 1})
        with mock.patch("urllib.request.urlopen", fake):
            client = pa.PwnedClient()
            client.breach_count("password123")
            client.breach_count("password123")
        self.assertEqual(len(fake.calls), 1)

    def test_no_network_never_calls_urlopen(self):
        with mock.patch("urllib.request.urlopen") as m:
            with self.assertRaises(pa.NetworkDisabled):
                pa.PwnedClient(enabled=False).breach_count("password123")
            m.assert_not_called()

    def test_network_error_wrapped(self):
        import urllib.error
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with self.assertRaises(pa.PwnedLookupError):
                pa.PwnedClient().breach_count("password123")

    def test_bad_prefix_rejected(self):
        with self.assertRaises(ValueError):
            pa.PwnedClient().fetch_range("XYZ")


class TestStrength(unittest.TestCase):
    def kinds(self, pw):
        return {p["kind"] for p in pa.analyze(pw).patterns}

    def test_common_password_scores_zero(self):
        for pw in ("password", "123456", "qwerty123", "iloveyou", "letmein"):
            self.assertEqual(pa.analyze(pw).score, 0, pw)

    def test_leetspeak_common(self):
        rep = pa.analyze("P@ssw0rd")
        self.assertEqual(rep.score, 0)
        self.assertTrue(any("leet" in w.lower() or "common" in w.lower() for w in rep.warnings))

    def test_keyboard_walk(self):
        self.assertIn("keyboard walk", self.kinds("Zx!lkjhgfds"))
        self.assertIn("keyboard walk", self.kinds("1qaz2wsx3edc"))

    def test_sequence(self):
        self.assertIn("sequence", self.kinds("Kt#abcdefg"))
        self.assertIn("sequence", self.kinds("Kt#98765"))

    def test_repeats(self):
        self.assertIn("repeated character", self.kinds("Kt#aaaaaa"))
        self.assertIn("repeated chunk", self.kinds("xyzxyzxyz"))

    def test_year(self):
        self.assertIn("year", self.kinds("Kt#vbn1987"))

    def test_random_password_is_strong(self):
        rep = pa.analyze("vQ7#pL2!xR9$mK4@wT6z")
        self.assertEqual(rep.score, 4)
        self.assertEqual(set(rep.classes), {"lowercase", "uppercase", "digits", "symbols"})
        self.assertGreater(rep.entropy_bits, 100)

    def test_random_passphrase_is_strong(self):
        self.assertGreaterEqual(pa.analyze("zesty-acorn-blimp-swore-tidal-mango-duct").score, 3)

    def test_short_password_capped(self):
        self.assertLessEqual(pa.analyze("x#9Lq!").score, 1)

    def test_empty(self):
        self.assertEqual(pa.analyze("").score, 0)

    def test_entropy_never_exceeds_naive(self):
        for pw in ("Summer2024!", "abc", "vQ7#pL2!xR9$mK4@wT6z"):
            rep = pa.analyze(pw)
            self.assertLessEqual(rep.entropy_bits, rep.naive_bits + 0.1)

    def test_crack_time_rates(self):
        rep = pa.analyze("vQ7#pL2!xR9$")
        self.assertAlmostEqual(rep.offline_seconds, rep.guesses / 1e10)
        self.assertAlmostEqual(rep.online_seconds, rep.guesses / (100 / 3600))

    def test_human_time(self):
        self.assertEqual(pa.human_time(0.5), "instantly")
        self.assertEqual(pa.human_time(1), "1 second")
        self.assertEqual(pa.human_time(7200), "2 hours")
        self.assertEqual(pa.human_time(3155695200 * 2), "2 centuries")
        self.assertEqual(pa.human_time(1e30), "longer than 1,000 centuries")

    def test_score_bounds(self):
        for pw in ("a", "password", "Tr0ub4dor&3", "correct-horse-battery-staple"):
            self.assertIn(pa.analyze(pw).score, range(5))


class TestData(unittest.TestCase):
    def test_wordlist(self):
        self.assertGreaterEqual(len(pa.WORDLIST), 1296)
        self.assertEqual(len(set(pa.WORDLIST)), len(pa.WORDLIST))
        self.assertTrue(all(w.replace("-", "").isalpha() and w.islower() for w in pa.WORDLIST))

    def test_common_list_size(self):
        self.assertGreaterEqual(len(set(pa.COMMON_PASSWORDS)), 190)


class TestGenerators(unittest.TestCase):
    def test_password_length_and_classes(self):
        for _ in range(50):
            pw = pa.generate_password(16)
            self.assertEqual(len(pw), 16)
            self.assertTrue(any(ch.islower() for ch in pw))
            self.assertTrue(any(ch.isupper() for ch in pw))
            self.assertTrue(any(ch.isdigit() for ch in pw))
            self.assertTrue(any(ch in pa.SYMBOLS for ch in pw))

    def test_no_symbols_no_ambiguous(self):
        pw = pa.generate_password(40, symbols=False, avoid_ambiguous=True)
        self.assertTrue(all(ch in string.ascii_letters + string.digits for ch in pw))
        self.assertFalse(set(pw) & pa.AMBIGUOUS)

    def test_password_too_short(self):
        with self.assertRaises(ValueError):
            pa.generate_password(3)

    def test_uses_secrets(self):
        with mock.patch("secrets.choice", side_effect=lambda seq: seq[0]) as m:
            pa.generate_passphrase(3)
            self.assertEqual(m.call_count, 3)

    def test_passphrase(self):
        p = pa.generate_passphrase(7, separator=".", capitalize=True, add_number=True)
        parts = p.split(".")
        self.assertEqual(len(parts), 8)
        self.assertTrue(parts[-1].isdigit())
        for w in parts[:-1]:
            self.assertIn(w.lower(), pa.WORDLIST)
            self.assertTrue(w[0].isupper())

    def test_entropy_math(self):
        self.assertAlmostEqual(pa.passphrase_entropy(6), 6 * math.log2(len(pa.WORDLIST)))
        self.assertAlmostEqual(pa.password_entropy(10, symbols=False), 10 * math.log2(62))

    def test_generate_cli_json(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = pa.main(["generate", "--json", "-n", "3", "-l", "24"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(len(data["secrets"]), 3)
        self.assertTrue(all(len(s) == 24 for s in data["secrets"]))


class TestFormatDetection(unittest.TestCase):
    def test_formats(self):
        cases = {
            "Bitwarden": ["folder", "favorite", "type", "name", "notes", "fields", "reprompt",
                          "login_uri", "login_username", "login_password", "login_totp"],
            "Chrome/Brave": ["name", "url", "username", "password", "note"],
            "1Password": ["Title", "Url", "Username", "Password", "OTPAuth", "Favorite", "Archived",
                          "Tags", "Notes"],
            "LastPass": ["url", "username", "password", "totp", "extra", "name", "grouping", "fav"],
        }
        for expected, headers in cases.items():
            fmt, cols = pa.detect_format(headers)
            self.assertEqual(fmt, expected, headers)
            self.assertIsNotNone(cols["password"])
            self.assertIsNotNone(cols["username"])

    def test_missing_password_column(self):
        with self.assertRaises(ValueError):
            pa.detect_format(["name", "url", "username"])


class TestAudit(unittest.TestCase):
    BREACHED = {"password123": 2266677, "admin": 42267808, "Summer2024!": 3664,
                "dragon1990": 9125, "qwerty2019": 17932}

    def test_sample_offline(self):
        res = pa.audit_csv(SAMPLE, pa.PwnedClient(enabled=False))
        self.assertEqual(res["format"], "Chrome/Brave")
        s = res["summary"]
        self.assertEqual(s["total"], 9)          # secure note without password is skipped
        self.assertEqual(s["breached"], 0)
        self.assertEqual(s["reused"], 2)
        self.assertEqual(s["reuse_groups"], 1)
        self.assertGreaterEqual(s["weak"], 4)
        self.assertTrue(all(e["breach_count"] is None for e in res["entries"]))

    def test_sample_with_mocked_api(self):
        with mock.patch("urllib.request.urlopen", make_urlopen(self.BREACHED)):
            res = pa.audit_csv(SAMPLE, pa.PwnedClient())
        self.assertEqual(res["summary"]["breached"], 5)
        by_site = {e["site"]: e for e in res["entries"]}
        self.assertEqual(by_site["Router"]["breach_count"], 42267808)
        self.assertIn("breached", by_site["Router"]["issues"])
        self.assertEqual(by_site["Code Host"]["issues"], [])

    def test_no_passwords_in_any_output(self):
        with open(SAMPLE, newline="") as fh:
            secrets_in_file = [r["password"] for r in csv.DictReader(fh) if r["password"]]
        for argv in (["audit", SAMPLE, "--no-network"], ["audit", SAMPLE, "--no-network", "--json"]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = pa.main(argv)
            self.assertEqual(rc, 1)
            text = out.getvalue() + err.getvalue()
            for pw in secrets_in_file:
                if pw in ("admin",):      # also a username in the sample; check JSON values instead
                    continue
                self.assertNotIn(pw, text, "password leaked in output for {}".format(argv))
            self.assertIn("Delete it", err.getvalue())
        data = json.loads(out.getvalue())
        for e in data["entries"]:
            self.assertNotIn("password", e)

    def test_bitwarden_and_lastpass_files(self):
        bw = write_csv([["", "", "login", "Site A", "", "", "", "https://a.example", "alice", "hunter"],
                        ["", "", "note", "Secret note", "text", "", "", "", "", ""],
                        ["", "", "login", "", "", "", "", "https://b.example/x", "bob", "hunter"]],
                       ["folder", "favorite", "type", "name", "notes", "fields", "reprompt",
                        "login_uri", "login_username", "login_password"])
        lp = write_csv([["https://c.example", "carol", "vQ7#pL2!xR9$mK4@wT6z", "", "", "C", "", "0"]],
                       ["url", "username", "password", "totp", "extra", "name", "grouping", "fav"])
        try:
            r1 = pa.audit_csv(bw, pa.PwnedClient(enabled=False))
            self.assertEqual(r1["format"], "Bitwarden")
            self.assertEqual(r1["summary"]["total"], 2)
            self.assertEqual(r1["summary"]["reused"], 2)
            self.assertEqual(r1["entries"][1]["site"], "b.example")   # falls back to URL host
            r2 = pa.audit_csv(lp, pa.PwnedClient(enabled=False))
            self.assertEqual(r2["format"], "LastPass")
            self.assertEqual(r2["entries"][0]["issues"], [])
        finally:
            os.remove(bw)
            os.remove(lp)

    def test_api_failure_marks_na(self):
        import urllib.error
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            res = pa.audit_csv(SAMPLE, pa.PwnedClient())
        self.assertIn("could not reach", res["network"])
        self.assertTrue(all(e["breach_count"] is None for e in res["entries"]))


class TestCheckCommand(unittest.TestCase):
    def run_check(self, argv, password):
        out = io.StringIO()
        with mock.patch("getpass.getpass", return_value=password) as gp, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            rc = pa.main(argv)
        return rc, out.getvalue(), gp

    def test_check_breached_uses_getpass_and_hides_password(self):
        with mock.patch("urllib.request.urlopen", make_urlopen({"password123": 2266677})):
            rc, out, gp = self.run_check(["check", "--no-color"], "password123")
        gp.assert_called_once()
        self.assertEqual(rc, 1)
        self.assertIn("2,266,677", out)
        self.assertNotIn("password123", out)

    def test_check_json_no_network(self):
        with mock.patch("urllib.request.urlopen") as m:
            rc, out, _ = self.run_check(["--no-network", "check", "--json"], "vQ7#pL2!xR9$mK4@wT6z")
            m.assert_not_called()
        data = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertIsNone(data["breach_count"])
        self.assertEqual(data["strength"]["score"], 4)
        self.assertNotIn("vQ7#pL2!xR9$mK4@wT6z", out)

    def test_flag_after_subcommand(self):
        with mock.patch("urllib.request.urlopen") as m:
            self.run_check(["check", "--no-network"], "abc")
            m.assert_not_called()

    def test_strength_command(self):
        rc, out, _ = self.run_check(["strength", "--json"], "qwerty2019")
        data = json.loads(out)
        self.assertEqual(data["score"], 0)
        kinds = {p["kind"] for p in data["patterns"]}
        self.assertIn("year", kinds)
        self.assertNotIn("qwerty2019", out)


class TestV11(unittest.TestCase):
    """Fixes and features added in v1.1.0."""

    def test_very_long_password_does_not_overflow(self):
        pw = pa.generate_password(400)
        rep = pa.analyze(pw)
        self.assertEqual(rep.score, 4)
        self.assertTrue(math.isfinite(rep.guesses))
        self.assertEqual(pa.human_time(rep.offline_seconds), "longer than 1,000 centuries")
        json.dumps(pa.strength_json(rep), allow_nan=False)   # valid JSON, no Infinity

    def test_generate_long_password_cli(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = pa.main(["--no-color", "generate", "-l", "300"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(out.getvalue().strip()), 300)

    def test_url_credentials_never_shown(self):
        self.assertEqual(pa._site_label("", "https://bob:" + "s3cret" + "@host.example/x"), "host.example")
        self.assertEqual(pa._site_label("", "host.example?a=1"), "host.example")

    def test_personal_info_detected(self):
        plain = pa.analyze("Zq" + "githubrocks" + "88")
        personal = pa.analyze("Zq" + "githubrocks" + "88", pa.context_words("GitHub", "github.com"))
        self.assertLess(personal.entropy_bits, plain.entropy_bits)
        self.assertTrue(any("personal" in p["kind"] for p in personal.patterns))
        self.assertEqual(pa.context_words("alice.smith@mail.example"), ["alice", "smith"])

    def test_similar_and_personal_in_audit(self):
        path = write_csv([["Bank", "https://bank.example", "alice", "Summer" + "2024!"],
                          ["Shop", "https://shop.example", "alice", "summer" + "2025"],
                          ["Gitlab", "https://gitlab.example", "alice", "Gitlab" + "Rules!77x"],
                          ["Notes", "https://notes.example", "alice", "vQ7#pL2!xR9$mK4@wT6z"]],
                         ["name", "url", "username", "password"])
        try:
            res = pa.audit_csv(path, pa.PwnedClient(enabled=False), sort="risk")
        finally:
            os.remove(path)
        by_site = {e["site"]: e for e in res["entries"]}
        self.assertIn("similar", by_site["Bank"]["issues"])
        self.assertIn("similar", by_site["Shop"]["issues"])
        self.assertNotIn("reused", by_site["Bank"]["issues"])
        self.assertIn("personal", by_site["Gitlab"]["issues"])
        self.assertEqual(by_site["Notes"]["issues"], [])
        self.assertEqual(res["summary"]["similar"], 2)
        risks = [e["risk"] for e in res["entries"]]
        self.assertEqual(risks, sorted(risks, reverse=True))
        self.assertEqual(res["entries"][-1]["site"], "Notes")

    def test_risk_score_orders_breached_first(self):
        self.assertGreater(pa.risk_score(10, 1, 0, 4, False), pa.risk_score(None, 3, 0, 0, True))
        self.assertEqual(pa.risk_score(None, 1, 0, 4, False), 0)
        self.assertLessEqual(pa.risk_score(10 ** 9, 9, 9, 0, True), 100)

    def test_markdown_report_has_no_passwords(self):
        with open(SAMPLE, newline="") as fh:
            secrets_in_file = [r["password"] for r in csv.DictReader(fh) if r["password"]]
        fd, md = tempfile.mkstemp(suffix=".md")
        os.close(fd)
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = pa.main(["audit", SAMPLE, "--no-network", "--markdown", md])
            self.assertEqual(rc, 1)
            with open(md, encoding="utf-8") as fh:
                text = fh.read()
        finally:
            os.remove(md)
        self.assertIn("- [ ] **", text)
        for pw in secrets_in_file:
            if pw == "admin":
                continue
            self.assertNotIn(pw, text)

    def test_more_formats(self):
        cases = {
            "Firefox": ["url", "username", "password", "httpRealm", "formActionOrigin", "guid",
                        "timeCreated", "timeLastUsed", "timePasswordChanged"],
            "KeePass/KeePassXC": ["Group", "Title", "Username", "Password", "URL", "Notes"],
            "Proton Pass": ["type", "name", "url", "email", "username", "password", "note",
                            "totp", "createTime", "modifyTime", "vault"],
        }
        for expected, headers in cases.items():
            self.assertEqual(pa.detect_format(headers)[0], expected, headers)


if __name__ == "__main__":
    unittest.main(verbosity=2)
