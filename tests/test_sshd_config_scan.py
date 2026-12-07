import datetime
import io
import random
import unittest
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from sshd_config_scan.cli import main
from sshd_config_scan.keys import check_keys, check_line, split_line, split_options
from sshd_config_scan.paths import read_file

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
TODAY = datetime.date(2026, 12, 1)


def sample(name: str) -> str:
    return str(SAMPLES / name)


def run(argv: List[str], read_bytes: Callable[[str], bytes] = read_file) -> Tuple[str, str, int]:
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out, err, read_bytes=read_bytes, clock=lambda: TODAY)
    return out.getvalue(), err.getvalue(), code


def with_config(text: str, extra: Optional[List[str]] = None) -> Tuple[str, str, int]:
    """Scan the hardened tree, but read its sshd_config from text (no files are written)."""
    def reader(path: str) -> bytes:
        return text.encode("utf-8") if path.endswith("hardened/etc/ssh/sshd_config") else read_file(path)

    return run(["--root", sample("hardened")] + (extra or []), reader)


def keys(name: str) -> Tuple[str, str, int]:
    return run(["--root", sample("keys"), "--keys", "keys/%s.pub" % name, "--today", "2026-12-01"])


def lines_with(out: str, prefix: str) -> List[str]:
    return [line for line in out.splitlines() if line.startswith(prefix)]


class ConfigTests(unittest.TestCase):
    def test_hardened_tree_exits_0(self) -> None:
        out, err, code = run(["--root", sample("hardened")])
        self.assertEqual((err, code), ("", 0))
        self.assertIn("effective PasswordAuthentication=no (etc/ssh/sshd_config:3)\n", out)
        self.assertTrue(out.endswith("summary effective-value=0 match-loosen=0 password-no-pam=0 authorized-keys=0\n"))

    def test_appended_no_is_shadowed_and_effective_yes(self) -> None:
        out, err, code = run(["--root", sample("shadowed-end")])
        self.assertEqual(code, 0)
        self.assertIn("effective-value etc/ssh/sshd_config:5: warning: shadowed: PasswordAuthentication no is ignored; "
                      "etc/ssh/sshd_config:2 already set yes (first value wins)\n", out)
        self.assertIn("effective PasswordAuthentication=yes (etc/ssh/sshd_config:2)\n", out)

    def test_dropin_no_before_main_yes_wins(self) -> None:
        out, err, code = run(["--root", sample("dropin-first")])
        self.assertIn("effective PasswordAuthentication=no (etc/ssh/sshd_config.d/00-no-passwords.conf:1)\n", out)
        self.assertEqual(len(lines_with(out, "effective-value etc/ssh/sshd_config:2: warning: shadowed")), 1)
        self.assertEqual(code, 0)

    def test_include_glob_is_lexical_not_numeric(self) -> None:
        out, err, code = run(["--root", sample("include-lexical")])
        self.assertIn("effective PermitRootLogin=no (etc/ssh/sshd_config.d/10-first.conf:1)\n", out)
        self.assertEqual(len(lines_with(out, "effective-value etc/ssh/sshd_config.d/5-late.conf:1: warning: shadowed")), 1)

    def test_match_block_reenabling_passwords_is_listed(self) -> None:
        out, err, code = run(["--root", sample("match-loosen")])
        self.assertIn("match-loosen etc/ssh/sshd_config:6: warning: Match Address 192.0.2.0/24 sets "
                      "PasswordAuthentication yes (criteria are shown, not evaluated)\n", out)
        self.assertIn("effective PasswordAuthentication=no (etc/ssh/sshd_config:1)\n", out)

    def test_include_inside_match_belongs_to_the_block(self) -> None:
        out, err, code = run(["--root", sample("match-loosen")])
        self.assertIn("match-loosen etc/ssh/match.d/backup.conf:1: warning: Match User backup sets PermitRootLogin yes", out)
        self.assertIn("effective PermitRootLogin=no (etc/ssh/sshd_config:4)\n", out)

    def test_no_pam_with_default_password_auth_warns(self) -> None:
        out, err, code = run(["--root", sample("no-pam-default")])
        self.assertEqual(code, 0)
        self.assertEqual(len(lines_with(out, "password-no-pam etc/ssh/sshd_config:0: warning: PasswordAuthentication is yes and UsePAM is no or absent")), 1)
        self.assertIn("CVE-2026-123158", out)
        self.assertIn("does not say whether this host is affected", out)
        self.assertIn("effective UsePAM=no (default)\n", out)

    def test_pam_on_with_password_auth_does_not_warn(self) -> None:
        out, err, code = with_config("PasswordAuthentication yes\nUsePAM yes\n")
        self.assertEqual(lines_with(out, "password-no-pam"), [])

    def test_empty_passwords_with_password_auth_fails(self) -> None:
        out, err, code = run(["--root", sample("empty-passwords")])
        self.assertEqual(code, 1)
        self.assertIn("password-no-pam etc/ssh/sshd_config:2: error: PermitEmptyPasswords yes together with PasswordAuthentication yes", out)

    def test_root_login_yes_warns(self) -> None:
        out, err, code = with_config("PasswordAuthentication no\nPermitRootLogin yes\nUsePAM yes\n")
        self.assertEqual(code, 0)
        self.assertEqual(len(lines_with(out, "password-no-pam etc/ssh/sshd_config:2: warning: PermitRootLogin yes")), 1)

    def test_without_password_means_prohibit_password(self) -> None:
        out, err, code = with_config("PermitRootLogin without-password\n")
        self.assertIn("effective PermitRootLogin=prohibit-password (etc/ssh/sshd_config:1)\n", out)

    def test_include_loop_exits_2(self) -> None:
        out, err, code = run(["--root", sample("include-loop")])
        self.assertEqual((out, err, code), ("", "error: Include loop or nesting deeper than 16\n", 2))

    def test_bad_values_fail(self) -> None:
        out, err, code = run(["--root", sample("bad-values")])
        self.assertEqual(code, 1)
        self.assertIn('effective-value etc/ssh/sshd_config:1: error: PasswordAuthentication does not accept "maybe"', out)
        self.assertIn("effective-value etc/ssh/sshd_config:2: error: PermitRootLogin: garbage at end of line", out)

    def test_keywords_are_case_insensitive(self) -> None:
        out, err, code = with_config("passwordauthentication NO\nUSEPAM Yes\n")
        self.assertIn("effective PasswordAuthentication=no (etc/ssh/sshd_config:1)\n", out)
        self.assertIn("effective UsePAM=yes (etc/ssh/sshd_config:2)\n", out)

    def test_equals_sign_and_quotes_are_accepted(self) -> None:
        out, err, code = with_config('PasswordAuthentication=no\nUsePAM = "yes"\n')
        self.assertIn("effective PasswordAuthentication=no (etc/ssh/sshd_config:1)\n", out)
        self.assertIn("effective UsePAM=yes (etc/ssh/sshd_config:2)\n", out)

    def test_true_and_false_mean_yes_and_no(self) -> None:
        out, err, code = with_config("PasswordAuthentication false\nUsePAM true\n")
        self.assertIn("effective PasswordAuthentication=no (", out)
        self.assertIn("effective UsePAM=yes (", out)

    def test_comments_and_blank_lines_are_skipped(self) -> None:
        out, err, code = with_config("# PasswordAuthentication yes\n\n   \n  # UsePAM no\nUsePAM yes\n")
        self.assertIn("effective UsePAM=yes (etc/ssh/sshd_config:5)\n", out)
        self.assertIn("effective PasswordAuthentication=yes (default)\n", out)

    def test_shadowed_same_value_is_a_note(self) -> None:
        out, err, code = with_config("UsePAM yes\nUsePAM yes\n")
        self.assertEqual(len(lines_with(out, "effective-value etc/ssh/sshd_config:2: note: shadowed")), 1)

    def test_match_lines_do_not_set_global_values(self) -> None:
        out, err, code = with_config("Match User bob\nPasswordAuthentication yes\n")
        self.assertIn("effective PasswordAuthentication=yes (default)\n", out)
        self.assertEqual(len(lines_with(out, "match-loosen")), 1)


class InputTests(unittest.TestCase):
    def test_missing_root_argument(self) -> None:
        out, err, code = run([])
        self.assertEqual((out, code), ("", 2))
        self.assertTrue(err.startswith("error: expected --root DIR"))

    def test_unknown_flag_and_missing_value(self) -> None:
        self.assertEqual(run(["--root"])[2], 2)
        self.assertEqual(run(["--root", sample("hardened"), "--verbose", "x"])[2], 2)

    def test_bad_today(self) -> None:
        out, err, code = run(["--root", sample("hardened"), "--today", "2026-13-40"])
        self.assertEqual((out, err, code), ("", "error: --today must be YYYY-MM-DD\n", 2))
        self.assertEqual(run(["--root", sample("hardened"), "--today", "tomorrow"])[2], 2)

    def test_root_is_not_a_directory(self) -> None:
        self.assertEqual(run(["--root", sample("nothing-here")]), ("", "error: --root is not a directory\n", 2))

    def test_unreadable_config_exits_2(self) -> None:
        def broken(path: str) -> bytes:
            raise OSError("no")

        self.assertEqual(run(["--root", sample("hardened")], broken), ("", "error: cannot read input\n", 2))

    def test_config_outside_root_exits_2(self) -> None:
        out, err, code = run(["--root", sample("hardened"), "--config", "../shadowed-end/etc/ssh/sshd_config"])
        self.assertEqual((out, err, code), ("", "error: path is outside --root\n", 2))

    def test_keys_outside_root_exit_2(self) -> None:
        out, err, code = run(["--root", sample("keys"), "--keys", "../hardened/etc/ssh/sshd_config"])
        self.assertEqual((out, err, code), ("", "error: path is outside --root\n", 2))

    def test_not_utf8_exits_2(self) -> None:
        self.assertEqual(run(["--root", sample("hardened")], lambda path: b"\xff\xfe"),
                         ("", "error: input is not UTF-8\n", 2))

    def test_too_large_exits_2(self) -> None:
        self.assertEqual(run(["--root", sample("hardened")], lambda path: b"#" * 1048577),
                         ("", "error: input is too large\n", 2))

    def test_missing_keys_file_exits_2(self) -> None:
        out, err, code = run(["--root", sample("keys"), "--keys", "keys/missing.pub"])
        self.assertEqual((out, err, code), ("", "error: cannot read input\n", 2))

    def test_today_defaults_to_the_clock(self) -> None:
        out, err, code = run(["--root", sample("keys"), "--keys", "keys/expired.pub"])
        self.assertIn('expiry-time "20260101" is before 2026-12-01', out)

    def test_never_raises_on_random_config_and_keys_text(self) -> None:
        rng = random.Random(5)
        pieces = ["PasswordAuthentication", "UsePAM", "Match", "Include", "yes", "no", "=", '"', "\n", " ", "#",
                  "PermitRootLogin", "User", "restrict", ",", "command=", "ssh-ed25519", "AAAA", "expiry-time=", "\\"]
        for _ in range(1500):
            text = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 30)))
            out, err, code = with_config(text)
            self.assertIn(code, (0, 1, 2))
            check_keys("k", text, TODAY, False)


class KeyTests(unittest.TestCase):
    def test_clean_keys_exit_0(self) -> None:
        out, err, code = keys("clean")
        self.assertEqual((err, code), ("", 0))
        self.assertEqual(lines_with(out, "authorized-keys"), [])

    def test_misspelled_option_fails_with_suggestion(self) -> None:
        out, err, code = keys("misspelled")
        self.assertEqual(code, 1)
        self.assertIn('authorized-keys keys/misspelled.pub:1: error: unknown option "no-port-forwardings"; '
                      "did you mean no-port-forwarding?\n", out)

    def test_bare_command_warns(self) -> None:
        out, err, code = keys("bare-command")
        self.assertEqual(code, 0)
        self.assertEqual(len(lines_with(out, "authorized-keys keys/bare-command.pub:1: warning: command= without restrict")), 1)
        self.assertIn("the client may specify TCP and/or X11 forwarding unless they are explicitly prohibited", out)

    def test_command_with_restrict_or_all_three_no_options_is_quiet(self) -> None:
        for line in ('restrict,command="x" ssh-ed25519 AAAA',
                     'no-port-forwarding,no-agent-forwarding,no-X11-forwarding,command="x" ssh-ed25519 AAAA',
                     'command="x",NO-PORT-FORWARDING,no-agent-forwarding,no-x11-forwarding ssh-ed25519 AAAA'):
            self.assertEqual(check_line("k", 1, line, TODAY, False), [], line)

    def test_two_of_three_no_options_still_warns(self) -> None:
        line = 'no-port-forwarding,no-agent-forwarding,command="x" ssh-ed25519 AAAA'
        self.assertEqual(len(check_line("k", 1, line, TODAY, False)), 1)

    def test_principals_without_cert_authority_warns(self) -> None:
        out, err, code = keys("principals-no-ca")
        self.assertEqual(code, 0)
        self.assertIn("warning: principals= is ignored on a key that is not marked cert-authority (sshd(8))", out)

    def test_multi_principal_cert_authority_gets_the_note(self) -> None:
        out, err, code = keys("multi-principal-ca")
        self.assertEqual(code, 0)
        self.assertIn("note: cert-authority with 2 principals", out)
        self.assertIn("use OpenSSH 10.3 or later", out)

    def test_single_principal_cert_authority_is_quiet(self) -> None:
        self.assertEqual(check_line("k", 1, 'cert-authority,principals="alice" ssh-ed25519 AAAA', TODAY, False), [])

    def test_past_expiry_time_warns(self) -> None:
        out, err, code = keys("expired")
        self.assertEqual(code, 0)
        self.assertIn('warning: expiry-time "20260101" is before 2026-12-01: the key is no longer accepted', out)

    def test_future_and_datetime_expiry_forms_are_quiet(self) -> None:
        for value in ("20271231", "20271231Z", "202712312359", "20271231235959Z"):
            self.assertEqual(check_line("k", 1, 'expiry-time="%s",restrict ssh-ed25519 AAAA' % value, TODAY, False), [], value)

    def test_malformed_expiry_fails(self) -> None:
        for value in ("2026-01-01", "20261301", "202601011260", "tomorrow", ""):
            found = check_line("k", 1, 'expiry-time="%s",restrict ssh-ed25519 AAAA' % value, TODAY, False)
            self.assertEqual([f.severity for f in found], ["error"], value)

    def test_environment_is_noted_when_ignored(self) -> None:
        out, err, code = keys("environment")
        self.assertIn("note: environment= is ignored while PermitUserEnvironment is no", out)

    def test_environment_is_quiet_when_permitted(self) -> None:
        self.assertEqual(check_line("k", 1, 'restrict,environment="A=b" ssh-ed25519 AAAA', TODAY, True), [])

    def test_quotes_hide_commas_and_spaces(self) -> None:
        line = 'restrict,command="echo a, b c",from="192.0.2.1,192.0.2.2" ssh-ed25519 AAAA host'
        self.assertEqual(split_line(line)[0], 'restrict,command="echo a, b c",from="192.0.2.1,192.0.2.2"')
        self.assertEqual(split_options(split_line(line)[0] or ""), ["restrict", 'command="echo a, b c"', 'from="192.0.2.1,192.0.2.2"'])
        self.assertEqual(check_line("k", 1, line, TODAY, False), [])

    def test_escaped_quote_inside_a_value(self) -> None:
        line = 'restrict,command="say \\"hi\\" now" ssh-ed25519 AAAA'
        self.assertEqual(check_line("k", 1, line, TODAY, False), [])

    def test_option_names_are_case_insensitive(self) -> None:
        self.assertEqual(check_line("k", 1, 'RESTRICT,Command="x" ssh-ed25519 AAAA', TODAY, False), [])

    def test_valued_option_without_value_and_flag_with_value_fail(self) -> None:
        malformed, err, code = keys("malformed")
        self.assertIn("keys/malformed.pub:1: error: option command needs a double-quoted value", malformed)
        flag = check_line("k", 1, "restrict=1 ssh-ed25519 AAAA", TODAY, False)
        self.assertEqual([f.message for f in flag], ["option restrict takes no value"])

    def test_unclosed_quote_fails(self) -> None:
        out, err, code = keys("malformed")
        self.assertIn("keys/malformed.pub:2: error: an option list has an unclosed double quote", out)

    def test_lines_without_options_are_not_checked(self) -> None:
        for kind in ("ssh-ed25519", "ecdsa-sha2-nistp256", "sk-ssh-ed25519" + "@openssh.com", "ssh-rsa"):
            self.assertEqual(check_keys("k", "%s AAAAexample me@example\n" % kind, TODAY, False), [])

    def test_comments_and_blank_lines_are_skipped_in_keys(self) -> None:
        self.assertEqual(check_keys("k", "# comment\n\n   \n# command=oops\n", TODAY, False), [])

    def test_findings_are_ordered_by_check_then_a_table_then_a_summary(self) -> None:
        out, err, code = run(["--root", sample("keys"), "--keys", "keys/bare-command.pub", "--keys", "keys/expired.pub"])
        lines = out.splitlines()
        kinds = [line.split(" ")[0] for line in lines]
        self.assertEqual(kinds[:2], ["authorized-keys", "authorized-keys"])
        self.assertEqual(kinds[2:8], ["effective"] * 6)
        self.assertEqual(lines[-1], "summary effective-value=0 match-loosen=0 password-no-pam=0 authorized-keys=2")


if __name__ == "__main__":
    unittest.main()
