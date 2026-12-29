#!/usr/bin/env python3
"""Tests for userunit-doctor.  Run: python3 -m unittest -v"""

import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import userunit_doctor as uud


class FakeHome(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.user_dir = os.path.join(self.home, ".config", "systemd", "user")
        os.makedirs(self.user_dir)
        self.bin_dir = os.path.join(self.home, "bin")
        os.makedirs(self.bin_dir)
        self.good_bin = self.make_bin("goodbin")

    def tearDown(self):
        self.tmp.cleanup()

    def make_bin(self, name, executable=True):
        path = os.path.join(self.bin_dir, name)
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(path, 0o755 if executable else 0o644)
        return path

    def write_unit(self, name, text, directory=None):
        path = os.path.join(directory or self.user_dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def audit(self):
        paths = uud.search_paths(self.home, True, [])
        auditor = uud.Auditor(self.home, paths)
        report = auditor.run()
        return report["findings"]

    def codes(self, severity=None):
        return [f["code"] for f in self.audit()
                if severity is None or f["severity"] == severity]

    def service(self, body, name="app.service"):
        return self.write_unit(
            name, "[Unit]\nDescription=x\n\n[Service]\n" + body)


class TestExec(FakeHome):
    def test_clean_service_no_findings(self):
        self.service("ExecStart=%s --flag\n" % self.good_bin)
        self.assertEqual(self.audit(), [])

    def test_missing_execstart_program(self):
        self.service("ExecStart=/nonexistent/xyz-bin\n")
        findings = self.audit()
        self.assertEqual([f["code"] for f in findings], ["exec-missing"])
        self.assertEqual(findings[0]["severity"], "error")
        self.assertEqual(findings[0]["line"], 5)

    def test_non_executable_program(self):
        path = self.make_bin("noexec", executable=False)
        self.service("ExecStart=%s\n" % path)
        self.assertEqual(self.codes("error"), ["exec-not-executable"])

    def test_exec_is_directory(self):
        self.service("ExecStart=%s\n" % self.bin_dir)
        self.assertEqual(self.codes("error"), ["exec-is-directory"])

    def test_execstartpre_missing(self):
        self.service("ExecStartPre=/nonexistent/pre\nExecStart=%s\n"
                     % self.good_bin)
        self.assertEqual(self.codes("error"), ["exec-missing"])

    def test_dash_prefix_downgrades_to_info(self):
        self.service("ExecStartPre=-/nonexistent/pre\nExecStart=%s\n"
                     % self.good_bin)
        findings = self.audit()
        self.assertEqual([f["severity"] for f in findings], ["info"])
        self.assertEqual(findings[0]["code"], "exec-missing")

    def test_plus_and_at_prefixes(self):
        self.service("ExecStart=+%s\n" % self.good_bin)
        self.assertEqual(self.audit(), [])
        self.service("ExecStart=@%s argv0\n" % self.good_bin, "b.service")
        self.assertEqual(self.codes("error"), [])

    def test_quoted_program_with_space(self):
        spaced = os.path.join(self.bin_dir, "my prog")
        with open(spaced, "w") as fh:
            fh.write("#!/bin/sh\n")
        os.chmod(spaced, 0o755)
        self.service('ExecStart="%s" --x\n' % spaced)
        self.assertEqual(self.audit(), [])

    def test_quoted_args_do_not_confuse(self):
        self.service("ExecStart=%s -c 'echo $HOME %%h ; rm -rf /'\n"
                     % self.good_bin)
        self.assertEqual(self.audit(), [])

    def test_dollar_var_program_unverified_not_error(self):
        self.service("ExecStart=$HOME/bin/app\n")
        findings = self.audit()
        self.assertEqual([f["severity"] for f in findings], ["unverified"])

    def test_braced_var_unverified(self):
        self.service("ExecStart=${MYBIN}\n")
        self.assertEqual([f["severity"] for f in self.audit()],
                         ["unverified"])

    def test_percent_h_expanded(self):
        self.service("ExecStart=%h/bin/goodbin\n")
        self.assertEqual(self.audit(), [])

    def test_percent_i_unverified(self):
        self.service("ExecStart=/opt/%i/run\n", "app@.service")
        self.assertEqual([f["severity"] for f in self.audit()],
                         ["unverified"])

    def test_bare_name_on_path(self):
        self.service("Environment=PATH=%s\nExecStart=goodbin\n"
                     % self.bin_dir)
        self.assertEqual(self.audit(), [])

    def test_bare_name_not_on_path(self):
        self.service("Environment=PATH=%s\nExecStart=ghostbin-xyz\n"
                     % self.bin_dir)
        self.assertEqual(self.codes("error"), ["exec-not-on-path"])

    def test_execstart_reset_clears_no_execstart(self):
        # Empty ExecStart= resets; a later one wins (drop-in pattern).
        self.service("ExecStart=\nExecStart=%s\n" % self.good_bin)
        self.assertEqual(self.audit(), [])

    def test_no_execstart_warns(self):
        self.service("Type=simple\n")
        self.assertEqual(self.codes("warning"), ["no-exec-start"])

    def test_dbus_service_without_execstart_ok(self):
        self.service("Type=dbus\nBusName=org.example.App\n")
        self.assertEqual(self.audit(), [])

    def test_symlink_loop_program(self):
        loop = os.path.join(self.bin_dir, "loop")
        os.symlink(loop, loop)
        self.service("ExecStart=%s\n" % loop)
        findings = self.audit()
        self.assertEqual(findings[0]["code"], "exec-missing")
        self.assertIn("symlink loop", findings[0]["message"])


class TestWorkingDirectoryAndEnvFile(FakeHome):
    def test_workdir_missing(self):
        self.service("WorkingDirectory=/nonexistent/dir-xyz\n"
                     "ExecStart=%s\n" % self.good_bin)
        self.assertEqual(self.codes("error"), ["workdir-missing"])

    def test_workdir_tilde(self):
        self.service("WorkingDirectory=~\nExecStart=%s\n" % self.good_bin)
        self.assertEqual(self.audit(), [])

    def test_workdir_is_file(self):
        self.service("WorkingDirectory=%s\nExecStart=%s\n"
                     % (self.good_bin, self.good_bin))
        self.assertEqual(self.codes("error"), ["workdir-not-directory"])

    def test_workdir_var_unverified(self):
        self.service("WorkingDirectory=$HOME/work\nExecStart=%s\n"
                     % self.good_bin)
        self.assertEqual([f["severity"] for f in self.audit()],
                         ["unverified"])

    def test_envfile_missing_is_error(self):
        self.service("EnvironmentFile=/nonexistent/env-xyz\n"
                     "ExecStart=%s\n" % self.good_bin)
        self.assertEqual(self.codes("error"), ["envfile-missing"])

    def test_envfile_optional_missing_is_info(self):
        self.service("EnvironmentFile=-/nonexistent/env-xyz\n"
                     "ExecStart=%s\n" % self.good_bin)
        findings = self.audit()
        self.assertEqual([f["severity"] for f in findings], ["info"])
        self.assertEqual(findings[0]["code"], "envfile-optional-missing")

    def test_envfile_present_ok(self):
        env = os.path.join(self.home, "app.env")
        with open(env, "w") as fh:
            fh.write("A=1\n")
        self.service("EnvironmentFile=%s\nExecStart=%s\n"
                     % (env, self.good_bin))
        self.assertEqual(self.audit(), [])

    def test_envfile_percent_h(self):
        self.service("EnvironmentFile=%%h/missing.env\nExecStart=%s\n"
                     % self.good_bin)
        self.assertEqual(self.codes("error"), ["envfile-missing"])


class TestWantsAndMasked(FakeHome):
    def test_broken_wants_symlink(self):
        wants = os.path.join(self.user_dir, "default.target.wants")
        os.makedirs(wants)
        os.symlink(os.path.join(self.user_dir, "gone.service"),
                   os.path.join(wants, "gone.service"))
        self.assertEqual(self.codes("error"), ["wants-broken"])

    def test_good_wants_symlink(self):
        self.service("ExecStart=%s\n" % self.good_bin)
        wants = os.path.join(self.user_dir, "default.target.wants")
        os.makedirs(wants)
        os.symlink(os.path.join(self.user_dir, "app.service"),
                   os.path.join(wants, "app.service"))
        self.assertEqual(self.audit(), [])

    def test_wants_symlink_loop(self):
        wants = os.path.join(self.user_dir, "default.target.wants")
        os.makedirs(wants)
        loop = os.path.join(wants, "loop.service")
        os.symlink(loop, loop)
        findings = self.audit()
        self.assertEqual(findings[0]["code"], "wants-broken")
        self.assertIn("loop", findings[0]["message"])

    def test_masked_shadowing_real_unit(self):
        lower = os.path.join(self.home, "usr", "lib", "systemd", "user")
        self.write_unit("app.service",
                        "[Service]\nExecStart=%s\n" % self.good_bin,
                        directory=lower)
        os.symlink("/dev/null", os.path.join(self.user_dir, "app.service"))
        findings = self.audit()
        self.assertEqual([f["code"] for f in findings],
                         ["masked-shadows-real"])
        self.assertEqual(findings[0]["severity"], "warning")

    def test_masked_alone_is_info(self):
        os.symlink("/dev/null", os.path.join(self.user_dir, "app.service"))
        findings = self.audit()
        self.assertEqual([f["severity"] for f in findings], ["info"])

    def test_broken_unit_symlink(self):
        os.symlink("/nonexistent/target.service",
                   os.path.join(self.user_dir, "app.service"))
        self.assertEqual(self.codes("error"), ["unit-symlink-broken"])

    def test_shadowed_unit_info(self):
        lower = os.path.join(self.home, "usr", "lib", "systemd", "user")
        self.write_unit("app.service",
                        "[Service]\nExecStart=/nonexistent/lower\n",
                        directory=lower)
        self.service("ExecStart=%s\n" % self.good_bin)
        # Only the effective (upper) unit is audited for Exec problems.
        self.assertEqual(self.codes(), ["unit-shadowed"])


class TestMalformedAndHostile(FakeHome):
    def test_malformed_lines_warn_not_crash(self):
        self.write_unit("app.service",
                        "garbage line\n[Service\nExecStart=%s\n"
                        "no equals here\n" % self.good_bin)
        self.assertIn("unit-malformed", self.codes("warning"))

    def test_binary_unit_file(self):
        path = os.path.join(self.user_dir, "app.service")
        with open(path, "wb") as fh:
            fh.write(b"[Service]\x00\x01\x02")
        self.assertEqual(self.codes("warning"), ["unit-binary"])

    def test_fifo_unit_does_not_hang(self):
        os.mkfifo(os.path.join(self.user_dir, "app.service"))
        self.assertEqual(self.codes("warning"), ["unit-not-regular"])

    def test_huge_unit_file_truncated(self):
        big = "[Service]\nExecStart=%s\n" % self.good_bin
        big += "# padding\n" * 200000  # ~2.2 MB
        self.write_unit("app.service", big)
        self.assertIn("unit-truncated", self.codes("warning"))

    def test_empty_unit_file(self):
        self.write_unit("app.service", "")
        self.assertEqual(self.codes("warning"), ["no-exec-start"])

    def test_continuation_line(self):
        self.service("ExecStart=%s \\\n    --flag\n" % self.good_bin)
        self.assertEqual(self.audit(), [])

    def test_crlf(self):
        path = os.path.join(self.user_dir, "app.service")
        with open(path, "wb") as fh:
            fh.write(("[Service]\r\nExecStart=%s\r\n"
                      % self.good_bin).encode())
        self.assertEqual(self.audit(), [])

    @unittest.skipIf(os.getuid() == 0, "root can read anything")
    def test_unreadable_unit_file(self):
        path = self.service("ExecStart=%s\n" % self.good_bin)
        os.chmod(path, 0o000)
        try:
            self.assertEqual(self.codes("warning"), ["unit-unreadable"])
        finally:
            os.chmod(path, 0o644)

    def test_dropin_audited(self):
        self.service("ExecStart=%s\n" % self.good_bin)
        dropin = os.path.join(self.user_dir, "app.service.d")
        self.write_unit("override.conf",
                        "[Service]\nEnvironmentFile=/nonexistent/e\n",
                        directory=dropin)
        self.assertEqual(self.codes("error"), ["envfile-missing"])

    def test_timer_unit_reference_missing(self):
        self.write_unit("app.timer",
                        "[Timer]\nOnCalendar=daily\nUnit=ghost.service\n")
        self.assertEqual(self.codes("warning"), ["unit-ref-missing"])

    def test_timer_default_reference_ok(self):
        self.service("ExecStart=%s\n" % self.good_bin)
        self.write_unit("app.timer",
                        "[Timer]\nOnCalendar=daily\nUnit=app.service\n")
        self.assertEqual(self.audit(), [])


class TestCLI(FakeHome):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = uud.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_exit_0_clean(self):
        self.service("ExecStart=%s\n" % self.good_bin)
        code, out, _ = self.run_cli(["--home", self.home])
        self.assertEqual(code, 0)
        self.assertIn("no problems found", out)

    def test_exit_1_problems(self):
        self.service("ExecStart=/nonexistent/x\n")
        code, _, _ = self.run_cli(["--home", self.home])
        self.assertEqual(code, 1)

    def test_exit_0_with_only_info_and_unverified(self):
        self.service("ExecStartPre=-/nonexistent/pre\n"
                     "WorkingDirectory=$HOME/w\nExecStart=%s\n"
                     % self.good_bin)
        code, _, _ = self.run_cli(["--home", self.home])
        self.assertEqual(code, 0)

    def test_exit_2_bad_home(self):
        code, _, err = self.run_cli(
            ["--home", os.path.join(self.home, "nope")])
        self.assertEqual(code, 2)
        self.assertIn("not a directory", err)

    def test_json_output(self):
        self.service("ExecStart=/nonexistent/x\n")
        code, out, _ = self.run_cli(["--home", self.home, "--json"])
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertEqual(report["summary"]["error"], 1)
        self.assertEqual(report["units_found"], 1)
        self.assertEqual(report["findings"][0]["code"], "exec-missing")

    def test_empty_home_is_clean(self):
        code, out, _ = self.run_cli(["--home", self.home])
        self.assertEqual(code, 0)
        self.assertIn("units found: 0", out)


class TestParser(unittest.TestCase):
    def test_first_token_quotes(self):
        self.assertEqual(uud.first_token('"/a b/c" --x')[0], "/a b/c")
        self.assertEqual(uud.first_token("'/a b' --x")[0], "/a b")
        self.assertEqual(uud.first_token("/bin/true")[0], "/bin/true")
        self.assertEqual(uud.first_token("   ")[0], None)
        self.assertEqual(uud.first_token('"/unterminated')[0],
                         "/unterminated")


class TestRedTeam(FakeHome):
    def test_relative_masked_link_detected(self):
        lower = os.path.join(self.home, "usr", "lib", "systemd", "user")
        self.write_unit("app.service",
                        "[Service]\nExecStart=%s\n" % self.good_bin,
                        directory=lower)
        rel = os.path.relpath("/dev/null", self.user_dir)
        os.symlink(rel, os.path.join(self.user_dir, "app.service"))
        self.assertEqual(self.codes(), ["masked-shadows-real"])

    def test_dropin_provides_execstart(self):
        self.service("Type=simple\n")
        dropin = os.path.join(self.user_dir, "app.service.d")
        self.write_unit("override.conf",
                        "[Service]\nExecStart=%s\n" % self.good_bin,
                        directory=dropin)
        self.assertEqual(self.audit(), [])

    def test_execstop_only_service_ok(self):
        self.service("Type=oneshot\nRemainAfterExit=yes\n"
                     "ExecStop=%s\n" % self.good_bin)
        self.assertEqual(self.audit(), [])

    def test_vendor_stub_not_warned(self):
        lower = os.path.join(self.home, "usr", "lib", "systemd", "user")
        self.write_unit("special.service",
                        "[Service]\nSuccessAction=exit-force\n",
                        directory=lower)
        self.assertEqual(self.audit(), [])

    def test_terminal_escape_in_unit_sanitized(self):
        self.write_unit("app.service",
                        "[Service]\nExecStart=/nonexistent/\x1b[31mred\n")
        out = io.StringIO()
        with redirect_stdout(out):
            uud.main(["--home", self.home])
        self.assertNotIn("\x1b", out.getvalue())

    def test_duplicate_search_path_deduped(self):
        lower = os.path.join(self.home, "usr", "lib", "systemd", "user")
        self.write_unit("app.service",
                        "[Service]\nExecStart=%s\n" % self.good_bin,
                        directory=lower)
        alias = os.path.join(self.home, "lib", "systemd", "user")
        os.makedirs(os.path.dirname(alias), exist_ok=True)
        os.symlink(lower, alias)
        self.assertEqual(self.audit(), [])

    def test_shell_metachars_not_executed(self):
        marker = os.path.join(self.home, "pwned")
        self.service("ExecStart=/bin/sh -c 'touch %s'\n" % marker)
        self.audit()
        self.assertFalse(os.path.exists(marker))


if __name__ == "__main__":
    unittest.main()
