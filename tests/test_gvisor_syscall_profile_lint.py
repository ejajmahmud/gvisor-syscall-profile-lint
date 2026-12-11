import contextlib
import io
import json
import os
import tempfile
import unittest
from gvisor_syscall_profile_lint import (
    ProfileSyntaxError,
    RiskSeverity,
    SyscallProfileLinter,
)
from gvisor_syscall_profile_lint.cli import main


class TestGvisorSyscallProfileLint(unittest.TestCase):
    def test_flags_all_five_requested_high_risk_syscalls(self):
        profile = {
            "defaultAction": "SCMP_ACT_ERRNO",
            "gvisorPlatform": "systrap",
            "syscalls": [{
                "names": ["read", "ptrace", "mount", "kexec_load", "unshare", "bpf"],
                "action": "SCMP_ACT_ALLOW",
            }],
        }
        report = SyscallProfileLinter().audit(profile)
        self.assertFalse(report.passed)
        self.assertEqual(set(report.high_risk_hits), {"bpf", "kexec_load", "mount", "ptrace", "unshare"})
        self.assertEqual(report.risk_score, 100)

    def test_permissive_default_action_flags_critical_exposure(self):
        profile = {
            "defaultAction": "SCMP_ACT_ALLOW",
            "syscalls": [{"names": ["kexec_load"], "action": "SCMP_ACT_ERRNO"}],
        }
        report = SyscallProfileLinter().audit(profile)
        self.assertFalse(report.passed)
        rule_ids = {f.rule_id for f in report.findings}
        self.assertIn("PERMISSIVE_DEFAULT_ACTION", rule_ids)
        self.assertIn("IMPLICIT_HIGH_RISK_EXPOSURE", rule_ids)
        self.assertNotIn("kexec_load", report.high_risk_hits)

    def test_synthesize_minimal_strips_dangerous_calls_and_passes_audit(self):
        linter = SyscallProfileLinter()
        minimal = linter.synthesize_minimal(
            observed_syscalls=["read", "write", "ptrace", "bpf", "mount"],
            capabilities=("core_runtime", "file_read"),
        )
        self.assertEqual(minimal["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertEqual(set(minimal["metadata"]["stripped_high_risk"]), {"bpf", "mount", "ptrace"})
        re_audit = linter.audit(minimal)
        self.assertTrue(re_audit.passed)
        self.assertEqual(re_audit.high_risk_hits, [])

    def test_waived_syscalls_and_clone_guard_behavior(self):
        linter = SyscallProfileLinter(waived_syscalls=["ptrace"])
        minimal = linter.synthesize_minimal(observed_syscalls=["ptrace"], capabilities=("core_runtime", "process_spawn"))
        report = linter.audit(minimal)
        self.assertTrue(report.passed)
        clone_rules = [r for r in minimal["syscalls"] if "clone" in r["names"]]
        self.assertEqual(len(clone_rules), 1)
        self.assertIn("args", clone_rules[0])

    def test_diff_profiles_reports_removed_and_added(self):
        linter = SyscallProfileLinter()
        before = {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read", "ptrace"], "action": "SCMP_ACT_ALLOW"}]}
        after = {"defaultAction": "SCMP_ACT_ERRNO", "syscalls": [{"names": ["read", "write"], "action": "SCMP_ACT_ALLOW"}]}
        diff = linter.diff_profiles(before, after)
        self.assertEqual(diff["removed"], ["ptrace"])
        self.assertEqual(diff["added"], ["write"])
        self.assertEqual(diff["retained"], ["read"])

    def test_invalid_profile_raises_syntax_error(self):
        with self.assertRaises(ProfileSyntaxError):
            SyscallProfileLinter().audit({"foo": "bar"})
        with self.assertRaises(ProfileSyntaxError):
            SyscallProfileLinter().synthesize_minimal(capabilities=("nonexistent_cap",))

    def test_cli_demo_and_strict_file_mode(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertIn("synthesized_minimal", payload)

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "seccomp.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"defaultAction": "SCMP_ACT_ALLOW", "syscalls": []}, fh)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--profile", path, "--strict"])
            self.assertEqual(rc2, 1)
