"""CLI for gVisor Syscall Profile Lint."""
import argparse
import json
from typing import List, Optional
from .core import SyscallProfileLinter


def _demo_profile() -> dict:
    return {
        "defaultAction": "SCMP_ACT_ERRNO",
        "gvisorPlatform": "systrap",
        "syscalls": [
            {
                "names": ["read", "write", "openat", "close", "ptrace", "mount", "unshare", "bpf", "exit_group"],
                "action": "SCMP_ACT_ALLOW",
            }
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Audit seccomp/gVisor syscall profiles and synthesize minimal allowlists")
    parser.add_argument("--profile", help="Path to OCI seccomp or gVisor JSON profile")
    parser.add_argument("--synthesize", action="store_true", help="Also emit synthesized minimal allowlist")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if audit fails due to critical/high findings")
    args = parser.parse_args(argv)

    if args.profile:
        with open(args.profile, "r", encoding="utf-8") as fh:
            profile = json.load(fh)
    else:
        profile = _demo_profile()

    linter = SyscallProfileLinter()
    report = linter.audit(profile)
    output = {"audit": report.to_dict()}

    if args.synthesize or not args.profile:
        observed = []
        for rule in profile.get("syscalls", []):
            if rule.get("action") == "SCMP_ACT_ALLOW":
                observed.extend(rule.get("names", []))
        minimal = linter.synthesize_minimal(observed_syscalls=observed)
        output["synthesized_minimal"] = minimal
        output["diff"] = linter.diff_profiles(profile, minimal)

    print(json.dumps(output, indent=2))
    if args.strict and not report.passed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
