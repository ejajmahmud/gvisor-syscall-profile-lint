"""gVisor Syscall Profile Lint: audit seccomp/gVisor profiles and synthesize minimal allowlists."""
from .core import (
    CAPABILITY_SYSCALL_GROUPS,
    HIGH_RISK_SYSCALLS,
    LintFinding,
    LintReport,
    ProfileSyntaxError,
    RiskSeverity,
    SyscallProfileLinter,
)

__version__ = "0.1.0"
__all__ = [
    "CAPABILITY_SYSCALL_GROUPS",
    "HIGH_RISK_SYSCALLS",
    "LintFinding",
    "LintReport",
    "ProfileSyntaxError",
    "RiskSeverity",
    "SyscallProfileLinter",
]
