"""Core seccomp and gVisor syscall profile auditor and minimal allowlist synthesizer."""
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


class RiskSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ProfileSyntaxError(ValueError):
    """Raised when a seccomp or gVisor profile cannot be parsed."""


HIGH_RISK_SYSCALLS: Dict[str, Tuple[RiskSeverity, str]] = {
    "ptrace": (RiskSeverity.CRITICAL, "Process debugging enables memory/register injection and sandbox escape"),
    "process_vm_readv": (RiskSeverity.CRITICAL, "Cross-process memory read bypasses isolation boundaries"),
    "process_vm_writev": (RiskSeverity.CRITICAL, "Cross-process memory write enables arbitrary code injection"),
    "mount": (RiskSeverity.CRITICAL, "Filesystem mount permits host tree remounting or procfs escapes"),
    "umount2": (RiskSeverity.HIGH, "Unmounting filesystems can disrupt sandbox isolation"),
    "pivot_root": (RiskSeverity.CRITICAL, "Changing root mount enables breakout from chroot/pivot jails"),
    "chroot": (RiskSeverity.HIGH, "Chroot manipulation risks filesystem confinement bypass"),
    "kexec_load": (RiskSeverity.CRITICAL, "Loads new kernel image into memory"),
    "kexec_file_load": (RiskSeverity.CRITICAL, "Loads signed/unsigned kernel image via fd"),
    "init_module": (RiskSeverity.CRITICAL, "Loads arbitrary kernel modules into host/sentry"),
    "finit_module": (RiskSeverity.CRITICAL, "Loads kernel modules from file descriptor"),
    "delete_module": (RiskSeverity.HIGH, "Unloads active kernel modules"),
    "unshare": (RiskSeverity.CRITICAL, "Creates new namespaces; common userns privilege escalation vector"),
    "setns": (RiskSeverity.CRITICAL, "Reassociates process with external kernel namespaces"),
    "bpf": (RiskSeverity.CRITICAL, "eBPF program loading exposes verifier bugs and kernel memory"),
    "perf_event_open": (RiskSeverity.HIGH, "Performance counters enable side-channel / KASLR leaks"),
    "userfaultfd": (RiskSeverity.HIGH, "User-space page faults aid race-condition kernel exploits"),
    "open_by_handle_at": (RiskSeverity.CRITICAL, "Container file-handle breakout via CAP_DAC_READ_SEARCH"),
    "name_to_handle_at": (RiskSeverity.MEDIUM, "Exposes raw filesystem handles"),
    "reboot": (RiskSeverity.CRITICAL, "Reboots or halts host/virtualized environment"),
    "swapon": (RiskSeverity.HIGH, "Activates swap files/devices"),
    "swapoff": (RiskSeverity.HIGH, "Deactivates swap files/devices"),
    "iopl": (RiskSeverity.CRITICAL, "Grants direct x86 I/O port privilege level"),
    "ioperm": (RiskSeverity.CRITICAL, "Sets port I/O permissions"),
    "keyctl": (RiskSeverity.HIGH, "Kernel keyring manipulation across namespaces"),
    "add_key": (RiskSeverity.MEDIUM, "Installs keys into kernel keyring"),
    "request_key": (RiskSeverity.MEDIUM, "Requests keys from kernel keyring"),
    "syslog": (RiskSeverity.MEDIUM, "Reads kernel ring buffer dmesg logs"),
    "acct": (RiskSeverity.HIGH, "Enables/disables BSD process accounting"),
    "settimeofday": (RiskSeverity.HIGH, "Modifies system wall-clock time"),
    "clock_settime": (RiskSeverity.HIGH, "Modifies POSIX system clocks"),
    "quotactl": (RiskSeverity.HIGH, "Manipulates disk quotas"),
    "personality": (RiskSeverity.MEDIUM, "Changes execution domain flags (e.g. READ_IMPLIES_EXEC)"),
}

CAPABILITY_SYSCALL_GROUPS: Dict[str, Tuple[str, ...]] = {
    "core_runtime": (
        "read", "write", "close", "fstat", "newfstatat", "lseek", "mmap", "mprotect",
        "munmap", "brk", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "ioctl",
        "pread64", "pwrite64", "readv", "writev", "access", "dup", "dup2", "dup3",
        "fcntl", "flock", "fsync", "fdatasync", "getpid", "getppid", "getuid",
        "geteuid", "getgid", "getegid", "gettid", "arch_prctl", "set_tid_address",
        "set_robust_list", "rseq", "futex", "nanosleep", "clock_gettime", "clock_nanosleep",
        "getrandom", "exit", "exit_group", "prlimit64", "uname", "sysinfo",
    ),
    "file_read": (
        "openat", "openat2", "statx", "readlink", "readlinkat", "getdents64",
        "getcwd", "chdir", "fchdir",
    ),
    "file_write": (
        "mkdirat", "unlinkat", "renameat", "renameat2", "ftruncate", "fchmod",
        "fchmodat", "symlinkat", "utimensat",
    ),
    "process_spawn": (
        "clone", "clone3", "vfork", "execve", "execveat", "wait4", "waitid",
        "pipe", "pipe2", "kill", "tgkill", "tkill", "prctl", "sigaltstack",
    ),
    "event_loop": (
        "epoll_create1", "epoll_ctl", "epoll_wait", "epoll_pwait", "poll", "ppoll",
        "select", "pselect6", "eventfd2", "timerfd_create", "timerfd_settime",
    ),
    "network_client": (
        "socket", "connect", "getsockname", "getpeername", "sendto", "recvfrom",
        "sendmsg", "recvmsg", "shutdown", "setsockopt", "getsockopt", "socketpair",
    ),
}

_GVISOR_PLATFORMS: Set[str] = {"systrap", "kvm", "ptrace"}
_ALLOWED_ACTIONS: Set[str] = {"SCMP_ACT_ALLOW", "SCMP_ACT_LOG", "SCMP_ACT_TRACE"}
_RESTRICTIVE_DEFAULT_ACTIONS: Set[str] = {"SCMP_ACT_ERRNO", "SCMP_ACT_KILL", "SCMP_ACT_KILL_PROCESS", "SCMP_ACT_TRAP"}
_CLONE_NEWUSER_BIT = 0x10000000


@dataclass
class LintFinding:
    rule_id: str
    severity: RiskSeverity
    syscall: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "syscall": self.syscall,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class LintReport:
    default_action: str
    gvisor_platform: Optional[str]
    allowed_count: int
    high_risk_hits: List[str]
    risk_score: int
    passed: bool
    findings: List[LintFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "default_action": self.default_action,
            "gvisor_platform": self.gvisor_platform,
            "allowed_count": self.allowed_count,
            "high_risk_hits": self.high_risk_hits,
            "risk_score": self.risk_score,
            "passed": self.passed,
            "findings": [f.to_dict() for f in self.findings],
        }


class SyscallProfileLinter:
    """Audits seccomp/gVisor syscall profiles and synthesizes minimal allowlists."""

    def __init__(self, waived_syscalls: Iterable[str] = ()) -> None:
        self.waived_syscalls: Set[str] = {s.strip() for s in waived_syscalls if s.strip()}

    def _normalize_profile(self, profile: Dict[str, Any]) -> Tuple[str, Optional[str], List[Dict[str, Any]]]:
        if not isinstance(profile, dict):
            raise ProfileSyntaxError("Profile must be a JSON object")

        platform = profile.get("gvisorPlatform") or profile.get("gvisor_platform")
        if "syscalls" in profile:
            if not isinstance(profile["syscalls"], list):
                raise ProfileSyntaxError("'syscalls' must be a list of rule dicts")
            default_action = str(profile.get("defaultAction", "SCMP_ACT_ERRNO"))
            return default_action, platform, profile["syscalls"]

        if "allowed_syscalls" in profile:
            names = list(profile["allowed_syscalls"])
            return "SCMP_ACT_ERRNO", platform, [{"names": names, "action": "SCMP_ACT_ALLOW"}]

        raise ProfileSyntaxError("Profile must contain 'syscalls' (OCI seccomp) or 'allowed_syscalls'")

    def audit(self, profile: Dict[str, Any]) -> LintReport:
        """Audit a seccomp/gVisor profile and return structured risk findings."""
        default_action, platform, rules = self._normalize_profile(profile)
        findings: List[LintFinding] = []
        allowed_syscalls: Set[str] = set()
        denied_syscalls: Set[str] = set()
        high_risk_hits: Set[str] = set()

        if platform is not None and platform not in _GVISOR_PLATFORMS:
            findings.append(LintFinding(
                rule_id="GVISOR_UNKNOWN_PLATFORM",
                severity=RiskSeverity.MEDIUM,
                syscall="*",
                message=f"Unknown gVisor platform {platform!r}; expected one of {sorted(_GVISOR_PLATFORMS)}",
                remediation="Use 'systrap' (recommended) or 'kvm' for gVisor runsc",
            ))
        elif platform == "ptrace":
            findings.append(LintFinding(
                rule_id="GVISOR_PTRACE_PLATFORM",
                severity=RiskSeverity.LOW,
                syscall="ptrace",
                message="gVisor 'ptrace' platform incurs higher syscall interception overhead than 'systrap'",
                remediation="Prefer gVisor 'systrap' platform on Linux >= 5.10",
            ))

        if default_action not in _RESTRICTIVE_DEFAULT_ACTIONS:
            findings.append(LintFinding(
                rule_id="PERMISSIVE_DEFAULT_ACTION",
                severity=RiskSeverity.CRITICAL,
                syscall="*",
                message=f"defaultAction={default_action!r} permits unlisted syscalls (denylist anti-pattern)",
                remediation="Set defaultAction to 'SCMP_ACT_ERRNO' and explicitly allowlist required syscalls",
            ))

        for rule in rules:
            if not isinstance(rule, dict):
                raise ProfileSyntaxError("Each rule in 'syscalls' must be a dict")
            action = str(rule.get("action", ""))
            names = rule.get("names") or []
            args = rule.get("args") or []
            if not isinstance(names, list):
                raise ProfileSyntaxError("Rule 'names' must be a list of syscall names")

            if action in _ALLOWED_ACTIONS:
                for raw_name in names:
                    sc = str(raw_name).strip()
                    if not sc:
                        continue
                    allowed_syscalls.add(sc)
                    if sc in HIGH_RISK_SYSCALLS and sc not in self.waived_syscalls:
                        sev, reason = HIGH_RISK_SYSCALLS[sc]
                        high_risk_hits.add(sc)
                        findings.append(LintFinding(
                            rule_id="HIGH_RISK_SYSCALL_ALLOWED",
                            severity=sev,
                            syscall=sc,
                            message=f"Syscall {sc!r} allowed by {action}: {reason}",
                            remediation=f"Remove {sc!r} from allowlist or move to SCMP_ACT_ERRNO",
                        ))
                    if sc in ("clone", "clone3") and not args:
                        findings.append(LintFinding(
                            rule_id="UNCONSTRAINED_CLONE_NAMESPACES",
                            severity=RiskSeverity.MEDIUM,
                            syscall=sc,
                            message=f"Syscall {sc!r} allowed without CLONE_NEWUSER argument mask",
                            remediation="Add seccomp args mask rejecting CLONE_NEWUSER (0x10000000) / CLONE_NEWNS",
                        ))
                    if sc == "socket" and not args:
                        findings.append(LintFinding(
                            rule_id="UNCONSTRAINED_SOCKET_DOMAIN",
                            severity=RiskSeverity.LOW,
                            syscall=sc,
                            message="Syscall 'socket' allowed without AF_INET/AF_INET6/AF_UNIX domain filter",
                            remediation="Restrict socket arg[0] to AF_UNIX, AF_INET, and AF_INET6",
                        ))
            else:
                for raw_name in names:
                    denied_syscalls.add(str(raw_name).strip())

        if default_action in _ALLOWED_ACTIONS:
            for sc, (sev, reason) in sorted(HIGH_RISK_SYSCALLS.items()):
                if sc not in denied_syscalls and sc not in self.waived_syscalls:
                    high_risk_hits.add(sc)
                    findings.append(LintFinding(
                        rule_id="IMPLICIT_HIGH_RISK_EXPOSURE",
                        severity=sev,
                        syscall=sc,
                        message=f"Default-allow profile leaves {sc!r} unblocked: {reason}",
                        remediation=f"Switch to SCMP_ACT_ERRNO default or explicitly deny {sc!r}",
                    ))

        weights = {
            RiskSeverity.CRITICAL: 30,
            RiskSeverity.HIGH: 18,
            RiskSeverity.MEDIUM: 8,
            RiskSeverity.LOW: 3,
        }
        risk_score = min(100, sum(weights[f.severity] for f in findings))
        blocking = any(f.severity in (RiskSeverity.CRITICAL, RiskSeverity.HIGH) for f in findings)
        return LintReport(
            default_action=default_action,
            gvisor_platform=platform,
            allowed_count=len(allowed_syscalls),
            high_risk_hits=sorted(high_risk_hits),
            risk_score=risk_score,
            passed=not blocking,
            findings=findings,
        )

    def synthesize_minimal(
        self,
        observed_syscalls: Sequence[str] = (),
        capabilities: Sequence[str] = ("core_runtime", "file_read"),
        gvisor_platform: str = "systrap",
        include_clone_userns_guard: bool = True,
    ) -> Dict[str, Any]:
        """Synthesize a minimal SCMP_ACT_ERRNO allowlist stripping high-risk syscalls."""
        allowed: Set[str] = set()
        for cap in capabilities:
            if cap not in CAPABILITY_SYSCALL_GROUPS:
                raise ProfileSyntaxError(f"Unknown capability group: {cap!r}")
            allowed.update(CAPABILITY_SYSCALL_GROUPS[cap])

        for sc in observed_syscalls:
            name = sc.strip()
            if name:
                allowed.add(name)

        stripped = sorted(sc for sc in allowed if sc in HIGH_RISK_SYSCALLS and sc not in self.waived_syscalls)
        allowed -= set(stripped)

        rule_entries: List[Dict[str, Any]] = []
        plain_allowed = sorted(sc for sc in allowed if not (include_clone_userns_guard and sc == "clone"))
        if plain_allowed:
            rule_entries.append({"names": plain_allowed, "action": "SCMP_ACT_ALLOW"})

        if include_clone_userns_guard and "clone" in allowed:
            rule_entries.append({
                "names": ["clone"],
                "action": "SCMP_ACT_ALLOW",
                "args": [
                    {
                        "index": 0,
                        "value": _CLONE_NEWUSER_BIT,
                        "valueTwo": 0,
                        "op": "SCMP_CMP_MASKED_EQ",
                    }
                ],
                "comment": "Permit thread/process clone without unprivileged user namespace creation",
            })

        rule_entries.append({
            "names": sorted(HIGH_RISK_SYSCALLS.keys()),
            "action": "SCMP_ACT_ERRNO",
            "errnoRet": 1,
        })

        return {
            "defaultAction": "SCMP_ACT_ERRNO",
            "defaultErrnoRet": 1,
            "gvisorPlatform": gvisor_platform,
            "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_AARCH64"],
            "syscalls": rule_entries,
            "metadata": {
                "stripped_high_risk": stripped,
                "capabilities": list(capabilities),
                "total_allowed": len(allowed),
            },
        }

    def diff_profiles(self, before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, List[str]]:
        """Compare allowed syscalls between two OCI seccomp profiles."""
        def extract_allowed(prof: Dict[str, Any]) -> Set[str]:
            _, _, rules = self._normalize_profile(prof)
            out: Set[str] = set()
            for r in rules:
                if r.get("action") in _ALLOWED_ACTIONS:
                    out.update(str(n).strip() for n in r.get("names", []) if str(n).strip())
            return out

        b_set = extract_allowed(before)
        a_set = extract_allowed(after)
        return {
            "removed": sorted(b_set - a_set),
            "added": sorted(a_set - b_set),
            "retained": sorted(b_set & a_set),
        }
