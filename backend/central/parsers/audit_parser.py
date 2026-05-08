"""SLAID Audit Log Parser — Parse Linux auditd log lines.

FIXES vs original:
1. Extracts ppid correctly (was mapped to threadID before)
2. Extracts syscallID, argsNum, processName (comm) for BETH feature mapping
3. Handles multi-line audit messages (SYSCALL + EXECVE + CWD + PATH)
"""
from __future__ import annotations

import re
import time
from typing import Any


_AUDIT_MSG_RE = re.compile(
    r"type=(\S+)\s+msg=audit\((\d+[\.\d]*):(\d+)\):\s*(.*)"
)
_FIELD_RE = re.compile(r'(\w+)="([^"]*)"')
_FIELD_ESCAPED_RE = re.compile(r"(\w+)=(\S+)")


def parse_audit_line(line: str) -> dict[str, Any] | None:
    if not line or not line.strip():
        return None
    line = line.strip()

    msg_match = _AUDIT_MSG_RE.match(line)
    if not msg_match:
        return None

    audit_type = msg_match.group(1)
    timestamp_str = msg_match.group(2)
    serial = msg_match.group(3)
    rest = msg_match.group(4)

    result: dict[str, Any] = {
        "log_type": "audit",
        "audit_type": audit_type,
        "timestamp": _parse_audit_timestamp(timestamp_str),
        "serial": serial,
        "raw_message": line,
    }

    fields = {}
    for match in _FIELD_RE.finditer(rest):
        fields[match.group(1)] = match.group(2)
    for match in _FIELD_ESCAPED_RE.finditer(rest):
        key = match.group(1)
        if key not in fields:
            fields[key] = match.group(2)

    result["processID"] = _int(fields.get("pid"))
    result["ppid"] = _int(fields.get("ppid"))
    result["threadID"] = _int(fields.get("tid", fields.get("pid")))
    result["syscallID"] = _int(fields.get("syscall"))
    result["returnValue"] = _int(fields.get("exit"))
    result["exitCode"] = _int(fields.get("exit"))
    result["argsNum"] = _int(fields.get("argc", fields.get("items", 0)))
    result["userID"] = _int(fields.get("uid"))
    result["auid"] = _int(fields.get("auid", -1))
    result["sessionID"] = _int(fields.get("ses"))
    result["success"] = fields.get("success", "no").lower() == "yes"
    result["processName"] = fields.get("comm", "unknown")
    result["eventName"] = _syscall_name(_int(fields.get("syscall")))
    result["hostName"] = fields.get("host", "unknown")
    result["command"] = fields.get("comm", "")
    result["arch"] = fields.get("arch", "")

    if audit_type == "EXECVE":
        args = []
        for i in range(_int(fields.get("argc", 0))):
            arg = fields.get(f"a{i}", "")
            if arg:
                args.append(arg)
        result["command"] = f"{result['processName']} {' '.join(args)}"

    return result


def _parse_audit_timestamp(ts_str: str) -> float:
    try:
        return float(ts_str)
    except (ValueError, TypeError):
        return time.time()


def _syscall_name(syscall_num: int) -> str:
    SYSCALL_MAP = {
        0: "read", 1: "write", 2: "open", 3: "close", 4: "stat",
        5: "fstat", 6: "lstat", 7: "poll", 8: "lseek", 9: "mmap",
        10: "mprotect", 11: "munmap", 12: "brk", 13: "rt_sigaction",
        14: "rt_sigprocmask", 15: "rt_sigreturn", 16: "ioctl", 17: "pread64",
        18: "pwrite64", 19: "readv", 20: "writev", 21: "access",
        22: "pipe", 23: "select", 24: "sched_yield", 25: "mremap",
        26: "msync", 27: "mincore", 28: "madvise", 29: "shmget",
        30: "shmat", 31: "shmctl", 33: "dup", 34: "dup2", 35: "pause",
        36: "nanosleep", 37: "getitimer", 38: "alarm", 39: "setitimer",
        40: "getpid", 41: "sendfile", 42: "socket", 43: "connect",
        44: "accept", 45: "sendto", 46: "recvfrom", 47: "sendmsg",
        48: "recvmsg", 49: "shutdown", 50: "bind", 51: "listen",
        52: "getsockname", 53: "getpeername", 54: "socketpair",
        55: "setsockopt", 56: "getsockopt", 57: "clone", 58: "fork",
        59: "vfork", 60: "execve", 61: "exit", 62: "wait4",
        63: "kill", 64: "uname", 66: "getuid", 67: "geteuid",
        68: "getgid", 69: "getegid", 72: "fcntl", 78: "getdents",
        79: "getcwd", 80: "chdir", 82: "rename", 83: "mkdir",
        84: "rmdir", 85: "creat", 86: "link", 87: "unlink",
        88: "symlink", 89: "readlink", 90: "chmod", 91: "chown",
        92: "lchown", 94: "lstat", 95: "poll", 96: "getppid",
        99: "syslog", 102: "getuid", 104: "getgid", 105: "setuid",
        106: "setgid", 107: "seteuid", 108: "setegid", 110: "getrlimit",
        111: "setrlimit", 113: "setresuid", 114: "getresuid",
        115: "setresgid", 116: "getresgid", 117: "setfsuid",
        157: "prctl", 158: "arch_prctl", 186: "gettid",
        202: "futex", 204: "sched_setaffinity",
        257: "openat", 262: "newfstatat", 263: "unlinkat",
        264: "renameat", 265: "linkat", 266: "symlinkat",
        267: "readlinkat", 268: "fchmodat", 269: "faccessat",
        280: "utimensat", 281: "epoll_create", 282: "epoll_ctl",
        283: "epoll_wait",
    }
    return SYSCALL_MAP.get(syscall_num, f"syscall_{syscall_num}")


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


