"""
ThreatHunter v3.0 - Hardened Windows host detection

Defensive blue-team tool. Performs:
  - Real hidden-process detection (NtQuerySystemInformation vs psutil/EnumProcesses/Toolhelp32)
  - Persistence sweep (Run keys, scheduled tasks, services, startup, IFEO, AppInit_DLLs,
    Winlogon, screen saver, BHOs, WMI subscriptions)
  - Driver enumeration + Authenticode signature verification (batched)
  - File entropy + VirusTotal + YARA + AMSI scanning of user-writable paths
  - Real-time process diff and connection monitoring
  - Network beaconing detection (CV-of-intervals)
  - ETW subscription via pywintrace (if installed) or wevtutil polling fallback
  - AMSI buffer scanning for suspicious files / memory regions
  - Structured output: console, rotating JSONL, optional syslog, optional webhook

Windows-only. Many checks degrade gracefully without admin.
Press ESC to quit cleanly.

Configuration: see config.toml in the same directory as this script.
"""

from __future__ import annotations

import argparse
import collections
import ctypes
import glob
import hashlib
import ipaddress
import json
import logging
import logging.handlers
import math
import os
import queue
import socket
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

# ----- platform guard ---------------------------------------------------------
if sys.platform != "win32":
    print("threathunter.py is Windows-only.", file=sys.stderr)
    sys.exit(1)

VERSION = "3.0.0"
SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = SCRIPT_DIR / "config.toml"

# ----- optional dependencies --------------------------------------------------
try:
    from colorama import Fore, Style, init as _colorama_init
    _colorama_init(autoreset=True)
    HAS_COLORAMA = True
except ImportError:
    class Fore:                                                   # type: ignore
        RED = "\033[91m"
        GREEN = "\033[92m"
        YELLOW = "\033[93m"
        CYAN = "\033[96m"
        MAGENTA = "\033[95m"
        WHITE = "\033[97m"
        RESET = "\033[0m"
    class Style:                                                  # type: ignore
        BRIGHT = ""
        DIM = ""
        NORMAL = ""
        RESET_ALL = "\033[0m"
    HAS_COLORAMA = False

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    psutil = None                                                  # type: ignore
    HAS_PSUTIL = False

try:
    import wmi
    HAS_WMI = True
except ImportError:
    wmi = None                                                     # type: ignore
    HAS_WMI = False

try:
    import winreg
    HAS_WINREG = True
except ImportError:
    winreg = None                                                  # type: ignore
    HAS_WINREG = False

try:
    import yara
    HAS_YARA = True
except Exception:
    yara = None                                                    # type: ignore
    HAS_YARA = False

try:
    import vt
    HAS_VT = True
except Exception:
    vt = None                                                      # type: ignore
    HAS_VT = False

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    requests = None                                                # type: ignore
    HAS_REQUESTS = False

try:
    import etw                                                     # pywintrace
    HAS_PYWINTRACE = True
except Exception:
    etw = None                                                     # type: ignore
    HAS_PYWINTRACE = False

try:
    import msvcrt
    HAS_MSVCRT = True
except ImportError:
    msvcrt = None                                                  # type: ignore
    HAS_MSVCRT = False

# tomllib is stdlib in 3.11+
try:
    import tomllib                                                 # type: ignore
    HAS_TOMLLIB = True
except ImportError:
    try:
        import tomli as tomllib                                    # type: ignore
        HAS_TOMLLIB = True
    except ImportError:
        tomllib = None                                             # type: ignore
        HAS_TOMLLIB = False

# ============================================================================
#  Win32 ctypes definitions
# ============================================================================
ntdll    = ctypes.WinDLL("ntdll",    use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi    = ctypes.WinDLL("psapi",    use_last_error=True)
user32   = ctypes.WinDLL("user32",   use_last_error=True)
shell32  = ctypes.WinDLL("shell32",  use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

NTSTATUS = ctypes.c_long
ULONG    = ctypes.c_ulong
ULONG_PTR = ctypes.c_size_t
HANDLE   = wintypes.HANDLE
DWORD    = wintypes.DWORD
LPVOID   = wintypes.LPVOID
BOOL     = wintypes.BOOL

STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
STATUS_SUCCESS              = 0x00000000

SystemProcessInformation = 5

# Process access rights
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_QUERY_INFORMATION         = 0x0400
PROCESS_VM_READ                   = 0x0010

# Toolhelp32
TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE  = 0x00000008

class UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length",        ctypes.c_ushort),
        ("MaximumLength", ctypes.c_ushort),
        ("Buffer",        ctypes.c_wchar_p),
    ]

class CLIENT_ID(ctypes.Structure):
    _fields_ = [
        ("UniqueProcess", HANDLE),
        ("UniqueThread",  HANDLE),
    ]

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize",              DWORD),
        ("cntUsage",            DWORD),
        ("th32ProcessID",       DWORD),
        ("th32DefaultHeapID",   ULONG_PTR),
        ("th32ModuleID",        DWORD),
        ("cntThreads",          DWORD),
        ("th32ParentProcessID", DWORD),
        ("pcPriClassBase",      ctypes.c_long),
        ("dwFlags",             DWORD),
        ("szExeFile",           ctypes.c_wchar * 260),
    ]

# NtQuerySystemInformation
ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, ULONG, ctypes.POINTER(ULONG)]
ntdll.NtQuerySystemInformation.restype  = NTSTATUS

# psapi
psapi.EnumProcesses.argtypes      = [ctypes.POINTER(DWORD), DWORD, ctypes.POINTER(DWORD)]
psapi.EnumProcesses.restype       = BOOL
psapi.EnumDeviceDrivers.argtypes  = [ctypes.POINTER(LPVOID), DWORD, ctypes.POINTER(DWORD)]
psapi.EnumDeviceDrivers.restype   = BOOL
psapi.GetDeviceDriverFileNameW.argtypes = [LPVOID, ctypes.c_wchar_p, DWORD]
psapi.GetDeviceDriverFileNameW.restype  = DWORD
psapi.EnumProcessModulesEx.argtypes = [HANDLE, ctypes.POINTER(wintypes.HMODULE), DWORD, ctypes.POINTER(DWORD), DWORD]
psapi.EnumProcessModulesEx.restype  = BOOL
psapi.GetModuleFileNameExW.argtypes = [HANDLE, wintypes.HMODULE, ctypes.c_wchar_p, DWORD]
psapi.GetModuleFileNameExW.restype  = DWORD

# kernel32
kernel32.OpenProcess.argtypes              = [DWORD, BOOL, DWORD]
kernel32.OpenProcess.restype               = HANDLE
kernel32.CloseHandle.argtypes              = [HANDLE]
kernel32.CloseHandle.restype               = BOOL
kernel32.QueryFullProcessImageNameW.argtypes = [HANDLE, DWORD, ctypes.c_wchar_p, ctypes.POINTER(DWORD)]
kernel32.QueryFullProcessImageNameW.restype  = BOOL
kernel32.CreateToolhelp32Snapshot.argtypes = [DWORD, DWORD]
kernel32.CreateToolhelp32Snapshot.restype  = HANDLE
kernel32.Process32FirstW.argtypes          = [HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype           = BOOL
kernel32.Process32NextW.argtypes           = [HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype            = BOOL

LIST_MODULES_ALL = 0x03
INVALID_HANDLE_VALUE = HANDLE(-1).value

# ============================================================================
#  Logging helpers
# ============================================================================
SEVERITY_COLORS = {
    "INFO":     Fore.CYAN,
    "LOW":      Fore.WHITE,
    "MEDIUM":   Fore.YELLOW,
    "HIGH":     Fore.MAGENTA,
    "CRITICAL": Fore.RED,
    "SUCCESS":  Fore.GREEN,
    "WARN":     Fore.YELLOW,
    "ALERT":    Fore.RED,
}

def _ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

# ----- runtime verbosity + stats ---------------------------------------------
# Verbosity tiers:
#   0 = quiet (default)  : only WARN/ALERT/CRITICAL plus startup banner + heartbeat
#   1 = verbose          : everything except DEBUG
#   2 = debug            : everything including DEBUG
class _Runtime:
    verbosity: int = 0           # 0 quiet, 1 verbose, 2 debug
    stats_interval: int = 60     # seconds between heartbeat lines (0 = off)
    log_file_handler: "logging.Handler | None" = None
    log_file_path: str = ""

RUNTIME = _Runtime()

# Internal log levels we may emit via log() / Detector.emit()
_LEVEL_RANK = {
    "DEBUG":   0,
    "INFO":    1,
    "SUCCESS": 1,
    "LOW":     1,
    "WARN":    2,
    "MEDIUM":  2,
    "HIGH":    3,
    "ALERT":   3,
    "CRITICAL": 4,
}

def _level_visible_on_console(level: str) -> bool:
    rank = _LEVEL_RANK.get(level, 1)
    if RUNTIME.verbosity >= 2:
        return True
    if RUNTIME.verbosity == 1:
        return rank >= 1   # everything except DEBUG
    return rank >= 2       # quiet: only WARN/MEDIUM/HIGH/ALERT/CRITICAL


class _Stats:
    """Thread-safe runtime counters used for the heartbeat heart-beat output."""
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started = time.time()
        self.files_scanned = 0
        self.processes_inspected = 0
        self.connections_checked = 0
        self.detectors_run = 0
        self.findings_total = 0
        self.findings_by_sev: "dict[str,int]" = collections.defaultdict(int)
        self.last_finding_ts: float = 0.0
        self.last_heartbeat_ts: float = time.time()

    def inc(self, **kw) -> None:
        with self._lock:
            for k, v in kw.items():
                setattr(self, k, getattr(self, k, 0) + v)

    def record_finding(self, severity: str) -> None:
        with self._lock:
            self.findings_total += 1
            self.findings_by_sev[severity] += 1
            self.last_finding_ts = time.time()

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "uptime_s":        int(time.time() - self.started),
                "files_scanned":   self.files_scanned,
                "procs_inspected": self.processes_inspected,
                "conns_checked":   self.connections_checked,
                "detectors_run":   self.detectors_run,
                "findings_total":  self.findings_total,
                "findings_by_sev": dict(self.findings_by_sev),
                "since_last_finding_s":
                    int(time.time() - self.last_finding_ts) if self.last_finding_ts else None,
            }

STATS = _Stats()


def _write_log_file(line: str) -> None:
    """Always write the textual log line to the file sink if one is configured."""
    h = RUNTIME.log_file_handler
    if h is None:
        return
    try:
        h.emit(logging.LogRecord(
            name="threathunter", level=logging.INFO, pathname="", lineno=0,
            msg=line, args=None, exc_info=None,
        ))
    except Exception:
        pass


def log(level: str, message: str, data=None) -> None:
    color = SEVERITY_COLORS.get(level, Fore.RESET)
    suffix = f" {data}" if data is not None else ""
    line_plain = f"[{_ts()}] {level:<8}: {message}{suffix}"

    # Always send to file (if file sink configured)
    _write_log_file(line_plain)

    # Console gate
    if not _level_visible_on_console(level):
        return
    try:
        print(f"[{_ts()}] {color}{level:<8}{Fore.RESET}: {message}{suffix}")
    except UnicodeEncodeError:
        # Strip non-ascii for legacy consoles
        msg = (message + suffix).encode("ascii", "replace").decode("ascii")
        print(f"[{_ts()}] {level:<8}: {msg}")

# ============================================================================
#  Configuration
# ============================================================================
DEFAULT_CONFIG: dict = {
    "general": {"scan_interval_seconds": 5, "max_workers": 8, "host_label": ""},
    "paths": {
        "scan_paths": ["%APPDATA%", "%TEMP%", "%LOCALAPPDATA%"],
        "yara_rules_path": "rules.yar",
        "jsonl_log_path": "threathunter.jsonl",
    },
    "virustotal": {"api_key": "", "max_file_size_mb": 100, "rate_limit_per_minute": 4},
    "network": {
        "suspicious_ports": [4444, 1337, 6666, 9001, 31337],
        "beaconing_min_samples": 8,
        "beaconing_interval_threshold": 0.15,
        "beaconing_window_minutes": 30,
        "beaconing_max_tuples": 5000,
        "beaconing_ip_allowlist": [
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "127.0.0.0/8", "169.254.0.0/16",
        ],
    },
    "detection": {
        "entropy_threshold": 7.0,
        "entropy_sample_bytes": 4096,
        "enable_yara": True,
        "enable_amsi": True,
        "enable_etw": True,
        "enable_hidden_processes": True,
        "enable_keyboard_hooks": True,
        "enable_persistence": True,
        "enable_drivers": True,
        "enable_files": True,
        "enable_network": True,
    },
    "output": {
        "console": True,
        "jsonl": True,
        "syslog_host": "",
        "syslog_port": 514,
        "webhook_url": "",
        "dedup_ttl_seconds": 3600,
        "critical_repeat_seconds": 300,
    },
    "etw": {
        "providers": [
            "Microsoft-Windows-Kernel-Process",
            "Microsoft-Windows-DNS-Client",
        ],
        "fallback_poll_seconds": 30,
    },
}

def _deep_merge(dst: dict, src: dict) -> dict:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v
    return dst

def load_config() -> dict:
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))     # deep copy
    # Fall back to config.example.toml on a fresh clone (config.toml is
    # gitignored because it may contain a real VirusTotal API key).
    path = CONFIG_PATH
    if not path.exists():
        example = SCRIPT_DIR / "config.example.toml"
        if example.exists():
            log("INFO", f"No config.toml found — using bundled config.example.toml. "
                        f"Copy it to config.toml and edit to customise (especially the VT API key).")
            path = example
        else:
            log("INFO", f"No config.toml found, defaults will be used (edit at {CONFIG_PATH})")
            return cfg
    if not HAS_TOMLLIB:
        log("WARN", "tomllib/tomli not available, using built-in defaults")
        return cfg
    try:
        with open(path, "rb") as f:
            user = tomllib.load(f)
        _deep_merge(cfg, user)
        log("INFO", f"Loaded config from {path}")
    except Exception as e:
        log("WARN", f"Failed to parse {path}: {e!r}, using defaults")
    return cfg

# ============================================================================
#  Finding + output pipeline
# ============================================================================
@dataclass(frozen=True)
class Finding:
    timestamp: float
    severity:  str       # INFO|LOW|MEDIUM|HIGH|CRITICAL
    source:    str
    summary:   str
    details:   tuple = ()  # tuple of (k, v) pairs - frozen so it can hash
    host:      str = ""

    def detail_dict(self) -> dict:
        return {k: v for k, v in self.details}

    def dedup_key(self) -> str:
        det = json.dumps(sorted(self.detail_dict().items(), key=lambda kv: kv[0]),
                         default=str, sort_keys=True)
        return f"{self.source}|{self.summary}|{det}"

def make_finding(severity: str, source: str, summary: str,
                 details: dict | None = None, host: str = "") -> Finding:
    items = tuple(sorted((details or {}).items(), key=lambda kv: kv[0]))
    return Finding(time.time(), severity, source, summary, items, host)

class _TTLCache:
    """Tiny dependency-free TTL cache."""
    def __init__(self, ttl: float, maxsize: int = 10000):
        self.ttl = ttl
        self.maxsize = maxsize
        self._d: dict[str, float] = {}
        self._lock = threading.Lock()

    def seen(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            self._prune(now)
            if key in self._d and (now - self._d[key]) < self.ttl:
                return True
            self._d[key] = now
            if len(self._d) > self.maxsize:
                # Drop oldest 10%
                cutoff = sorted(self._d.values())[len(self._d) // 10]
                self._d = {k: v for k, v in self._d.items() if v > cutoff}
            return False

    def _prune(self, now: float) -> None:
        if len(self._d) < self.maxsize // 2:
            return
        self._d = {k: v for k, v in self._d.items() if (now - v) < self.ttl}


class OutputWriter(threading.Thread):
    def __init__(self, cfg: dict, q: "queue.Queue[Finding]", shutdown: threading.Event):
        super().__init__(name="OutputWriter", daemon=True)
        self.cfg = cfg
        self.q = q
        self.shutdown = shutdown
        self.dedup = _TTLCache(cfg["output"]["dedup_ttl_seconds"])
        self.crit_dedup = _TTLCache(cfg["output"]["critical_repeat_seconds"])
        self._jsonl_logger: logging.Logger | None = None
        self._syslog_logger: logging.Logger | None = None
        self._setup_handlers()

    def _setup_handlers(self) -> None:
        if self.cfg["output"]["jsonl"]:
            try:
                jsonl_path = self.cfg["paths"]["jsonl_log_path"]
                if not os.path.isabs(jsonl_path):
                    jsonl_path = str(SCRIPT_DIR / jsonl_path)
                lg = logging.getLogger("threathunter.jsonl")
                lg.setLevel(logging.INFO)
                lg.propagate = False
                h = logging.handlers.RotatingFileHandler(
                    jsonl_path, maxBytes=10 * 1024 * 1024, backupCount=10, encoding="utf-8"
                )
                h.setFormatter(logging.Formatter("%(message)s"))
                lg.addHandler(h)
                self._jsonl_logger = lg
                log("INFO", f"JSONL log: {jsonl_path}")
            except Exception as e:
                log("WARN", f"JSONL handler setup failed: {e!r}")
        if self.cfg["output"]["syslog_host"]:
            try:
                lg = logging.getLogger("threathunter.syslog")
                lg.setLevel(logging.INFO)
                lg.propagate = False
                h = logging.handlers.SysLogHandler(
                    address=(self.cfg["output"]["syslog_host"], self.cfg["output"]["syslog_port"])
                )
                h.setFormatter(logging.Formatter("threathunter[%(process)d]: %(message)s"))
                lg.addHandler(h)
                self._syslog_logger = lg
            except Exception as e:
                log("WARN", f"Syslog handler setup failed: {e!r}")

    def run(self) -> None:
        while not self.shutdown.is_set() or not self.q.empty():
            try:
                f = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._dispatch(f)
            except Exception as e:
                # Output writer must not die
                try:
                    print(f"[OutputWriter] dispatch error: {e!r}", file=sys.stderr)
                except Exception:
                    pass

    def _dispatch(self, f: Finding) -> None:
        # Dedup
        key = f.dedup_key()
        if f.severity == "CRITICAL":
            if self.crit_dedup.seen(key):
                return
        else:
            if self.dedup.seen(key):
                return
        STATS.record_finding(f.severity)
        if self.cfg["output"]["console"]:
            data = f.detail_dict()
            shown = {k: v for k, v in data.items()}
            # log() will gate on RUNTIME.verbosity and always write to log file
            log(f.severity, f"[{f.source}] {f.summary}", shown if shown else None)
        payload = json.dumps(asdict(f) | {"details": f.detail_dict()}, default=str)
        if self._jsonl_logger:
            self._jsonl_logger.info(payload)
        if self._syslog_logger:
            self._syslog_logger.info(payload)
        url = self.cfg["output"]["webhook_url"]
        if url and HAS_REQUESTS:
            try:
                requests.post(url, data=payload, timeout=5,
                              headers={"Content-Type": "application/json"})
            except Exception as e:
                # one retry
                try:
                    requests.post(url, data=payload, timeout=5,
                                  headers={"Content-Type": "application/json"})
                except Exception:
                    log("WARN", f"webhook delivery failed: {e!r}")

# ============================================================================
#  Privilege check
# ============================================================================
def is_admin() -> bool:
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False

# ============================================================================
#  Util: chunked hash, safe subprocess
# ============================================================================
def chunked_sha256(path: str, max_bytes: int) -> str | None:
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(64 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def run_powershell(script: str, timeout: int = 60) -> tuple[int, str, str]:
    try:
        cp = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive",
             "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True, text=True, timeout=timeout, shell=False,
        )
        return cp.returncode, cp.stdout, cp.stderr
    except Exception as e:
        return -1, "", repr(e)

# ============================================================================
#  AMSI
# ============================================================================
class AmsiScanner:
    AMSI_RESULT_CLEAN = 0
    AMSI_RESULT_NOT_DETECTED = 1
    AMSI_RESULT_DETECTED_THRESHOLD = 32768   # 0x8000

    def __init__(self):
        self.ok = False
        self.ctx = ctypes.c_void_p()
        self.session = ctypes.c_void_p()
        self.lock = threading.Lock()
        try:
            self.amsi = ctypes.WinDLL("amsi.dll", use_last_error=True)
            self.amsi.AmsiInitialize.argtypes  = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)]
            self.amsi.AmsiInitialize.restype   = ctypes.c_long
            self.amsi.AmsiOpenSession.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
            self.amsi.AmsiOpenSession.restype  = ctypes.c_long
            self.amsi.AmsiScanBuffer.argtypes  = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                                                  ctypes.c_wchar_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
            self.amsi.AmsiScanBuffer.restype   = ctypes.c_long
            self.amsi.AmsiCloseSession.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            self.amsi.AmsiCloseSession.restype  = None
            self.amsi.AmsiUninitialize.argtypes = [ctypes.c_void_p]
            self.amsi.AmsiUninitialize.restype  = None
            hr = self.amsi.AmsiInitialize("threathunter", ctypes.byref(self.ctx))
            if hr != 0:
                raise OSError(f"AmsiInitialize hr=0x{hr & 0xFFFFFFFF:08x}")
            hr = self.amsi.AmsiOpenSession(self.ctx, ctypes.byref(self.session))
            if hr != 0:
                raise OSError(f"AmsiOpenSession hr=0x{hr & 0xFFFFFFFF:08x}")
            self.ok = True
        except Exception as e:
            log("WARN", f"AMSI unavailable: {e!r}")

    @staticmethod
    def is_malware(result: int) -> bool:
        return result >= AmsiScanner.AMSI_RESULT_DETECTED_THRESHOLD

    def scan_buffer(self, data: bytes, name: str) -> int | None:
        if not self.ok or not data:
            return None
        try:
            buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
            res = ctypes.c_int(0)
            with self.lock:
                hr = self.amsi.AmsiScanBuffer(self.ctx, buf, len(data), name,
                                              self.session, ctypes.byref(res))
            if hr != 0:
                return None
            return res.value
        except Exception:
            return None

    def scan_file(self, path: str, max_bytes: int = 64 * 1024) -> int | None:
        try:
            with open(path, "rb") as f:
                data = f.read(max_bytes)
            return self.scan_buffer(data, path)
        except Exception:
            return None

    def close(self) -> None:
        try:
            if self.ok:
                self.amsi.AmsiCloseSession(self.ctx, self.session)
                self.amsi.AmsiUninitialize(self.ctx)
        except Exception:
            pass

# ============================================================================
#  ETW monitor (pywintrace primary, wevtutil polling fallback)
# ============================================================================
class ETWMonitor(threading.Thread):
    def __init__(self, cfg: dict, q: "queue.Queue[Finding]", shutdown: threading.Event,
                 host: str, admin: bool):
        super().__init__(name="ETWMonitor", daemon=True)
        self.cfg = cfg
        self.q = q
        self.shutdown = shutdown
        self.host = host
        self.admin = admin
        self.backend = "none"

    def run(self) -> None:
        if not self.cfg["detection"]["enable_etw"]:
            return
        if HAS_PYWINTRACE and self.admin:
            try:
                self._run_pywintrace()
                return
            except Exception as e:
                log("WARN", f"pywintrace backend failed: {e!r}, falling back to wevtutil polling")
        self._run_wevtutil_poll()

    def _emit(self, severity: str, src: str, summary: str, details: dict) -> None:
        self.q.put(make_finding(severity, src, summary, details, self.host))

    def _run_pywintrace(self) -> None:
        # pywintrace API: build providers and start a session
        providers = []
        for name in self.cfg["etw"]["providers"]:
            try:
                providers.append(etw.ProviderInfo(name, etw.GUID(name)))
            except Exception:
                pass
        if not providers:
            raise RuntimeError("no providers")

        def cb(event_tup):
            try:
                event = event_tup[1] if isinstance(event_tup, tuple) else event_tup
                self._emit("INFO", "ETWMonitor",
                           f"{event.get('Task Name', 'event')}",
                           {"provider": event.get('Provider Name', '?'),
                            "data": str(event)[:500]})
            except Exception:
                pass

        session = etw.ETW(session_name="threathunter", providers=providers, event_callback=cb)
        session.start()
        self.backend = "pywintrace"
        log("SUCCESS", "ETW backend: pywintrace")
        try:
            while not self.shutdown.is_set():
                time.sleep(0.5)
        finally:
            try:
                session.stop()
            except Exception:
                pass

    def _run_wevtutil_poll(self) -> None:
        self.backend = "wevtutil"
        log("INFO", "ETW backend: wevtutil polling")
        channels = [
            ("Microsoft-Windows-Sysmon/Operational",        "MEDIUM"),
            ("Microsoft-Windows-Windows Defender/Operational","HIGH"),
            ("Security",                                     "INFO"),
        ]
        last_record: dict[str, int] = {}
        poll = self.cfg["etw"]["fallback_poll_seconds"]
        while not self.shutdown.is_set():
            for ch, sev in channels:
                try:
                    last = last_record.get(ch, 0)
                    qstr = f"*[System[EventRecordID > {last}]]"
                    cp = subprocess.run(
                        ["wevtutil.exe", "qe", ch, "/q:" + qstr, "/f:text", "/c:25", "/rd:false"],
                        capture_output=True, text=True, timeout=15, shell=False,
                    )
                    if cp.returncode != 0:
                        continue
                    if not cp.stdout.strip():
                        continue
                    # crude parse: split on "Event[" boundaries
                    blocks = cp.stdout.split("Event[")
                    for b in blocks:
                        b = b.strip()
                        if not b:
                            continue
                        rec_id = 0
                        for line in b.splitlines():
                            line = line.strip()
                            if line.startswith("EventRecordID:"):
                                try:
                                    rec_id = int(line.split(":", 1)[1].strip())
                                except Exception:
                                    pass
                        if rec_id > last_record.get(ch, 0):
                            last_record[ch] = rec_id
                        # Look for hot keywords
                        lower = b.lower()
                        if any(k in lower for k in ("malware", "threat", "blocked", "detected")):
                            self._emit(sev, "ETWMonitor", f"{ch} event {rec_id}",
                                       {"channel": ch, "snippet": b[:400]})
                        else:
                            self._emit("INFO", "ETWMonitor", f"{ch} event {rec_id}",
                                       {"channel": ch, "snippet": b[:200]})
                except Exception:
                    pass
            self.shutdown.wait(poll)

# ============================================================================
#  Process enumeration (kernel + 3 user-mode sources)
# ============================================================================
def kernel_pids() -> set[int]:
    """Enumerate processes via NtQuerySystemInformation."""
    pids: set[int] = set()
    buf_size = ULONG(0x10000)
    while True:
        buf = ctypes.create_string_buffer(buf_size.value)
        ret_len = ULONG(0)
        status = ntdll.NtQuerySystemInformation(
            SystemProcessInformation, buf, buf_size, ctypes.byref(ret_len)
        )
        if status == STATUS_INFO_LENGTH_MISMATCH:
            buf_size = ULONG(max(ret_len.value, buf_size.value * 2))
            continue
        if status != 0:
            return pids
        # Parse linked list of SYSTEM_PROCESS_INFORMATION
        # Layout (x64): NextEntryOffset @0, NumberOfThreads @4, ... UniqueProcessId @0x50, ImageName @0x38
        offset = 0
        data = buf.raw[:ret_len.value]
        while True:
            if offset + 0x60 > len(data):
                break
            next_off = int.from_bytes(data[offset:offset + 4], "little")
            # ImageName is UNICODE_STRING at +0x38: USHORT Length, USHORT Max, PWSTR Buffer
            # PID is at +0x50 on x64 (ULONG_PTR)
            pid_offset = offset + 0x50
            pid = int.from_bytes(data[pid_offset:pid_offset + 8], "little")
            if pid != 0:
                pids.add(pid)
            if next_off == 0:
                break
            offset += next_off
        return pids

def enum_processes_pids() -> set[int]:
    """psapi.EnumProcesses."""
    arr = (DWORD * 4096)()
    needed = DWORD(0)
    if not psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
        return set()
    count = needed.value // ctypes.sizeof(DWORD)
    return {arr[i] for i in range(count) if arr[i] != 0}

def toolhelp_pids() -> set[int]:
    """Toolhelp32 snapshot."""
    pids: set[int] = set()
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return pids
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                pids.add(entry.th32ProcessID)
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return pids

def query_image_name(pid: int) -> str | None:
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = DWORD(1024)
        if kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            return buf.value
    finally:
        kernel32.CloseHandle(h)
    return None

# ============================================================================
#  Detector base
# ============================================================================
class Detector:
    name = "Detector"
    requires_admin = False

    def __init__(self, cfg: dict, q: "queue.Queue[Finding]", host: str):
        self.cfg = cfg
        self.q = q
        self.host = host

    def emit(self, severity: str, summary: str, details: dict) -> None:
        self.q.put(make_finding(severity, self.name, summary, details, self.host))

    def scan(self) -> None:
        raise NotImplementedError

# ============================================================================
#  Hidden process detector
# ============================================================================
class HiddenProcessDetector(Detector):
    name = "HiddenProcessDetector"

    def scan(self) -> None:
        try:
            k1 = kernel_pids()
            u1 = self._usermode()
            time.sleep(0.5)
            k2 = kernel_pids()
            u2 = self._usermode()
        except Exception as e:
            self.emit("LOW", "kernel enumeration error", {"err": repr(e)})
            return
        hidden = (k1 & k2) - (u1 | u2) - {0, 4}
        for pid in hidden:
            name = query_image_name(pid)
            severity = "CRITICAL" if name is None else "HIGH"
            self.emit(severity,
                      "PID present in kernel list but missing from user-mode enumerations",
                      {"pid": pid, "image": name or "<unreadable>"})

    @staticmethod
    def _usermode() -> set[int]:
        out: set[int] = set()
        try:
            if HAS_PSUTIL:
                out.update(psutil.pids())
        except Exception:
            pass
        try:
            out.update(enum_processes_pids())
        except Exception:
            pass
        try:
            out.update(toolhelp_pids())
        except Exception:
            pass
        return out

# ============================================================================
#  Keyboard hook surface detector
# ============================================================================
class KeyboardHookDetector(Detector):
    name = "KeyboardHookDetector"

    AppInit_PATHS = [
        (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", winreg.HKEY_LOCAL_MACHINE),
        (r"SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows", winreg.HKEY_LOCAL_MACHINE),
    ] if HAS_WINREG else []

    def scan(self) -> None:
        self._check_appinit()
        self._check_kernel_drivers()
        self._check_module_injection()

    def _check_appinit(self) -> None:
        if not HAS_WINREG:
            return
        for sub, hive in self.AppInit_PATHS:
            try:
                with winreg.OpenKey(hive, sub) as k:
                    try:
                        val, _ = winreg.QueryValueEx(k, "AppInit_DLLs")
                        if val and val.strip():
                            self.emit("HIGH", "AppInit_DLLs is set (classic injection vector)",
                                      {"hive": "HKLM", "subkey": sub, "value": val})
                    except FileNotFoundError:
                        pass
                    try:
                        load, _ = winreg.QueryValueEx(k, "LoadAppInit_DLLs")
                        if load:
                            self.emit("MEDIUM", "LoadAppInit_DLLs enabled",
                                      {"hive": "HKLM", "subkey": sub, "value": load})
                    except FileNotFoundError:
                        pass
            except FileNotFoundError:
                pass
            except Exception as e:
                self.emit("LOW", "registry read error", {"subkey": sub, "err": repr(e)})

    def _check_kernel_drivers(self) -> None:
        if not HAS_WINREG:
            return
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") as svc:
                i = 0
                while True:
                    try:
                        name = winreg.EnumKey(svc, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(svc, name) as k:
                            try:
                                stype, _ = winreg.QueryValueEx(k, "Type")
                            except FileNotFoundError:
                                continue
                            if stype != 1:
                                continue
                            try:
                                img, _ = winreg.QueryValueEx(k, "ImagePath")
                            except FileNotFoundError:
                                img = ""
                            low = (name + " " + str(img)).lower()
                            if any(t in low for t in ("keylog", "kbdhook", "rawinput", "kbdfilter")):
                                self.emit("HIGH", "kernel driver name suggests keystroke capture",
                                          {"service": name, "image": str(img)})
                    except Exception:
                        pass
        except Exception as e:
            self.emit("LOW", "service enumeration error", {"err": repr(e)})

    def _check_module_injection(self) -> None:
        """Find DLLs loaded into many unrelated processes from non-system paths."""
        if not HAS_PSUTIL:
            return
        module_to_pids: dict[str, set[int]] = {}
        for pid in list(psutil.pids()):
            if pid in (0, 4):
                continue
            try:
                h = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
                if not h:
                    continue
                try:
                    needed = DWORD(0)
                    arr = (wintypes.HMODULE * 1024)()
                    if not psapi.EnumProcessModulesEx(h, arr, ctypes.sizeof(arr),
                                                     ctypes.byref(needed), LIST_MODULES_ALL):
                        continue
                    count = min(needed.value // ctypes.sizeof(wintypes.HMODULE), 1024)
                    for j in range(count):
                        name_buf = ctypes.create_unicode_buffer(1024)
                        if psapi.GetModuleFileNameExW(h, arr[j], name_buf, 1024):
                            p = name_buf.value.lower()
                            if not p:
                                continue
                            if p.startswith(("c:\\windows\\", "c:\\program files",
                                             "c:\\programdata\\microsoft\\")):
                                continue
                            module_to_pids.setdefault(p, set()).add(pid)
                finally:
                    kernel32.CloseHandle(h)
            except Exception:
                continue
        for mod, pids in module_to_pids.items():
            if len(pids) >= 5:
                self.emit("HIGH", "DLL loaded into many processes from non-system path",
                          {"module": mod, "process_count": len(pids),
                           "sample_pids": sorted(pids)[:10]})

# ============================================================================
#  Persistence detectors
# ============================================================================
class RegistryRunKeysDetector(Detector):
    name = "RegistryRunKeysDetector"

    KEYS = [
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunServices"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER,  r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_CURRENT_USER,  r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ] if HAS_WINREG else []

    def scan(self) -> None:
        for hive, sub in self.KEYS:
            try:
                with winreg.OpenKey(hive, sub) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _t = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        self.emit("INFO", "autorun entry",
                                  {"hive": "HKLM" if hive == winreg.HKEY_LOCAL_MACHINE else "HKCU",
                                   "subkey": sub, "name": name, "value": str(value)})
            except FileNotFoundError:
                pass
            except Exception as e:
                self.emit("LOW", "registry read error", {"subkey": sub, "err": repr(e)})


class StartupFolderDetector(Detector):
    name = "StartupFolderDetector"

    def scan(self) -> None:
        roots = []
        appdata = os.environ.get("APPDATA")
        programdata = os.environ.get("PROGRAMDATA")
        if appdata:
            roots.append(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
        if programdata:
            roots.append(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
        for root in roots:
            try:
                if not os.path.isdir(root):
                    continue
                for name in os.listdir(root):
                    p = os.path.join(root, name)
                    self.emit("INFO", "startup folder item",
                              {"path": p})
            except Exception as e:
                self.emit("LOW", "startup folder error", {"path": root, "err": repr(e)})


class IFEODetector(Detector):
    name = "IFEODetector"
    KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"

    def scan(self) -> None:
        if not HAS_WINREG:
            return
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, self.KEY) as ifeo:
                i = 0
                while True:
                    try:
                        sub = winreg.EnumKey(ifeo, i)
                    except OSError:
                        break
                    i += 1
                    try:
                        with winreg.OpenKey(ifeo, sub) as k:
                            try:
                                dbg, _ = winreg.QueryValueEx(k, "Debugger")
                                self.emit("HIGH",
                                          "IFEO Debugger set (process hijack vector)",
                                          {"image": sub, "debugger": dbg})
                            except FileNotFoundError:
                                pass
                    except Exception:
                        pass
        except FileNotFoundError:
            pass
        except Exception as e:
            self.emit("LOW", "IFEO read error", {"err": repr(e)})


class WinlogonDetector(Detector):
    name = "WinlogonDetector"
    KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
    EXPECTED = {
        "shell": ("explorer.exe",),
        "userinit": ("c:\\windows\\system32\\userinit.exe,",),
    }

    def scan(self) -> None:
        if not HAS_WINREG:
            return
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, self.KEY) as k:
                for v in ("Shell", "Userinit", "Taskman", "Notify"):
                    try:
                        val, _ = winreg.QueryValueEx(k, v)
                    except FileNotFoundError:
                        continue
                    expected = self.EXPECTED.get(v.lower())
                    if expected and val.strip().lower() not in expected:
                        self.emit("HIGH", f"Winlogon {v} differs from default",
                                  {"value": val})
                    else:
                        self.emit("INFO", f"Winlogon {v}", {"value": val})
        except FileNotFoundError:
            pass
        except Exception as e:
            self.emit("LOW", "Winlogon read error", {"err": repr(e)})


class ScreenSaverDetector(Detector):
    name = "ScreenSaverDetector"

    def scan(self) -> None:
        if not HAS_WINREG:
            return
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Control Panel\Desktop") as k:
                try:
                    val, _ = winreg.QueryValueEx(k, "SCRNSAVE.EXE")
                    if val:
                        low = val.lower()
                        ok = low.startswith("c:\\windows\\system32\\") and low.endswith(".scr")
                        self.emit("INFO" if ok else "MEDIUM",
                                  "Screen saver registered",
                                  {"path": val})
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            pass
        except Exception as e:
            self.emit("LOW", "screen saver read error", {"err": repr(e)})


class BHODetector(Detector):
    name = "BHODetector"
    KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"

    def scan(self) -> None:
        if not HAS_WINREG:
            return
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, self.KEY) as bho:
                i = 0
                while True:
                    try:
                        clsid = winreg.EnumKey(bho, i)
                    except OSError:
                        break
                    i += 1
                    info = self._resolve_clsid(clsid)
                    self.emit("MEDIUM" if info.get("path", "").startswith("C:\\Users") else "INFO",
                              "Browser Helper Object registered", {"clsid": clsid, **info})
        except FileNotFoundError:
            pass
        except Exception as e:
            self.emit("LOW", "BHO read error", {"err": repr(e)})

    @staticmethod
    def _resolve_clsid(clsid: str) -> dict:
        out = {"path": "", "name": ""}
        try:
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, fr"CLSID\{clsid}") as ck:
                try:
                    out["name"], _ = winreg.QueryValueEx(ck, None)
                except FileNotFoundError:
                    pass
            with winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, fr"CLSID\{clsid}\InprocServer32") as ck:
                try:
                    out["path"], _ = winreg.QueryValueEx(ck, None)
                except FileNotFoundError:
                    pass
        except Exception:
            pass
        return out


class ScheduledTasksDetector(Detector):
    name = "ScheduledTasksDetector"

    def scan(self) -> None:
        try:
            cp = subprocess.run(
                ["schtasks.exe", "/Query", "/FO", "CSV", "/V"],
                capture_output=True, text=True, timeout=60, shell=False,
            )
            if cp.returncode != 0:
                self.emit("LOW", "schtasks failed", {"err": cp.stderr[:200]})
                return
            lines = cp.stdout.splitlines()
            if not lines:
                return
            import csv, io
            rdr = csv.DictReader(io.StringIO(cp.stdout))
            for row in rdr:
                action = row.get("Task To Run", "") or row.get("TaskToRun", "")
                taskname = row.get("TaskName", "")
                author = row.get("Author", "")
                if not taskname or taskname == "TaskName":
                    continue
                if not action:
                    continue
                low = action.lower()
                suspicious = (
                    "powershell" in low and ("-enc" in low or "iex" in low or "downloadstring" in low)
                ) or low.endswith(".vbs") or low.endswith(".js") or "rundll32" in low \
                  or "regsvr32" in low or "%appdata%" in low or "%temp%" in low
                self.emit("HIGH" if suspicious else "INFO",
                          "scheduled task",
                          {"task": taskname, "author": author, "action": action[:300]})
        except Exception as e:
            self.emit("LOW", "schtasks error", {"err": repr(e)})


class ServicesDetector(Detector):
    name = "ServicesDetector"

    def scan(self) -> None:
        if not HAS_WMI:
            return
        try:
            c = wmi.WMI()
            for s in c.Win32_Service():
                path = (s.PathName or "").strip().strip('"')
                state = s.State or ""
                stype = s.ServiceType or ""
                start = s.StartMode or ""
                low = path.lower()
                susp = ("\\appdata\\" in low or "\\temp\\" in low or "\\users\\public\\" in low
                        or "powershell" in low and "-enc" in low)
                self.emit("HIGH" if susp else "INFO",
                          "service",
                          {"name": s.Name, "display": s.DisplayName,
                           "path": path, "state": state, "type": stype, "start": start})
        except Exception as e:
            self.emit("LOW", "service enum error", {"err": repr(e)})


class WmiSubscriptionDetector(Detector):
    name = "WmiSubscriptionDetector"

    def scan(self) -> None:
        if not HAS_WMI:
            return
        try:
            ns = wmi.WMI(namespace="root\\subscription")
            for cls, sev in (("__EventConsumer", "HIGH"),
                             ("__EventFilter",   "MEDIUM"),
                             ("__FilterToConsumerBinding", "HIGH")):
                try:
                    for inst in ns.query(f"SELECT * FROM {cls}"):
                        self.emit(sev, f"WMI {cls}",
                                  {"name": getattr(inst, 'Name', '?'),
                                   "data": str(inst)[:400]})
                except Exception:
                    pass
        except Exception as e:
            self.emit("LOW", "WMI subscription error", {"err": repr(e)})

# ============================================================================
#  Driver enumeration + signature batch
# ============================================================================
class DriverDetector(Detector):
    name = "DriverDetector"

    def scan(self) -> None:
        # Loaded drivers via psapi
        loaded = self._loaded_drivers()
        # All drivers on disk
        ondisk = set()
        try:
            ondisk = set(p.lower() for p in glob.glob(r"C:\Windows\System32\drivers\*.sys"))
        except Exception:
            pass
        targets = sorted(loaded | ondisk)
        if not targets:
            return
        # Batch signature verification
        sig_results = self._batch_signatures(targets)
        for drv in targets:
            sig = sig_results.get(drv.lower(), {"Status": "Unknown"})
            outside = not drv.lower().startswith("c:\\windows\\")
            unsigned = sig.get("Status", "").lower() not in ("valid",)
            if unsigned and outside:
                sev = "CRITICAL"
                msg = "unsigned driver outside System32"
            elif unsigned:
                sev = "HIGH"
                msg = "unsigned driver"
            elif outside:
                sev = "MEDIUM"
                msg = "signed driver outside System32"
            else:
                sev = "INFO"
                msg = "driver"
            self.emit(sev, msg, {"path": drv,
                                 "sig_status": sig.get("Status"),
                                 "signer": sig.get("Signer", "")})

    @staticmethod
    def _loaded_drivers() -> set[str]:
        out: set[str] = set()
        try:
            needed = DWORD(0)
            arr = (LPVOID * 4096)()
            if not psapi.EnumDeviceDrivers(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
                return out
            count = min(needed.value // ctypes.sizeof(LPVOID), 4096)
            for i in range(count):
                buf = ctypes.create_unicode_buffer(1024)
                if psapi.GetDeviceDriverFileNameW(arr[i], buf, 1024):
                    p = buf.value
                    # Often returns \SystemRoot\... — normalize
                    if p.lower().startswith("\\systemroot\\"):
                        p = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), p[12:])
                    elif p.lower().startswith("\\??\\"):
                        p = p[4:]
                    out.add(p)
        except Exception:
            pass
        return out

    @staticmethod
    def _batch_signatures(paths: list[str]) -> dict[str, dict]:
        if not paths:
            return {}
        # Cap batch size to avoid huge command lines
        chunk = 200
        results: dict[str, dict] = {}
        for i in range(0, len(paths), chunk):
            batch = paths[i:i + chunk]
            arr = ",".join(f"'{p.replace(chr(39), chr(39) + chr(39))}'" for p in batch)
            script = (
                f"$ErrorActionPreference='SilentlyContinue';"
                f"@({arr}) | ForEach-Object {{"
                f"  $s = Get-AuthenticodeSignature -LiteralPath $_;"
                f"  [pscustomobject]@{{Path=$_;Status=$s.Status.ToString();"
                f"  Signer=if($s.SignerCertificate){{$s.SignerCertificate.Subject}}else{{''}}}}"
                f"}} | ConvertTo-Json -Compress"
            )
            rc, out, err = run_powershell(script, timeout=120)
            if rc != 0 or not out.strip():
                continue
            try:
                data = json.loads(out)
                if isinstance(data, dict):
                    data = [data]
                for row in data:
                    p = (row.get("Path") or "").lower()
                    if p:
                        results[p] = row
            except Exception:
                pass
        return results

# ============================================================================
#  File entropy + AMSI + YARA scanner
# ============================================================================
class FileEntropyDetector(Detector):
    name = "FileEntropyDetector"

    def __init__(self, cfg, q, host, vt_client, yara_rules, amsi: AmsiScanner):
        super().__init__(cfg, q, host)
        self.vt = vt_client
        self.rules = yara_rules
        self.amsi = amsi
        self.max_bytes = cfg["virustotal"]["max_file_size_mb"] * 1024 * 1024
        self.sample = cfg["detection"]["entropy_sample_bytes"]
        self.threshold = cfg["detection"]["entropy_threshold"]
        self.exts = (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx")
        self._vt_lock = threading.Lock()
        self._vt_last_called = 0.0
        self._vt_min_interval = 60.0 / max(cfg["virustotal"]["rate_limit_per_minute"], 1)

    def scan(self) -> None:
        roots = []
        for raw in self.cfg["paths"]["scan_paths"]:
            roots.append(os.path.expandvars(raw))
        files: list[str] = []
        for r in roots:
            if not r or not os.path.isdir(r):
                continue
            for dp, _dn, fn in os.walk(r, followlinks=False):
                for n in fn:
                    if n.lower().endswith(self.exts):
                        files.append(os.path.join(dp, n))
        if not files:
            return
        with ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(self._analyze, files))

    def _analyze(self, path: str) -> None:
        STATS.inc(files_scanned=1)
        try:
            if not os.path.isfile(path):
                return
            sample = b""
            try:
                with open(path, "rb") as f:
                    sample = f.read(self.sample)
            except Exception:
                return
            if not sample:
                return
            ent = self._entropy(sample)
            high_ent = ent >= self.threshold
            details = {"path": path, "entropy": round(ent, 3)}
            severity = "INFO"
            if high_ent:
                severity = "MEDIUM"
                details["reason"] = "high entropy (possible packer/encryption)"
            # AMSI scan
            if self.amsi and self.amsi.ok:
                res = self.amsi.scan_buffer(sample, path)
                if res is not None and AmsiScanner.is_malware(res):
                    severity = "CRITICAL"
                    details["amsi"] = res
                    details["reason"] = "AMSI flagged as malware"
            # YARA
            if self.rules is not None:
                try:
                    matches = self.rules.match(data=sample)
                    if matches:
                        severity = "HIGH" if severity != "CRITICAL" else severity
                        details["yara"] = [m.rule for m in matches]
                except Exception:
                    pass
            # VT
            if self.vt is not None and (high_ent or details.get("yara") or "amsi" in details):
                vt_info = self._vt_lookup(path)
                if vt_info:
                    details["vt"] = vt_info
                    if vt_info.get("malicious", 0) > 0:
                        severity = "CRITICAL"
            if severity != "INFO":
                self.emit(severity, "file analysis", details)
        except Exception as e:
            self.emit("LOW", "file analysis error", {"path": path, "err": repr(e)})

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        cnt = collections.Counter(data)
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in cnt.values())

    def _vt_lookup(self, path: str) -> dict | None:
        h = chunked_sha256(path, self.max_bytes)
        if not h:
            return None
        # rate-limit
        with self._vt_lock:
            wait = self._vt_min_interval - (time.time() - self._vt_last_called)
            if wait > 0:
                time.sleep(wait)
            self._vt_last_called = time.time()
        try:
            obj = self.vt.get_object(f"/files/{h}")
            stats = obj.last_analysis_stats
            return {"sha256": h, "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0)}
        except Exception:
            return {"sha256": h, "lookup": "miss"}

# ============================================================================
#  Real-time monitors
# ============================================================================
class RealTimeProcessMonitor(threading.Thread):
    def __init__(self, cfg, q, shutdown, host, amsi, yara_rules):
        super().__init__(name="RealTimeProcessMonitor", daemon=True)
        self.cfg = cfg
        self.q = q
        self.shutdown = shutdown
        self.host = host
        self.amsi = amsi
        self.rules = yara_rules
        self.suspicious_ports = set(cfg["network"]["suspicious_ports"])
        self.interval = cfg["general"]["scan_interval_seconds"]

    def run(self) -> None:
        if not HAS_PSUTIL:
            return
        seen = set()
        try:
            seen = set(p.pid for p in psutil.process_iter())
        except Exception:
            pass
        while not self.shutdown.is_set():
            try:
                now = set()
                for p in psutil.process_iter(["pid", "name", "exe"]):
                    now.add(p.info["pid"])
                    if p.info["pid"] not in seen:
                        self._inspect_new(p)
                seen = now
            except Exception as e:
                self.q.put(make_finding("LOW", "RealTimeProcessMonitor",
                                        "process iter error", {"err": repr(e)}, self.host))
            self._check_connections()
            self.shutdown.wait(self.interval)

    def _inspect_new(self, p) -> None:
        STATS.inc(processes_inspected=1)
        try:
            info = {"pid": p.info["pid"], "name": p.info.get("name"),
                    "exe": p.info.get("exe")}
            self.q.put(make_finding("INFO", "RealTimeProcessMonitor",
                                    "new process", info, self.host))
            # Memory anomaly
            try:
                anon = 0
                for m in p.memory_maps(grouped=False):
                    if not m.path and m.rss and m.rss > 50 * 1024 * 1024:
                        anon += 1
                if anon:
                    self.q.put(make_finding("HIGH", "RealTimeProcessMonitor",
                                            "process has large anonymous memory regions",
                                            {**info, "anon_regions": anon}, self.host))
            except Exception:
                pass
        except Exception:
            pass

    def _check_connections(self) -> None:
        try:
            for c in psutil.net_connections(kind="inet"):
                STATS.inc(connections_checked=1)
                if c.status != "ESTABLISHED" or not c.raddr:
                    continue
                if c.raddr.port in self.suspicious_ports:
                    self.q.put(make_finding(
                        "HIGH", "RealTimeProcessMonitor",
                        "connection to suspicious port",
                        {"pid": c.pid, "raddr": f"{c.raddr.ip}:{c.raddr.port}",
                         "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""},
                        self.host))
        except Exception:
            pass


# ----------------------------------------------------------------------------
#  Beaconing helpers: signature cache, ASN/PTR enrichment, scoring engine
# ----------------------------------------------------------------------------

# Optional ipwhois — used for ASN lookups when an alert is otherwise about to
# fire. Degrades gracefully if not installed.
try:
    from ipwhois import IPWhois  # type: ignore
    HAS_IPWHOIS = True
except Exception:
    HAS_IPWHOIS = False


class _BinarySignatureCache:
    """Caches Authenticode-signature verdicts per binary path (case-insensitive).
    Reuses the same PowerShell Get-AuthenticodeSignature call as DriverDetector,
    one path at a time (and rate-limited) so we never block the monitor loop
    for long."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: dict[str, bool] = {}    # path.lower() -> is_valid
        self._inflight: set[str] = set()

    def is_valid(self, path: str) -> "bool | None":
        """Returns True if signature valid, False if not, None if unknown
        (lookup not yet complete or path empty)."""
        if not path:
            return None
        key = path.lower()
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            if key in self._inflight:
                return None
            self._inflight.add(key)
        try:
            quoted = path.replace("'", "''")
            script = (
                f"$ErrorActionPreference='SilentlyContinue';"
                f"(Get-AuthenticodeSignature -LiteralPath '{quoted}').Status.ToString()"
            )
            rc, out, _ = run_powershell(script, timeout=20)
            valid = (rc == 0 and out.strip() == "Valid")
        except Exception:
            valid = False
        with self._lock:
            self._cache[key] = valid
            self._inflight.discard(key)
        return valid


class _AsnPtrCache:
    """Caches reverse-DNS lookups (always available via socket) and ASN
    lookups (optional, requires ipwhois). Cache is bounded; lookups happen
    only when an alert is otherwise about to fire."""

    def __init__(self, max_entries: int = 4096) -> None:
        self._lock = threading.Lock()
        self._ptr: dict[str, str] = {}    # ip -> hostname or "" if no record
        self._asn: dict[str, str] = {}    # ip -> "ASNNNNN OrgName" or ""
        self._max = max_entries

    def ptr(self, ip: str) -> str:
        with self._lock:
            if ip in self._ptr:
                return self._ptr[ip]
        try:
            host = socket.gethostbyaddr(ip)[0]
        except Exception:
            host = ""
        with self._lock:
            if len(self._ptr) >= self._max:
                self._ptr.pop(next(iter(self._ptr)))
            self._ptr[ip] = host
        return host

    def asn(self, ip: str) -> str:
        if not HAS_IPWHOIS:
            return ""
        with self._lock:
            if ip in self._asn:
                return self._asn[ip]
        try:
            r = IPWhois(ip).lookup_rdap(depth=1)
            asn = (r.get("asn") or "")
            org = (r.get("asn_description") or "")
            value = (f"AS{asn} {org}".strip() if asn else "")
        except Exception:
            value = ""
        with self._lock:
            if len(self._asn) >= self._max:
                self._asn.pop(next(iter(self._asn)))
            self._asn[ip] = value
        return value


class NetworkBeaconingMonitor(threading.Thread):
    """Beacon detector with allowlists, scoring, and enrichment.

    Phase 2 design:
      * `process_allowlist` and `cidr_allowlist` (in [beaconing]) suppress
        alerts for known-good processes / cloud nets; suppressed events are
        still emitted at LOW severity (visible only in --verbose / log file).
      * Tightened triggers: ≥ min_samples connections, ≥ min_duration seconds
        of continuous beaconing, AND coefficient of variation < threshold.
      * When a candidate qualifies, run a scoring pass:
            score += unsigned_binary       (process exe fails Authenticode)
            score += suspicious_path       (exe under appdata/temp/programdata)
            score += unknown_asn           (no PTR record AND not in allowlist)
            score += nonstandard_port      (raddr port not in benign_ports)
            score += very_low_jitter       (cv < 0.02)
            score += long_sustained        (> 3600s of consistent beaconing)
        Severity tiers:
            score >= critical_threshold -> CRITICAL
            score >= high_threshold     -> HIGH
            score >= medium_threshold   -> MEDIUM
            score <  medium_threshold   -> LOW (suppressed from console-quiet)
    """

    def __init__(self, cfg, q, shutdown, host):
        super().__init__(name="NetworkBeaconingMonitor", daemon=True)
        self.cfg = cfg
        self.q = q
        self.shutdown = shutdown
        self.host = host
        self.poll = 10

        net = cfg["network"]
        self.window = net["beaconing_window_minutes"] * 60
        self.min_samples = net["beaconing_min_samples"]
        self.cv_threshold = net["beaconing_interval_threshold"]
        self.min_duration = net.get("beaconing_min_duration_s", 300)
        self.max_tuples = net["beaconing_max_tuples"]

        # Internal/RFC1918 nets — we don't even sample these
        self.internal_nets: list[ipaddress._BaseNetwork] = []
        for cidr in net["beaconing_ip_allowlist"]:
            try:
                self.internal_nets.append(ipaddress.ip_network(cidr, strict=False))
            except Exception:
                pass

        # Phase 2 config (with safe fallbacks if [beaconing] is missing)
        bc = cfg.get("beaconing", {}) or {}
        self.process_allowlist = {p.lower() for p in (bc.get("process_allowlist") or [])}
        self.cidr_allowlist: list[ipaddress._BaseNetwork] = []
        for cidr in (bc.get("cidr_allowlist") or []):
            try:
                self.cidr_allowlist.append(ipaddress.ip_network(cidr, strict=False))
            except Exception:
                pass
        self.benign_ports = set(int(p) for p in (bc.get("benign_ports") or [80, 443, 53]))
        self.suspicious_paths = [s.lower() for s in (bc.get("suspicious_path_substrings") or [])]

        score_cfg = bc.get("score", {}) or {}
        self.w_unsigned   = int(score_cfg.get("unsigned_binary", 30))
        self.w_susp_path  = int(score_cfg.get("suspicious_path", 25))
        self.w_unknownasn = int(score_cfg.get("unknown_asn", 20))
        self.w_nonstdport = int(score_cfg.get("nonstandard_port", 15))
        self.w_lowjitter  = int(score_cfg.get("very_low_jitter", 15))
        self.w_sustained  = int(score_cfg.get("long_sustained", 10))

        sev_cfg = bc.get("severity", {}) or {}
        self.thr_medium   = int(sev_cfg.get("medium_threshold", 30))
        self.thr_high     = int(sev_cfg.get("high_threshold", 60))
        self.thr_critical = int(sev_cfg.get("critical_threshold", 80))

        self.history: dict[tuple, collections.deque] = {}
        self.flagged_at: dict[tuple, float] = {}
        self.first_seen: dict[tuple, float] = {}
        self.sig_cache = _BinarySignatureCache()
        self.dns_cache = _AsnPtrCache()

    # --- main loop ----------------------------------------------------------
    def run(self) -> None:
        if not HAS_PSUTIL:
            return
        while not self.shutdown.is_set():
            try:
                self._sample()
                self._evaluate()
            except Exception as e:
                self.q.put(make_finding("LOW", "NetworkBeaconingMonitor",
                                        "sample error", {"err": repr(e)}, self.host))
            self.shutdown.wait(self.poll)

    def _is_internal(self, ip: str) -> bool:
        try:
            ipo = ipaddress.ip_address(ip)
            return any(ipo in n for n in self.internal_nets)
        except Exception:
            return False

    def _ip_in_allowlist(self, ip: str) -> bool:
        try:
            ipo = ipaddress.ip_address(ip)
            return any(ipo in n for n in self.cidr_allowlist)
        except Exception:
            return False

    # --- sampling -----------------------------------------------------------
    def _sample(self) -> None:
        now = time.time()
        for c in psutil.net_connections(kind="inet"):
            if c.status != "ESTABLISHED" or not c.raddr or c.raddr.port == 0:
                continue
            if self._is_internal(c.raddr.ip):
                continue
            key = (c.pid or 0, c.raddr.ip, c.raddr.port)
            dq = self.history.get(key)
            if dq is None:
                dq = collections.deque(maxlen=128)
                self.history[key] = dq
                self.first_seen[key] = now
            dq.append(now)
        # GC
        cutoff = now - self.window
        for k in list(self.history.keys()):
            dq = self.history[k]
            while dq and dq[0] < cutoff:
                dq.popleft()
            if not dq:
                del self.history[k]
                self.first_seen.pop(k, None)
        if len(self.history) > self.max_tuples:
            ordered = sorted(self.history.items(), key=lambda kv: kv[1][-1] if kv[1] else 0)
            for k, _ in ordered[: len(self.history) - self.max_tuples]:
                del self.history[k]
                self.first_seen.pop(k, None)

    # --- proc / scoring helpers --------------------------------------------
    def _proc_info(self, pid: int) -> "tuple[str, str]":
        """Returns (process_name, exe_path). ('','') on failure."""
        if not pid:
            return ("", "")
        try:
            p = psutil.Process(pid)
            with p.oneshot():
                return (p.name() or "", p.exe() or "")
        except Exception:
            return ("", "")

    def _path_is_suspicious(self, exe: str) -> bool:
        if not exe:
            return False
        low = exe.lower()
        return any(s in low for s in self.suspicious_paths)

    def _score(self, *, exe: str, ip: str, port: int, cv: float, duration: float,
               ptr: str, asn: str) -> "tuple[int, dict]":
        score = 0
        signals = {}

        # 1. Authenticode signature
        sig_valid = self.sig_cache.is_valid(exe) if exe else None
        if sig_valid is False:
            score += self.w_unsigned
            signals["unsigned_binary"] = self.w_unsigned

        # 2. Suspicious exec path
        if self._path_is_suspicious(exe):
            score += self.w_susp_path
            signals["suspicious_path"] = self.w_susp_path

        # 3. Unknown ASN / no PTR (only counts if NOT in static cidr_allowlist)
        if not self._ip_in_allowlist(ip) and not ptr and not asn:
            score += self.w_unknownasn
            signals["unknown_asn"] = self.w_unknownasn

        # 4. Non-standard port
        if port not in self.benign_ports:
            score += self.w_nonstdport
            signals["nonstandard_port"] = self.w_nonstdport

        # 5. Extremely rigid jitter
        if cv < 0.02:
            score += self.w_lowjitter
            signals["very_low_jitter"] = self.w_lowjitter

        # 6. Long sustained
        if duration > 3600:
            score += self.w_sustained
            signals["long_sustained"] = self.w_sustained

        return score, signals

    def _severity_for_score(self, score: int) -> str:
        if score >= self.thr_critical:
            return "CRITICAL"
        if score >= self.thr_high:
            return "HIGH"
        if score >= self.thr_medium:
            return "MEDIUM"
        return "LOW"

    # --- evaluation ---------------------------------------------------------
    def _evaluate(self) -> None:
        now = time.time()
        for key, dq in self.history.items():
            if len(dq) < self.min_samples:
                continue
            ts = list(dq)
            duration = ts[-1] - ts[0]
            if duration < self.min_duration:
                continue
            intervals = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
            mean = statistics.mean(intervals)
            if mean < 5 or mean > 1800:
                continue
            sd = statistics.pstdev(intervals)
            cv = sd / mean if mean else 1.0
            if cv >= self.cv_threshold:
                continue

            # Anti-spam: re-flag the same tuple at most once per hour
            last = self.flagged_at.get(key, 0)
            if now - last < 3600:
                continue
            self.flagged_at[key] = now

            pid, ip, port = key
            pname, exe = self._proc_info(pid)

            # Allowlists — emit at LOW so quiet console hides them but the
            # log file / verbose mode still shows everything.
            if pname.lower() in self.process_allowlist:
                self.q.put(make_finding(
                    "LOW", "NetworkBeaconingMonitor",
                    "periodic outbound connection (allowlisted process — suppressed)",
                    {"pid": pid, "process": pname, "raddr": f"{ip}:{port}",
                     "samples": len(ts), "duration_s": round(duration, 1),
                     "mean_s": round(mean, 2), "cv": round(cv, 4),
                     "suppressed_by": "process_allowlist"}, self.host))
                continue
            if self._ip_in_allowlist(ip):
                self.q.put(make_finding(
                    "LOW", "NetworkBeaconingMonitor",
                    "periodic outbound connection (allowlisted CIDR — suppressed)",
                    {"pid": pid, "process": pname, "raddr": f"{ip}:{port}",
                     "samples": len(ts), "duration_s": round(duration, 1),
                     "mean_s": round(mean, 2), "cv": round(cv, 4),
                     "suppressed_by": "cidr_allowlist"}, self.host))
                continue

            # Enrich + score (only at this point — once per hour per tuple)
            ptr = self.dns_cache.ptr(ip)
            asn = self.dns_cache.asn(ip)
            score, signals = self._score(
                exe=exe, ip=ip, port=port, cv=cv, duration=duration,
                ptr=ptr, asn=asn,
            )
            severity = self._severity_for_score(score)

            detail = {
                "pid": pid, "process": pname, "exe": exe,
                "raddr": f"{ip}:{port}", "ptr": ptr or "(none)",
                "asn": asn or ("(unknown)" if not HAS_IPWHOIS else "(none)"),
                "samples": len(ts), "duration_s": round(duration, 1),
                "mean_s": round(mean, 2), "cv": round(cv, 4),
                "score": score, "signals": signals,
            }
            self.q.put(make_finding(
                severity, "NetworkBeaconingMonitor",
                "periodic outbound connection (possible C2 beacon)",
                detail, self.host))


class EscWatcher(threading.Thread):
    def __init__(self, shutdown: threading.Event):
        super().__init__(name="EscWatcher", daemon=True)
        self.shutdown = shutdown

    def run(self) -> None:
        if not HAS_MSVCRT:
            return
        while not self.shutdown.is_set():
            try:
                if msvcrt.kbhit():
                    ch = msvcrt.getch()
                    if ch == b"\x1b":
                        log("INFO", "ESC pressed — shutting down...")
                        self.shutdown.set()
                        return
            except Exception:
                pass
            time.sleep(0.1)

# ============================================================================
#  YARA rules
# ============================================================================
DEFAULT_YARA_SOURCE = r'''
rule SuspiciousStrings {
    meta: description = "Common attacker tooling string heuristics"
    strings:
        $beacon  = "beacon" nocase
        $cobalt  = "cobaltstrike" nocase
        $meter   = "meterpreter" nocase
        $mimi    = "mimikatz" nocase
        $rundll  = "rundll32.exe" nocase
        $iex     = "IEX(New-Object" nocase
        $b64ps   = "powershell -enc" nocase
        $download= "DownloadString" nocase
    condition:
        2 of them
}
'''

def load_yara_rules(cfg: dict):
    if not HAS_YARA or not cfg["detection"]["enable_yara"]:
        return None
    rule_path = cfg["paths"]["yara_rules_path"]
    if not os.path.isabs(rule_path):
        rule_path = str(SCRIPT_DIR / rule_path)
    try:
        if os.path.isfile(rule_path):
            return yara.compile(filepath=rule_path)
        return yara.compile(source=DEFAULT_YARA_SOURCE)
    except Exception as e:
        log("WARN", f"YARA compile failed: {e!r}")
        return None

# ============================================================================
#  Defender status check (one-shot at startup)
# ============================================================================
def check_defender(q: "queue.Queue[Finding]", host: str) -> None:
    rc, out, err = run_powershell(
        "Get-MpComputerStatus | ConvertTo-Json -Compress", timeout=20
    )
    if rc != 0 or not out.strip():
        q.put(make_finding("LOW", "DefenderStatus",
                           "Get-MpComputerStatus failed", {"err": err[:200]}, host))
        return
    try:
        d = json.loads(out)
    except Exception as e:
        q.put(make_finding("LOW", "DefenderStatus", "JSON parse failed",
                           {"err": repr(e)}, host))
        return
    important = {
        "AntivirusEnabled": d.get("AntivirusEnabled"),
        "RealTimeProtectionEnabled": d.get("RealTimeProtectionEnabled"),
        "BehaviorMonitorEnabled": d.get("BehaviorMonitorEnabled"),
        "TamperProtectionEnabled": d.get("IsTamperProtected"),
        "NISEnabled": d.get("NISEnabled"),
        "IoavProtectionEnabled": d.get("IoavProtectionEnabled"),
        "OnAccessProtectionEnabled": d.get("OnAccessProtectionEnabled"),
        "AMServiceEnabled": d.get("AMServiceEnabled"),
        "AntispywareSignatureAge": d.get("AntispywareSignatureAge"),
    }
    bad = [k for k, v in important.items() if v is False]
    if bad:
        q.put(make_finding("HIGH", "DefenderStatus",
                           "Defender protections disabled", {"disabled": bad,
                                                              "all": important}, host))
    else:
        q.put(make_finding("INFO", "DefenderStatus", "Defender status OK",
                           important, host))

# ============================================================================
#  Orchestrator
# ============================================================================
def banner(cfg: dict, admin: bool) -> None:
    flags = {
        "version":       VERSION,
        "admin":         admin,
        "psutil":        HAS_PSUTIL,
        "wmi":           HAS_WMI,
        "yara":          HAS_YARA and cfg["detection"]["enable_yara"],
        "vt":            HAS_VT and bool(cfg["virustotal"]["api_key"]),
        "etw_pywintrace": HAS_PYWINTRACE and cfg["detection"]["enable_etw"],
        "amsi":          cfg["detection"]["enable_amsi"],
        "requests":      HAS_REQUESTS,
        "tomllib":       HAS_TOMLLIB,
    }
    log("SUCCESS", f"ThreatHunter v{VERSION} starting")
    log("INFO", "capabilities", flags)
    if not admin:
        log("WARN", "Running without admin — kernel-level checks and ETW will be limited")

def run_initial_scan(cfg, q, host, vt_client, yara_rules, amsi, admin) -> None:
    detectors: list[Detector] = []
    det = cfg["detection"]
    if det["enable_persistence"]:
        detectors += [
            RegistryRunKeysDetector(cfg, q, host),
            StartupFolderDetector(cfg, q, host),
            IFEODetector(cfg, q, host),
            WinlogonDetector(cfg, q, host),
            ScreenSaverDetector(cfg, q, host),
            BHODetector(cfg, q, host),
            ScheduledTasksDetector(cfg, q, host),
            ServicesDetector(cfg, q, host),
            WmiSubscriptionDetector(cfg, q, host),
        ]
    if det["enable_keyboard_hooks"]:
        detectors.append(KeyboardHookDetector(cfg, q, host))
    if det["enable_hidden_processes"]:
        detectors.append(HiddenProcessDetector(cfg, q, host))
    if det["enable_drivers"]:
        detectors.append(DriverDetector(cfg, q, host))
    if det["enable_files"]:
        detectors.append(FileEntropyDetector(cfg, q, host, vt_client, yara_rules, amsi))

    log("INFO", f"running {len(detectors)} detectors in parallel")
    with ThreadPoolExecutor(max_workers=cfg["general"]["max_workers"]) as ex:
        futures = {ex.submit(d.scan): d.name for d in detectors}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                fut.result()
                STATS.inc(detectors_run=1)
                log("INFO", f"{name} done")
            except Exception as e:
                log("WARN", f"{name} crashed: {e!r}")
    # Defender (one-shot)
    check_defender(q, host)

class StatsHeartbeat(threading.Thread):
    """Periodically prints a one-line activity summary so the operator knows
    the tool is still working even if no alerts have fired."""
    def __init__(self, shutdown: threading.Event, interval: int) -> None:
        super().__init__(name="StatsHeartbeat", daemon=True)
        self.shutdown = shutdown
        self.interval = max(int(interval), 5)

    def run(self) -> None:
        # First heartbeat after one interval (don't fire immediately at startup)
        while not self.shutdown.is_set():
            if self.shutdown.wait(self.interval):
                return
            s = STATS.snapshot()
            sev = s["findings_by_sev"]
            sev_str = ", ".join(f"{k}={v}" for k, v in sorted(sev.items())) or "none"
            msg = (
                f"heartbeat — uptime={s['uptime_s']}s "
                f"files={s['files_scanned']} "
                f"procs={s['procs_inspected']} "
                f"conns={s['conns_checked']} "
                f"detectors={s['detectors_run']} "
                f"findings={s['findings_total']} ({sev_str})"
            )
            # Heartbeat is always shown on console (even in quiet mode) so the
            # user knows the tool is alive when no alerts have fired.
            try:
                color = SEVERITY_COLORS.get("INFO", Fore.RESET)
                print(f"[{_ts()}] {color}{'HEARTBEAT':<8}{Fore.RESET}: {msg}")
            except UnicodeEncodeError:
                print(f"[{_ts()}] {'HEARTBEAT':<8}: {msg}")
            _write_log_file(f"[{_ts()}] {'HEARTBEAT':<8}: {msg}")


def _setup_log_file(path: str) -> None:
    """Attach a rotating-style file handler used by log() and the heartbeat."""
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        h = logging.handlers.RotatingFileHandler(
            path, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
        )
        h.setFormatter(logging.Formatter("%(message)s"))
        RUNTIME.log_file_handler = h
        RUNTIME.log_file_path = path
    except Exception as e:
        # Fall back silently — tool still works without a file sink
        print(f"[ThreatHunter] could not open log file {path!r}: {e!r}", file=sys.stderr)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="threathunter",
        description=(
            "ThreatHunter — passive, read-only Windows host threat-hunting tool.\n"
            "Detects persistence, hidden processes, suspicious drivers, high-entropy "
            "binaries, AMSI/YARA matches, beaconing, and more. Findings go to console, "
            "log file, JSONL, syslog or webhook."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python threathunter.py                 # quiet: only concerning findings on console\n"
            "  python threathunter.py --verbose       # show all activity\n"
            "  python threathunter.py --debug         # verbose + debug-level diagnostics\n"
            "  python threathunter.py --log-file out.log\n"
            "  python threathunter.py --stats-interval 30\n"
            "  python threathunter.py --no-stats\n"
            "\n"
            "Notes:\n"
            "  * Recommended to run from an elevated terminal for full kernel/ETW visibility.\n"
            "  * VirusTotal lookups require an API key in config.toml ([virustotal] api_key=...).\n"
        ),
    )
    p.add_argument("--version", action="version", version=f"ThreatHunter {VERSION}")
    g = p.add_mutually_exclusive_group()
    g.add_argument("-v", "--verbose", action="store_true",
                   help="Show all findings/activity on the console (everything except DEBUG).")
    g.add_argument("-d", "--debug", action="store_true",
                   help="Show everything including DEBUG-level diagnostics.")
    g.add_argument("-q", "--quiet", action="store_true",
                   help="(default) Only show WARN and higher on console; everything goes to the log file.")

    p.add_argument("--config", default=str(CONFIG_PATH), metavar="PATH",
                   help=f"Path to config.toml (default: {CONFIG_PATH}).")
    p.add_argument("--log-file", default="threathunter.log", metavar="PATH",
                   help="Text log file path (rotated at 10MB x5). Default: threathunter.log")
    p.add_argument("--no-log-file", action="store_true",
                   help="Disable the text log file entirely.")
    p.add_argument("--stats-interval", type=int, default=60, metavar="SECS",
                   help="Seconds between heartbeat stats lines (default: 60).")
    p.add_argument("--no-stats", action="store_true",
                   help="Disable the periodic heartbeat stats line.")
    p.add_argument("--no-color", action="store_true",
                   help="Disable ANSI color output on the console.")
    p.add_argument("--list-detectors", action="store_true",
                   help="List available detectors and exit.")
    return p.parse_args(argv)


def _list_detectors_and_exit() -> int:
    names = [
        "RegistryRunKeysDetector", "StartupFolderDetector", "IFEODetector",
        "WinlogonDetector", "ScreenSaverDetector", "BHODetector",
        "ScheduledTasksDetector", "ServicesDetector", "WmiSubscriptionDetector",
        "KeyboardHookDetector", "HiddenProcessDetector", "DriverDetector",
        "FileEntropyDetector",
        "RealTimeProcessMonitor (background)",
        "NetworkBeaconingMonitor (background)",
        "ETWMonitor (background)",
        "DefenderStatus (one-shot)",
    ]
    print(f"ThreatHunter v{VERSION} — available detectors:")
    for n in names:
        print(f"  - {n}")
    return 0


def main() -> int:
    args = parse_args()

    if args.list_detectors:
        return _list_detectors_and_exit()

    # Apply CLI flags into runtime
    if args.debug:
        RUNTIME.verbosity = 2
    elif args.verbose:
        RUNTIME.verbosity = 1
    else:
        RUNTIME.verbosity = 0
    RUNTIME.stats_interval = 0 if args.no_stats else max(int(args.stats_interval), 5)

    if args.no_color:
        # Replace all colorama colors with empty strings
        for attr in ("RESET",):
            pass
        for cls in (Fore, Style):
            for k in list(vars(cls).keys()):
                if not k.startswith("_") and isinstance(getattr(cls, k), str):
                    try:
                        setattr(cls, k, "")
                    except Exception:
                        pass
        SEVERITY_COLORS.clear()

    if not args.no_log_file:
        _setup_log_file(args.log_file)

    # Allow CLI to override the config path by reassigning the module global
    global CONFIG_PATH
    CONFIG_PATH = Path(args.config)

    cfg = load_config()
    host = cfg["general"]["host_label"] or socket.gethostname()
    admin = is_admin()
    banner(cfg, admin)
    if RUNTIME.log_file_path:
        log("INFO", f"text log file: {RUNTIME.log_file_path}")
    if RUNTIME.verbosity == 0:
        log("WARN", "console is in QUIET mode — only WARN/HIGH/CRITICAL will be shown. "
                    "Use --verbose or --debug for full output. All events go to the log file.")
    if not cfg["virustotal"]["api_key"]:
        log("WARN", "VirusTotal API key not set — file reputation lookups disabled. "
                    "Add your key under [virustotal] api_key in config.toml to enable.")

    shutdown = threading.Event()
    q: "queue.Queue[Finding]" = queue.Queue()
    writer = OutputWriter(cfg, q, shutdown)
    writer.start()

    vt_client = None
    if HAS_VT and cfg["virustotal"]["api_key"]:
        try:
            vt_client = vt.Client(cfg["virustotal"]["api_key"])
            log("SUCCESS", "VirusTotal client ready")
        except Exception as e:
            log("WARN", f"VT client init failed: {e!r}")
            vt_client = None
    yara_rules = load_yara_rules(cfg)
    if yara_rules:
        log("SUCCESS", "YARA rules loaded")
    amsi = AmsiScanner() if cfg["detection"]["enable_amsi"] else None

    # Long-running monitors
    monitors: list[threading.Thread] = []
    if cfg["detection"]["enable_network"]:
        monitors.append(RealTimeProcessMonitor(cfg, q, shutdown, host, amsi, yara_rules))
        monitors.append(NetworkBeaconingMonitor(cfg, q, shutdown, host))
    if cfg["detection"]["enable_etw"]:
        monitors.append(ETWMonitor(cfg, q, shutdown, host, admin))
    monitors.append(EscWatcher(shutdown))
    if RUNTIME.stats_interval > 0:
        monitors.append(StatsHeartbeat(shutdown, RUNTIME.stats_interval))
    for m in monitors:
        m.start()

    # Initial scan in worker
    scan_thread = threading.Thread(
        target=run_initial_scan,
        args=(cfg, q, host, vt_client, yara_rules, amsi, admin),
        name="InitialScan", daemon=True,
    )
    scan_thread.start()

    log("INFO", "monitoring active — press ESC to quit")
    try:
        while not shutdown.is_set():
            shutdown.wait(0.5)
    except KeyboardInterrupt:
        shutdown.set()

    log("INFO", "shutting down...")
    scan_thread.join(timeout=5)
    for m in monitors:
        m.join(timeout=3)
    # Drain queue
    writer.join(timeout=10)
    if amsi:
        amsi.close()
    if vt_client:
        try:
            vt_client.close()
        except Exception:
            pass
    log("SUCCESS", "shutdown complete")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as e:
        log("ALERT", f"fatal: {e!r}")
        sys.exit(1)
