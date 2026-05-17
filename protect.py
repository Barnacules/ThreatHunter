"""
ThreatHunter protect.py - Interactive Windows Hardening Script

Defensive blue-team tool that hardens a Windows host against script-based attacks
(RATs installed via obfuscated PowerShell, VBScript download cradles, malicious
Office macros, etc.).

Hardening categories:
  1. PowerShell hardening (execution policy, logging, disable v2)
  2. Script host hardening (disable WSH, MSHTA, Office macros)
  3. Attack Surface Reduction (ASR) rules via Defender
  4. NTFS/download protections (SmartScreen, Zone.Identifier, removable media)
  5. Registry hardening (autorun, remote assistance, LSASS, Credential Guard)
  6. Network hardening (LLMNR, NetBIOS, WPAD, firewall logging)

For each change the script:
  - Explains what the change does and why it matters
  - Prompts Y/N before applying
  - Records a reversal command for the undo script

On completion, writes protect_undo.ps1 with PowerShell commands to revert
every applied change.

Windows-only. Requires administrator privileges.
"""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import winreg
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

# ----- platform guard --------------------------------------------------------
if sys.platform != "win32":
    print("protect.py is Windows-only.", file=sys.stderr)
    sys.exit(1)

VERSION = "1.0.0"
SCRIPT_DIR = Path(__file__).resolve().parent

# ----- optional dependencies -------------------------------------------------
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


# ============================================================================
#  Admin check
# ============================================================================

def is_admin() -> bool:
    """Return True if the current process has administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ============================================================================
#  Console helpers
# ============================================================================

def banner() -> None:
    """Print the startup banner."""
    print(f"\n{Fore.CYAN}{'=' * 72}")
    print(f"  ThreatHunter protect.py v{VERSION} - Interactive Windows Hardening")
    print(f"{'=' * 72}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Hardens this host against script-based attacks.{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Every change is explained and requires your approval.{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}An undo script (protect_undo.ps1) is generated automatically.{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'=' * 72}{Style.RESET_ALL}\n")


def section_header(title: str) -> None:
    """Print a section header matching threathunter.py style."""
    print(f"\n{Fore.MAGENTA}{'=' * 72}")
    print(f"  {title}")
    print(f"{'=' * 72}{Style.RESET_ALL}\n")


def info(msg: str) -> None:
    print(f"  {Fore.CYAN}[INFO]{Style.RESET_ALL} {msg}")


def success(msg: str) -> None:
    print(f"  {Fore.GREEN}[OK]{Style.RESET_ALL}   {msg}")


def warn(msg: str) -> None:
    print(f"  {Fore.YELLOW}[WARN]{Style.RESET_ALL} {msg}")


def error(msg: str) -> None:
    print(f"  {Fore.RED}[ERR]{Style.RESET_ALL}  {msg}")


def prompt_yn(description: str, detail: str) -> bool:
    """Show a hardening change description and prompt Y/N.

    Returns True if the user approves the change.
    """
    print(f"\n  {Fore.YELLOW}>> {description}{Style.RESET_ALL}")
    print(f"     {Fore.WHITE}{detail}{Style.RESET_ALL}")
    while True:
        try:
            answer = input(f"     Apply this change? [{Fore.GREEN}Y{Style.RESET_ALL}/{Fore.RED}N{Style.RESET_ALL}]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print(f"     {Fore.YELLOW}Please enter Y or N.{Style.RESET_ALL}")


# ============================================================================
#  Helper functions: registry, PowerShell, DISM
# ============================================================================

def _hkey_name(hkey: int) -> str:
    """Return a human-readable name for a registry root key constant."""
    names = {
        winreg.HKEY_LOCAL_MACHINE: "HKLM",
        winreg.HKEY_CURRENT_USER: "HKCU",
        winreg.HKEY_CLASSES_ROOT: "HKCR",
        winreg.HKEY_USERS: "HKU",
    }
    return names.get(hkey, hex(hkey))


def get_registry_value(
    hkey: int, subkey: str, value_name: str
) -> tuple[object, int] | None:
    """Read a registry value. Returns (data, type) or None if not found."""
    try:
        with winreg.OpenKey(hkey, subkey, 0, winreg.KEY_READ) as key:
            data, reg_type = winreg.QueryValueEx(key, value_name)
            return (data, reg_type)
    except FileNotFoundError:
        return None
    except OSError:
        return None


def set_registry_value(
    hkey: int, subkey: str, value_name: str, value: object, reg_type: int
) -> bool:
    """Create/set a registry value, creating the key path if needed.

    Returns True on success.
    """
    try:
        with winreg.CreateKeyEx(hkey, subkey, 0, winreg.KEY_WRITE) as key:
            winreg.SetValueEx(key, value_name, 0, reg_type, value)
        return True
    except OSError as exc:
        error(f"Registry write failed: {_hkey_name(hkey)}\\{subkey}\\{value_name} - {exc}")
        return False


def delete_registry_value(hkey: int, subkey: str, value_name: str) -> bool:
    """Delete a single registry value. Returns True on success."""
    try:
        with winreg.OpenKey(hkey, subkey, 0, winreg.KEY_WRITE) as key:
            winreg.DeleteValue(key, value_name)
        return True
    except FileNotFoundError:
        return True  # already gone
    except OSError as exc:
        error(f"Registry delete failed: {_hkey_name(hkey)}\\{subkey}\\{value_name} - {exc}")
        return False


def delete_registry_key(hkey: int, subkey: str) -> bool:
    """Delete a registry key (must have no subkeys). Returns True on success."""
    try:
        winreg.DeleteKey(hkey, subkey)
        return True
    except FileNotFoundError:
        return True
    except OSError as exc:
        error(f"Registry key delete failed: {_hkey_name(hkey)}\\{subkey} - {exc}")
        return False


def run_powershell(command: str, timeout: int = 60) -> tuple[bool, str]:
    """Run a PowerShell command. Returns (success, output)."""
    try:
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, timeout=timeout,
        )
        output = (result.stdout + result.stderr).strip()
        return (result.returncode == 0, output)
    except subprocess.TimeoutExpired:
        return (False, "Command timed out")
    except FileNotFoundError:
        return (False, "powershell.exe not found")
    except OSError as exc:
        return (False, str(exc))


def run_dism(args: list[str], timeout: int = 120) -> tuple[bool, str]:
    """Run a DISM command. Returns (success, output)."""
    try:
        result = subprocess.run(
            ["dism.exe"] + args,
            capture_output=True, text=True, timeout=timeout,
        )
        output = (result.stdout + result.stderr).strip()
        return (result.returncode == 0, output)
    except subprocess.TimeoutExpired:
        return (False, "DISM command timed out")
    except FileNotFoundError:
        return (False, "dism.exe not found")
    except OSError as exc:
        return (False, str(exc))


# ============================================================================
#  Data structures
# ============================================================================

@dataclass
class HardeningItem:
    """A single hardening change that can be applied and reverted."""
    description: str
    detail: str
    apply_func: Callable[[], bool]
    undo_commands: list[str] = field(default_factory=list)


# ============================================================================
#  Category 1: PowerShell Hardening
# ============================================================================

def gather_powershell_hardening() -> list[HardeningItem]:
    """Return hardening items for PowerShell configuration."""
    items: list[HardeningItem] = []

    # --- 1a. Execution policy: RemoteSigned ---
    def apply_execution_policy() -> bool:
        ok, out = run_powershell(
            "Set-ExecutionPolicy RemoteSigned -Scope LocalMachine -Force"
        )
        if ok:
            success("Execution policy set to RemoteSigned.")
        else:
            error(f"Failed to set execution policy: {out}")
        return ok

    items.append(HardeningItem(
        description="Set PowerShell execution policy to RemoteSigned",
        detail=(
            "Prevents execution of unsigned scripts downloaded from the internet "
            "while still allowing locally-created scripts to run. This blocks "
            "common download-cradle attacks that fetch and run unsigned .ps1 files."
        ),
        apply_func=apply_execution_policy,
        undo_commands=[
            "Set-ExecutionPolicy Unrestricted -Scope LocalMachine -Force"
        ],
    ))

    # --- 1b. Script Block Logging ---
    sblog_key = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"

    def apply_scriptblock_logging() -> bool:
        ok = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, sblog_key,
            "EnableScriptBlockLogging", 1, winreg.REG_DWORD,
        )
        if ok:
            success("Script Block Logging enabled.")
        return ok

    prev_sb = get_registry_value(winreg.HKEY_LOCAL_MACHINE, sblog_key, "EnableScriptBlockLogging")
    if prev_sb is not None:
        sb_undo = f'Set-ItemProperty -Path "HKLM:\\{sblog_key}" -Name EnableScriptBlockLogging -Value {prev_sb[0]} -Type DWord'
    else:
        sb_undo = (
            f'Remove-ItemProperty -Path "HKLM:\\{sblog_key}" -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue\n'
            f'$key = "HKLM:\\{sblog_key}"; if ((Get-Item $key -EA SilentlyContinue) -and (Get-Item $key).Property.Count -eq 0) {{ Remove-Item $key -EA SilentlyContinue }}'
        )

    items.append(HardeningItem(
        description="Enable PowerShell Script Block Logging",
        detail=(
            "Records the content of every PowerShell script block that executes, "
            "including deobfuscated code. Logged to "
            "Microsoft-Windows-PowerShell/Operational event log. Essential for "
            "detecting encoded/obfuscated malicious scripts."
        ),
        apply_func=apply_scriptblock_logging,
        undo_commands=[sb_undo],
    ))

    # --- 1c. Module Logging ---
    modlog_key = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
    modnames_key = modlog_key + r"\ModuleNames"

    def apply_module_logging() -> bool:
        ok1 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, modlog_key,
            "EnableModuleLogging", 1, winreg.REG_DWORD,
        )
        ok2 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, modnames_key,
            "*", "*", winreg.REG_SZ,
        )
        if ok1 and ok2:
            success("Module Logging enabled for all modules.")
        else:
            error("Partial failure enabling Module Logging.")
        return ok1 and ok2

    prev_ml = get_registry_value(winreg.HKEY_LOCAL_MACHINE, modlog_key, "EnableModuleLogging")
    if prev_ml is not None:
        ml_undo_lines = [
            f'Set-ItemProperty -Path "HKLM:\\{modlog_key}" -Name EnableModuleLogging -Value {prev_ml[0]} -Type DWord',
        ]
    else:
        ml_undo_lines = [
            f'Remove-ItemProperty -Path "HKLM:\\{modlog_key}" -Name EnableModuleLogging -ErrorAction SilentlyContinue',
        ]
    ml_undo_lines.append(
        f'Remove-Item -Path "HKLM:\\{modnames_key}" -Recurse -ErrorAction SilentlyContinue'
    )

    items.append(HardeningItem(
        description="Enable PowerShell Module Logging (all modules)",
        detail=(
            "Logs detailed pipeline execution events for all PowerShell modules. "
            "Captures cmdlet names, parameters, and output that Script Block "
            "Logging may miss. Writes to the PowerShell Operational event log."
        ),
        apply_func=apply_module_logging,
        undo_commands=ml_undo_lines,
    ))

    # --- 1d. Transcription Logging ---
    trans_key = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"
    transcript_dir = os.path.expandvars(r"%USERPROFILE%\Documents\PSTranscripts")

    def apply_transcription() -> bool:
        ok1 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, trans_key,
            "EnableTranscripting", 1, winreg.REG_DWORD,
        )
        ok2 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, trans_key,
            "OutputDirectory", transcript_dir, winreg.REG_SZ,
        )
        ok3 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, trans_key,
            "EnableInvocationHeader", 1, winreg.REG_DWORD,
        )
        if ok1 and ok2 and ok3:
            success(f"Transcription logging enabled -> {transcript_dir}")
            # Create the output directory if it doesn't exist
            try:
                os.makedirs(transcript_dir, exist_ok=True)
            except OSError:
                warn(f"Could not create transcript directory: {transcript_dir}")
        else:
            error("Partial failure enabling Transcription logging.")
        return ok1 and ok2 and ok3

    prev_trans = get_registry_value(winreg.HKEY_LOCAL_MACHINE, trans_key, "EnableTranscripting")
    if prev_trans is not None:
        trans_undo = f'Set-ItemProperty -Path "HKLM:\\{trans_key}" -Name EnableTranscripting -Value {prev_trans[0]} -Type DWord'
    else:
        trans_undo = (
            f'Remove-ItemProperty -Path "HKLM:\\{trans_key}" -Name EnableTranscripting -ErrorAction SilentlyContinue\n'
            f'Remove-ItemProperty -Path "HKLM:\\{trans_key}" -Name OutputDirectory -ErrorAction SilentlyContinue\n'
            f'Remove-ItemProperty -Path "HKLM:\\{trans_key}" -Name EnableInvocationHeader -ErrorAction SilentlyContinue\n'
            f'$key = "HKLM:\\{trans_key}"; if ((Get-Item $key -EA SilentlyContinue) -and (Get-Item $key).Property.Count -eq 0) {{ Remove-Item $key -EA SilentlyContinue }}'
        )

    items.append(HardeningItem(
        description="Enable PowerShell Transcription Logging",
        detail=(
            "Records a full transcript of every PowerShell session (input + output) "
            f"to text files in {transcript_dir}. Provides a complete forensic record "
            "of attacker activity even if event logs are cleared."
        ),
        apply_func=apply_transcription,
        undo_commands=[trans_undo],
    ))

    # --- 1e. Disable PowerShell v2 ---
    def apply_disable_psv2() -> bool:
        ok, out = run_dism(
            ["/Online", "/Disable-Feature", "/FeatureName:MicrosoftWindowsPowerShellV2Root", "/NoRestart"],
            timeout=120,
        )
        if ok or "is not recognized" not in out.lower():
            # Also try the sub-feature
            run_dism(
                ["/Online", "/Disable-Feature", "/FeatureName:MicrosoftWindowsPowerShellV2", "/NoRestart"],
                timeout=120,
            )
        if ok:
            success("PowerShell v2 feature disabled.")
        elif "does not exist" in out.lower() or "not found" in out.lower():
            info("PowerShell v2 feature not present on this system (already secure).")
            return True
        elif "already" in out.lower() and "disabled" in out.lower():
            info("PowerShell v2 is already disabled.")
            return True
        else:
            error(f"Failed to disable PowerShell v2: {out}")
        return ok

    items.append(HardeningItem(
        description="Disable PowerShell v2 engine",
        detail=(
            "PowerShell v2 lacks AMSI integration, Script Block Logging, and "
            "Constrained Language Mode. Attackers use 'powershell -version 2' to "
            "bypass all modern PowerShell defenses. Disabling it removes this escape hatch."
        ),
        apply_func=apply_disable_psv2,
        undo_commands=[
            'dism.exe /Online /Enable-Feature /FeatureName:MicrosoftWindowsPowerShellV2Root /NoRestart',
            'dism.exe /Online /Enable-Feature /FeatureName:MicrosoftWindowsPowerShellV2 /NoRestart',
        ],
    ))

    return items


# ============================================================================
#  Category 2: Script Host Hardening
# ============================================================================

def gather_script_host_hardening() -> list[HardeningItem]:
    """Return hardening items for Windows Script Host, MSHTA, and Office macros."""
    items: list[HardeningItem] = []

    # --- 2a. Disable Windows Script Host (HKLM + HKCU) ---
    wsh_hklm_key = r"SOFTWARE\Microsoft\Windows Script Host\Settings"
    wsh_hkcu_key = r"SOFTWARE\Microsoft\Windows Script Host\Settings"

    def apply_disable_wsh() -> bool:
        ok1 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, wsh_hklm_key,
            "Enabled", 0, winreg.REG_DWORD,
        )
        ok2 = set_registry_value(
            winreg.HKEY_CURRENT_USER, wsh_hkcu_key,
            "Enabled", 0, winreg.REG_DWORD,
        )
        if ok1 and ok2:
            success("Windows Script Host disabled (HKLM + HKCU).")
        else:
            error("Partial failure disabling Windows Script Host.")
        return ok1 and ok2

    prev_wsh_hklm = get_registry_value(winreg.HKEY_LOCAL_MACHINE, wsh_hklm_key, "Enabled")
    prev_wsh_hkcu = get_registry_value(winreg.HKEY_CURRENT_USER, wsh_hkcu_key, "Enabled")

    wsh_undo: list[str] = []
    if prev_wsh_hklm is not None:
        wsh_undo.append(f'Set-ItemProperty -Path "HKLM:\\{wsh_hklm_key}" -Name Enabled -Value {prev_wsh_hklm[0]} -Type DWord')
    else:
        wsh_undo.append(f'Remove-ItemProperty -Path "HKLM:\\{wsh_hklm_key}" -Name Enabled -ErrorAction SilentlyContinue')
    if prev_wsh_hkcu is not None:
        wsh_undo.append(f'Set-ItemProperty -Path "HKCU:\\{wsh_hkcu_key}" -Name Enabled -Value {prev_wsh_hkcu[0]} -Type DWord')
    else:
        wsh_undo.append(f'Remove-ItemProperty -Path "HKCU:\\{wsh_hkcu_key}" -Name Enabled -ErrorAction SilentlyContinue')

    items.append(HardeningItem(
        description="Disable Windows Script Host (WScript/CScript)",
        detail=(
            "Prevents VBScript and JScript files (.vbs, .js, .wsf, .wsh) from "
            "running via WScript.exe or CScript.exe. These are the most common "
            "delivery mechanisms for download-cradle malware and RAT droppers."
        ),
        apply_func=apply_disable_wsh,
        undo_commands=wsh_undo,
    ))

    # --- 2b. Disable MSHTA via Image File Execution Options (debugger trick) ---
    mshta_ifeo_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\mshta.exe"

    def apply_disable_mshta() -> bool:
        ok = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, mshta_ifeo_key,
            "Debugger", "systeminformer_nonexistent.exe", winreg.REG_SZ,
        )
        if ok:
            success("MSHTA blocked via Image File Execution Options.")
        return ok

    prev_mshta = get_registry_value(winreg.HKEY_LOCAL_MACHINE, mshta_ifeo_key, "Debugger")

    mshta_undo: list[str] = []
    if prev_mshta is not None:
        mshta_undo.append(f'Set-ItemProperty -Path "HKLM:\\{mshta_ifeo_key}" -Name Debugger -Value "{prev_mshta[0]}" -Type String')
    else:
        mshta_undo.append(f'Remove-ItemProperty -Path "HKLM:\\{mshta_ifeo_key}" -Name Debugger -ErrorAction SilentlyContinue')
        mshta_undo.append(f'Remove-Item -Path "HKLM:\\{mshta_ifeo_key}" -ErrorAction SilentlyContinue')

    items.append(HardeningItem(
        description="Block MSHTA.exe via Image File Execution Options",
        detail=(
            "MSHTA (Microsoft HTML Application Host) can execute arbitrary VBScript/"
            "JScript from .hta files or inline, bypassing many security controls. "
            "Blocking it via IFEO prevents execution without modifying system files."
        ),
        apply_func=apply_disable_mshta,
        undo_commands=mshta_undo,
    ))

    # --- 2c. Block Office macros (VBAWarnings=4 for all installed versions) ---
    office_apps = ["Word", "Excel", "PowerPoint"]
    office_versions = ["16.0", "15.0", "14.0", "12.0"]  # 2019/365, 2013, 2010, 2007

    def _find_office_security_keys() -> list[tuple[str, str | None]]:
        """Discover Office security registry keys that exist on this system."""
        found: list[tuple[str, str | None]] = []
        for ver in office_versions:
            for app in office_apps:
                subkey = rf"SOFTWARE\Microsoft\Office\{ver}\{app}\Security"
                existing = get_registry_value(winreg.HKEY_CURRENT_USER, subkey, "VBAWarnings")
                prev_val = str(existing[0]) if existing else None
                # Check if the parent Office version key exists at all
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"SOFTWARE\Microsoft\Office\{ver}\{app}", 0, winreg.KEY_READ):
                        found.append((subkey, prev_val))
                except OSError:
                    continue
        return found

    office_keys = _find_office_security_keys()

    if office_keys:
        def apply_block_macros() -> bool:
            all_ok = True
            for subkey, _ in office_keys:
                ok = set_registry_value(
                    winreg.HKEY_CURRENT_USER, subkey,
                    "VBAWarnings", 4, winreg.REG_DWORD,
                )
                if not ok:
                    all_ok = False
            if all_ok:
                success(f"VBA macros blocked for {len(office_keys)} Office app(s).")
            else:
                error("Partial failure blocking Office macros.")
            return all_ok

        macro_undo: list[str] = []
        for subkey, prev_val in office_keys:
            if prev_val is not None:
                macro_undo.append(
                    f'Set-ItemProperty -Path "HKCU:\\{subkey}" -Name VBAWarnings -Value {prev_val} -Type DWord'
                )
            else:
                macro_undo.append(
                    f'Remove-ItemProperty -Path "HKCU:\\{subkey}" -Name VBAWarnings -ErrorAction SilentlyContinue'
                )

        app_list = ", ".join(
            f"{k.split(chr(92))[3]} {k.split(chr(92))[4]}" for k, _ in office_keys
        )
        items.append(HardeningItem(
            description="Block VBA macros in Microsoft Office",
            detail=(
                f"Sets VBAWarnings=4 (disable all macros without notification) for: "
                f"{app_list}. Macro-enabled documents (.docm, .xlsm) are a top "
                "initial-access vector. Users can still open documents; only macros "
                "are blocked."
            ),
            apply_func=apply_block_macros,
            undo_commands=macro_undo,
        ))
    else:
        info("No Microsoft Office installations detected -- skipping macro hardening.")

    return items


# ============================================================================
#  Category 3: Attack Surface Reduction (ASR) Rules
# ============================================================================

ASR_RULES: list[tuple[str, str]] = [
    ("BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550",
     "Block executable content from email client and webmail"),
    ("D4F940AB-401B-4EFC-AADC-AD5F3C50688A",
     "Block Office apps from creating child processes"),
    ("3B576869-A4EC-4529-8536-B80A7769E899",
     "Block Office apps from creating executable content"),
    ("D3E037E1-3EB8-44C8-A917-57927947596D",
     "Block JavaScript/VBScript from launching downloaded executables"),
    ("5BEB7EFE-FD9A-4556-801D-275E5FFC04CC",
     "Block execution of potentially obfuscated scripts"),
    ("92E97FA1-2EDF-4476-BDD6-9DD0B4DDDC7B",
     "Block Win32 API calls from Office macros"),
    ("C1DB55AB-C21A-4637-BB3F-A12568109D35",
     "Use advanced protection against ransomware"),
    ("26190899-1602-49E8-8B27-EB1D0A1CE869",
     "Block Office communication apps from creating child processes"),
]


def _check_defender_available() -> bool:
    """Check whether Microsoft Defender is available and its cmdlets work."""
    ok, out = run_powershell("Get-MpComputerStatus | Select-Object -Property AMServiceEnabled", timeout=30)
    if ok and "True" in out:
        return True
    # Defender may be present but output differs
    if ok:
        return True
    return False


def gather_asr_hardening() -> list[HardeningItem]:
    """Return hardening items for Defender ASR rules."""
    items: list[HardeningItem] = []

    if not _check_defender_available():
        warn("Microsoft Defender not available or not running -- skipping ASR rules.")
        return items

    for guid, rule_desc in ASR_RULES:
        def _make_apply(g: str = guid, d: str = rule_desc) -> Callable[[], bool]:
            def apply_asr() -> bool:
                ok, out = run_powershell(
                    f'Add-MpPreference -AttackSurfaceReductionRules_Ids "{g}" '
                    f'-AttackSurfaceReductionRules_Actions Enabled'
                )
                if ok:
                    success(f"ASR rule enabled: {d}")
                else:
                    error(f"Failed to enable ASR rule {g}: {out}")
                return ok
            return apply_asr

        items.append(HardeningItem(
            description=f"Enable ASR rule: {rule_desc}",
            detail=(
                f"GUID: {guid}\n"
                f"     Defender Attack Surface Reduction rule that blocks a specific "
                f"attack technique. ASR rules run within Defender's engine and block "
                f"malicious behaviors in real time without affecting legitimate use."
            ),
            apply_func=_make_apply(),
            undo_commands=[
                f'Add-MpPreference -AttackSurfaceReductionRules_Ids "{guid}" '
                f'-AttackSurfaceReductionRules_Actions Disabled',
            ],
        ))

    return items


# ============================================================================
#  Category 4: NTFS / Download Protections
# ============================================================================

def gather_download_protections() -> list[HardeningItem]:
    """Return hardening items for SmartScreen, MOTW, and removable media."""
    items: list[HardeningItem] = []

    # --- 4a. Verify SmartScreen is enabled ---
    ss_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer"
    ss_value_name = "SmartScreenEnabled"

    current_ss = get_registry_value(winreg.HKEY_LOCAL_MACHINE, ss_key, ss_value_name)
    current_ss_val = current_ss[0] if current_ss else None

    if current_ss_val in ("Prompt", "RequireAdmin"):
        info(f"SmartScreen is already enabled (value: {current_ss_val}).")
    else:
        def apply_smartscreen() -> bool:
            ok = set_registry_value(
                winreg.HKEY_LOCAL_MACHINE, ss_key,
                ss_value_name, "RequireAdmin", winreg.REG_SZ,
            )
            if ok:
                success("SmartScreen enabled (RequireAdmin mode).")
            return ok

        ss_undo: list[str] = []
        if current_ss is not None:
            ss_undo.append(
                f'Set-ItemProperty -Path "HKLM:\\{ss_key}" -Name {ss_value_name} -Value "{current_ss_val}" -Type String'
            )
        else:
            ss_undo.append(
                f'Remove-ItemProperty -Path "HKLM:\\{ss_key}" -Name {ss_value_name} -ErrorAction SilentlyContinue'
            )

        items.append(HardeningItem(
            description="Enable Windows SmartScreen (RequireAdmin)",
            detail=(
                "SmartScreen checks downloaded files and apps against a Microsoft "
                "reputation database. RequireAdmin mode means SmartScreen warnings "
                "require an admin to override, preventing standard users from "
                "running unknown executables."
            ),
            apply_func=apply_smartscreen,
            undo_commands=ss_undo,
        ))

    # --- 4b. Zone.Identifier / MOTW check ---
    # We check whether the SaveZoneInformation policy has been tampered with
    motw_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments"
    motw_val = get_registry_value(winreg.HKEY_CURRENT_USER, motw_key, "SaveZoneInformation")
    if motw_val is not None and motw_val[0] == 1:
        # Value of 1 means zone info is NOT saved -- this is bad
        def apply_restore_motw() -> bool:
            ok = set_registry_value(
                winreg.HKEY_CURRENT_USER, motw_key,
                "SaveZoneInformation", 2, winreg.REG_DWORD,
            )
            if ok:
                success("Zone.Identifier (Mark of the Web) preservation restored.")
            return ok

        items.append(HardeningItem(
            description="Restore Zone.Identifier / Mark of the Web (MOTW)",
            detail=(
                "MOTW has been disabled on this system (SaveZoneInformation=1). "
                "This means downloaded files lose their zone tag, bypassing SmartScreen "
                "and Office Protected View. Restoring it ensures files from the internet "
                "are properly flagged."
            ),
            apply_func=apply_restore_motw,
            undo_commands=[
                f'Set-ItemProperty -Path "HKCU:\\{motw_key}" -Name SaveZoneInformation -Value 1 -Type DWord'
            ],
        ))
    else:
        info("Zone.Identifier (MOTW) is properly configured.")

    # --- 4c. Block execution from removable media ---
    removable_key = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"

    def apply_block_removable() -> bool:
        ok = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, removable_key,
            "Deny_Execute", 1, winreg.REG_DWORD,
        )
        if ok:
            success("Execution from removable media blocked.")
        return ok

    prev_removable = get_registry_value(winreg.HKEY_LOCAL_MACHINE, removable_key, "Deny_Execute")
    if prev_removable is not None:
        rem_undo = f'Set-ItemProperty -Path "HKLM:\\{removable_key}" -Name Deny_Execute -Value {prev_removable[0]} -Type DWord'
    else:
        rem_undo = f'Remove-ItemProperty -Path "HKLM:\\{removable_key}" -Name Deny_Execute -ErrorAction SilentlyContinue'

    items.append(HardeningItem(
        description="Block program execution from removable media (USB drives)",
        detail=(
            "WARNING: This may break workflows that rely on running programs from "
            "USB drives. It prevents direct execution of .exe/.bat/.cmd etc. from "
            "removable storage, blocking a common vector for worm propagation and "
            "BadUSB-style attacks."
        ),
        apply_func=apply_block_removable,
        undo_commands=[rem_undo],
    ))

    return items


# ============================================================================
#  Category 5: Registry Hardening
# ============================================================================

def gather_registry_hardening() -> list[HardeningItem]:
    """Return hardening items for autorun, remote assistance, LSASS, etc."""
    items: list[HardeningItem] = []

    # --- 5a. Disable autorun/autoplay ---
    autorun_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"

    def apply_disable_autorun() -> bool:
        ok = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, autorun_key,
            "NoDriveTypeAutoRun", 0xFF, winreg.REG_DWORD,
        )
        if ok:
            success("Autorun/autoplay disabled for all drive types.")
        return ok

    prev_autorun = get_registry_value(winreg.HKEY_LOCAL_MACHINE, autorun_key, "NoDriveTypeAutoRun")
    if prev_autorun is not None:
        autorun_undo = f'Set-ItemProperty -Path "HKLM:\\{autorun_key}" -Name NoDriveTypeAutoRun -Value {prev_autorun[0]} -Type DWord'
    else:
        autorun_undo = f'Remove-ItemProperty -Path "HKLM:\\{autorun_key}" -Name NoDriveTypeAutoRun -ErrorAction SilentlyContinue'

    items.append(HardeningItem(
        description="Disable autorun/autoplay for all drives",
        detail=(
            "Prevents automatic execution of autorun.inf when media is inserted. "
            "Autorun has been a primary worm propagation mechanism (Conficker, "
            "Stuxnet). Setting NoDriveTypeAutoRun=0xFF covers all drive types."
        ),
        apply_func=apply_disable_autorun,
        undo_commands=[autorun_undo],
    ))

    # --- 5b. Disable remote assistance ---
    ra_key = r"SYSTEM\CurrentControlSet\Control\Remote Assistance"

    def apply_disable_remote_assistance() -> bool:
        ok = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, ra_key,
            "fAllowToGetHelp", 0, winreg.REG_DWORD,
        )
        if ok:
            success("Remote Assistance disabled.")
        return ok

    prev_ra = get_registry_value(winreg.HKEY_LOCAL_MACHINE, ra_key, "fAllowToGetHelp")
    if prev_ra is not None:
        ra_undo = f'Set-ItemProperty -Path "HKLM:\\{ra_key}" -Name fAllowToGetHelp -Value {prev_ra[0]} -Type DWord'
    else:
        ra_undo = f'Remove-ItemProperty -Path "HKLM:\\{ra_key}" -Name fAllowToGetHelp -ErrorAction SilentlyContinue'

    items.append(HardeningItem(
        description="Disable Remote Assistance",
        detail=(
            "Remote Assistance allows another user to view or control your desktop. "
            "Attackers can abuse it for lateral movement or to maintain persistence. "
            "Disabling it closes this remote-access vector."
        ),
        apply_func=apply_disable_remote_assistance,
        undo_commands=[ra_undo],
    ))

    # --- 5c. Harden LSASS with RunAsPPL ---
    lsa_key = r"SYSTEM\CurrentControlSet\Control\Lsa"

    def apply_lsass_ppl() -> bool:
        ok = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, lsa_key,
            "RunAsPPL", 1, winreg.REG_DWORD,
        )
        if ok:
            success("LSASS hardened with RunAsPPL (effective after reboot).")
        return ok

    prev_ppl = get_registry_value(winreg.HKEY_LOCAL_MACHINE, lsa_key, "RunAsPPL")
    if prev_ppl is not None:
        ppl_undo = f'Set-ItemProperty -Path "HKLM:\\{lsa_key}" -Name RunAsPPL -Value {prev_ppl[0]} -Type DWord'
    else:
        ppl_undo = f'Remove-ItemProperty -Path "HKLM:\\{lsa_key}" -Name RunAsPPL -ErrorAction SilentlyContinue'

    items.append(HardeningItem(
        description="Enable LSASS Protected Process Light (RunAsPPL)",
        detail=(
            "Runs LSASS (Local Security Authority Subsystem Service) as a Protected "
            "Process, preventing tools like Mimikatz from dumping credentials from "
            "memory. This is one of the most effective mitigations against credential "
            "theft. Requires a reboot to take effect."
        ),
        apply_func=apply_lsass_ppl,
        undo_commands=[ppl_undo],
    ))

    # --- 5d. Enable Credential Guard (if supported) ---
    dg_key = r"SYSTEM\CurrentControlSet\Control\DeviceGuard"

    def apply_credential_guard() -> bool:
        ok1 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, dg_key,
            "EnableVirtualizationBasedSecurity", 1, winreg.REG_DWORD,
        )
        ok2 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, dg_key,
            "RequirePlatformSecurityFeatures", 1, winreg.REG_DWORD,
        )
        lsa_cfg_key = r"SYSTEM\CurrentControlSet\Control\Lsa"
        ok3 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, lsa_cfg_key,
            "LsaCfgFlags", 1, winreg.REG_DWORD,
        )
        if ok1 and ok2 and ok3:
            success("Credential Guard enabled (effective after reboot).")
        else:
            error("Partial failure enabling Credential Guard.")
        return ok1 and ok2 and ok3

    prev_vbs = get_registry_value(winreg.HKEY_LOCAL_MACHINE, dg_key, "EnableVirtualizationBasedSecurity")
    prev_psf = get_registry_value(winreg.HKEY_LOCAL_MACHINE, dg_key, "RequirePlatformSecurityFeatures")
    prev_lsa_cfg = get_registry_value(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Lsa", "LsaCfgFlags")

    cg_undo: list[str] = []
    if prev_vbs is not None:
        cg_undo.append(f'Set-ItemProperty -Path "HKLM:\\{dg_key}" -Name EnableVirtualizationBasedSecurity -Value {prev_vbs[0]} -Type DWord')
    else:
        cg_undo.append(f'Remove-ItemProperty -Path "HKLM:\\{dg_key}" -Name EnableVirtualizationBasedSecurity -ErrorAction SilentlyContinue')
    if prev_psf is not None:
        cg_undo.append(f'Set-ItemProperty -Path "HKLM:\\{dg_key}" -Name RequirePlatformSecurityFeatures -Value {prev_psf[0]} -Type DWord')
    else:
        cg_undo.append(f'Remove-ItemProperty -Path "HKLM:\\{dg_key}" -Name RequirePlatformSecurityFeatures -ErrorAction SilentlyContinue')
    if prev_lsa_cfg is not None:
        cg_undo.append(f'Set-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" -Name LsaCfgFlags -Value {prev_lsa_cfg[0]} -Type DWord')
    else:
        cg_undo.append(f'Remove-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" -Name LsaCfgFlags -ErrorAction SilentlyContinue')

    items.append(HardeningItem(
        description="Enable Credential Guard (Virtualization-Based Security)",
        detail=(
            "Credential Guard uses hardware virtualization to isolate LSASS secrets "
            "in a secure enclave that even kernel-level malware cannot access. "
            "Requires UEFI, Secure Boot, and a compatible CPU. If your hardware "
            "does not support it, enabling has no negative effect. Requires reboot."
        ),
        apply_func=apply_credential_guard,
        undo_commands=cg_undo,
    ))

    return items


# ============================================================================
#  Category 6: Network Hardening
# ============================================================================

def gather_network_hardening() -> list[HardeningItem]:
    """Return hardening items for LLMNR, NetBIOS, WPAD, and firewall logging."""
    items: list[HardeningItem] = []

    # --- 6a. Disable LLMNR ---
    llmnr_key = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"

    def apply_disable_llmnr() -> bool:
        ok = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, llmnr_key,
            "EnableMulticast", 0, winreg.REG_DWORD,
        )
        if ok:
            success("LLMNR disabled.")
        return ok

    prev_llmnr = get_registry_value(winreg.HKEY_LOCAL_MACHINE, llmnr_key, "EnableMulticast")
    if prev_llmnr is not None:
        llmnr_undo = f'Set-ItemProperty -Path "HKLM:\\{llmnr_key}" -Name EnableMulticast -Value {prev_llmnr[0]} -Type DWord'
    else:
        llmnr_undo = f'Remove-ItemProperty -Path "HKLM:\\{llmnr_key}" -Name EnableMulticast -ErrorAction SilentlyContinue'

    items.append(HardeningItem(
        description="Disable LLMNR (Link-Local Multicast Name Resolution)",
        detail=(
            "LLMNR is a broadcast name-resolution protocol that is trivially abused "
            "by tools like Responder to capture NTLMv2 hashes on the local network. "
            "Disabling it forces DNS-only resolution, eliminating this common "
            "credential-theft vector."
        ),
        apply_func=apply_disable_llmnr,
        undo_commands=[llmnr_undo],
    ))

    # --- 6b. Disable NetBIOS over TCP/IP ---
    def apply_disable_netbios() -> bool:
        # Disable for all interfaces via registry
        tcpip_key = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, tcpip_key, 0, winreg.KEY_READ) as parent:
                i = 0
                count = 0
                while True:
                    try:
                        iface_name = winreg.EnumKey(parent, i)
                        iface_key = tcpip_key + "\\" + iface_name
                        set_registry_value(
                            winreg.HKEY_LOCAL_MACHINE, iface_key,
                            "NetbiosOptions", 2, winreg.REG_DWORD,
                        )
                        count += 1
                        i += 1
                    except OSError:
                        break
            if count > 0:
                success(f"NetBIOS over TCP/IP disabled on {count} interface(s).")
                return True
            else:
                warn("No network interfaces found for NetBIOS configuration.")
                return False
        except OSError as exc:
            error(f"Failed to enumerate network interfaces: {exc}")
            return False

    items.append(HardeningItem(
        description="Disable NetBIOS over TCP/IP (all interfaces)",
        detail=(
            "NetBIOS name resolution, like LLMNR, is abused by Responder and similar "
            "tools for NTLM relay attacks. It also exposes the machine name and "
            "workgroup to the local network. Disabling it (NetbiosOptions=2) "
            "forces all name resolution through DNS."
        ),
        apply_func=apply_disable_netbios,
        undo_commands=[
            '# Restore NetBIOS to default (0 = use DHCP setting) on all interfaces',
            '$key = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces"',
            'Get-ChildItem $key | ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name NetbiosOptions -Value 0 -Type DWord }',
        ],
    ))

    # --- 6c. Disable WPAD ---
    wpad_hkcu_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad"
    wpad_svc_key = r"SYSTEM\CurrentControlSet\Services\WinHttpAutoProxySvc"

    def apply_disable_wpad() -> bool:
        ok1 = set_registry_value(
            winreg.HKEY_CURRENT_USER, wpad_hkcu_key,
            "WpadOverride", 1, winreg.REG_DWORD,
        )
        ok2 = set_registry_value(
            winreg.HKEY_LOCAL_MACHINE, wpad_svc_key,
            "Start", 4, winreg.REG_DWORD,
        )
        if ok1 and ok2:
            success("WPAD disabled (registry override + service disabled).")
        else:
            error("Partial failure disabling WPAD.")
        return ok1 and ok2

    prev_wpad = get_registry_value(winreg.HKEY_CURRENT_USER, wpad_hkcu_key, "WpadOverride")
    prev_wpad_svc = get_registry_value(winreg.HKEY_LOCAL_MACHINE, wpad_svc_key, "Start")

    wpad_undo: list[str] = []
    if prev_wpad is not None:
        wpad_undo.append(f'Set-ItemProperty -Path "HKCU:\\{wpad_hkcu_key}" -Name WpadOverride -Value {prev_wpad[0]} -Type DWord')
    else:
        wpad_undo.append(f'Remove-ItemProperty -Path "HKCU:\\{wpad_hkcu_key}" -Name WpadOverride -ErrorAction SilentlyContinue')
    if prev_wpad_svc is not None:
        wpad_undo.append(f'Set-ItemProperty -Path "HKLM:\\{wpad_svc_key}" -Name Start -Value {prev_wpad_svc[0]} -Type DWord')
    else:
        wpad_undo.append(f'Set-ItemProperty -Path "HKLM:\\{wpad_svc_key}" -Name Start -Value 3 -Type DWord  # Default: Manual')

    items.append(HardeningItem(
        description="Disable WPAD (Web Proxy Auto-Discovery)",
        detail=(
            "WPAD allows automatic proxy configuration via DNS/DHCP. Attackers on "
            "the local network can serve malicious proxy configs to intercept all "
            "HTTP/HTTPS traffic (man-in-the-middle). Disabling it forces explicit "
            "proxy configuration."
        ),
        apply_func=apply_disable_wpad,
        undo_commands=wpad_undo,
    ))

    # --- 6d. Enable Windows Firewall logging ---
    def apply_firewall_logging() -> bool:
        log_path = r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log"
        cmds = [
            f'netsh advfirewall set allprofiles logging filename "{log_path}"',
            'netsh advfirewall set allprofiles logging maxfilesize 32767',
            'netsh advfirewall set allprofiles logging droppedconnections enable',
            'netsh advfirewall set allprofiles logging allowedconnections enable',
        ]
        all_ok = True
        for cmd in cmds:
            try:
                result = subprocess.run(
                    cmd, shell=True, capture_output=True, text=True, timeout=30,
                )
                if result.returncode != 0:
                    error(f"Firewall logging command failed: {cmd}")
                    error(f"  Output: {(result.stdout + result.stderr).strip()}")
                    all_ok = False
            except Exception as exc:
                error(f"Firewall logging command exception: {exc}")
                all_ok = False
        if all_ok:
            success("Windows Firewall logging enabled (all profiles, dropped + allowed).")
        return all_ok

    items.append(HardeningItem(
        description="Enable Windows Firewall logging (all profiles)",
        detail=(
            "Enables logging of both dropped and allowed connections across all "
            "firewall profiles (Domain, Private, Public) to pfirewall.log with a "
            "32 MB max file size. Essential for detecting C2 beaconing, lateral "
            "movement, and data exfiltration."
        ),
        apply_func=apply_firewall_logging,
        undo_commands=[
            'netsh advfirewall set allprofiles logging droppedconnections disable',
            'netsh advfirewall set allprofiles logging allowedconnections disable',
        ],
    ))

    return items


# ============================================================================
#  Undo script generation
# ============================================================================

def write_undo_script(undo_commands: list[str], output_path: Path) -> None:
    """Write a PowerShell script that reverts all applied changes."""
    lines: list[str] = [
        "# protect_undo.ps1 - Reverts hardening changes applied by ThreatHunter protect.py",
        f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "#",
        "# Run this script as Administrator in PowerShell to undo all changes.",
        "# Review each section before running -- some changes (like RunAsPPL or",
        "# Credential Guard) require a reboot to take full effect.",
        "#",
        "# Usage:  powershell -ExecutionPolicy Bypass -File protect_undo.ps1",
        "",
        '#Requires -RunAsAdministrator',
        "",
        'Write-Host "ThreatHunter protect_undo.ps1 - Reverting hardening changes..." -ForegroundColor Cyan',
        'Write-Host ""',
        "",
    ]

    for i, cmd in enumerate(undo_commands, 1):
        lines.append(f"# --- Undo step {i} ---")
        lines.append("try {")
        # Indent each line of the command
        for cmd_line in cmd.strip().split("\n"):
            lines.append(f"    {cmd_line}")
        lines.append(f'    Write-Host "[OK] Step {i} reverted." -ForegroundColor Green')
        lines.append("} catch {")
        lines.append(f'    Write-Host "[ERR] Step {i} failed: $_" -ForegroundColor Red')
        lines.append("}")
        lines.append("")

    lines.append('Write-Host ""')
    lines.append('Write-Host "Undo complete. Some changes may require a reboot." -ForegroundColor Cyan')
    lines.append('Write-Host "Review the output above for any errors." -ForegroundColor Cyan')

    content = "\n".join(lines) + "\n"
    try:
        output_path.write_text(content, encoding="utf-8-sig")  # BOM for PowerShell
        success(f"Undo script written to: {output_path}")
    except OSError as exc:
        error(f"Failed to write undo script: {exc}")


# ============================================================================
#  Main
# ============================================================================

def main() -> None:
    """Entry point: run the interactive hardening workflow."""
    banner()

    # --- Admin check ---
    if not is_admin():
        error(
            "This script must be run as Administrator.\n"
            "         Right-click your terminal and select 'Run as administrator',\n"
            "         or use: runas /user:Administrator \"python protect.py\""
        )
        sys.exit(1)

    info("Running with administrator privileges.")

    # --- Gather all hardening items by category ---
    categories: list[tuple[str, list[HardeningItem]]] = [
        ("PowerShell Hardening", gather_powershell_hardening()),
        ("Script Host Hardening", gather_script_host_hardening()),
        ("Attack Surface Reduction (ASR) Rules", gather_asr_hardening()),
        ("NTFS / Download Protections", gather_download_protections()),
        ("Registry Hardening", gather_registry_hardening()),
        ("Network Hardening", gather_network_hardening()),
    ]

    total_items = sum(len(items) for _, items in categories)
    info(f"Found {total_items} hardening changes across {len(categories)} categories.\n")

    # --- Interactive loop ---
    applied_count = 0
    skipped_count = 0
    failed_count = 0
    all_undo_commands: list[str] = []

    for cat_name, items in categories:
        if not items:
            continue
        section_header(cat_name)

        for item in items:
            approved = prompt_yn(item.description, item.detail)
            if not approved:
                info("Skipped.")
                skipped_count += 1
                continue

            try:
                ok = item.apply_func()
            except Exception as exc:
                error(f"Exception applying change: {exc}")
                ok = False

            if ok:
                applied_count += 1
                all_undo_commands.extend(item.undo_commands)
            else:
                failed_count += 1

    # --- Summary ---
    print(f"\n{Fore.CYAN}{'=' * 72}")
    print(f"  Hardening Summary")
    print(f"{'=' * 72}{Style.RESET_ALL}")
    print(f"  {Fore.GREEN}Applied: {applied_count}{Style.RESET_ALL}")
    print(f"  {Fore.YELLOW}Skipped: {skipped_count}{Style.RESET_ALL}")
    if failed_count:
        print(f"  {Fore.RED}Failed:  {failed_count}{Style.RESET_ALL}")
    print()

    # --- Write undo script ---
    if all_undo_commands:
        undo_path = SCRIPT_DIR / "protect_undo.ps1"
        write_undo_script(all_undo_commands, undo_path)
        print()
        info(
            f"To revert all changes, run as Administrator:\n"
            f"         powershell -ExecutionPolicy Bypass -File \"{undo_path}\""
        )
    else:
        info("No changes were applied -- no undo script generated.")

    if applied_count > 0:
        warn(
            "Some changes (LSASS RunAsPPL, Credential Guard, PowerShell v2 "
            "disable) require a reboot to take effect."
        )

    print()


if __name__ == "__main__":
    main()
