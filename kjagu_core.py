#!/usr/bin/env python3
"""
KJAGU // Anti-Spyware & Endpoint Threat Hunter v3.1
Defensive Endpoint Security Engine -- Absolute Immortal Inc.
100% Free & Local -- Zero API Keys Required
"""

import os
import sys
import json
import hashlib
import hmac
import base64
import ctypes
import struct
import subprocess
import re
import time
import shutil
import sqlite3
import glob
import traceback
import textwrap
import argparse
import threading
import logging
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass, asdict, field
from typing import List, Dict, Optional, Tuple, Set, Callable, Any, Union
from concurrent.futures import ThreadPoolExecutor, as_completed

# UTF-8 & Windows Console ANSI Initialization
if sys.platform == 'win32':
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass

# Optional Cryptography Fallback
try:
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    Fernet = None
    AESGCM = None
    PBKDF2HMAC = None
    hashes = None
    default_backend = None

# Optional dependencies: --help and quarantine listing must work even
# before `pip install -r requirements.txt` has been run.
try:
    import psutil
except ImportError:
    psutil = None

winreg = win32api = win32con = win32process = win32security = wmi = None
if sys.platform == 'win32':
    try:
        import winreg
        import win32api
        import win32con
        import win32process
        import win32security
    except ImportError:
        winreg = win32api = win32con = win32process = win32security = None
    try:
        import wmi
    except ImportError:
        wmi = None

# Logging Configuration
logging.basicConfig(
    level=logging.WARNING,
    format='[%(asctime)s] [KJAGU] %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger('KJAGU')


# ═══════════════════════════════════════════════════════════════════════════════
# TERMINAL UI & STYLING
# ═══════════════════════════════════════════════════════════════════════════════

class CLIStyle:
    CYAN = "\033[1;36m"
    GREEN = "\033[1;32m"
    YELLOW = "\033[1;33m"
    RED = "\033[1;31m"
    MAGENTA = "\033[1;35m"
    GRAY = "\033[90m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

    @classmethod
    def banner(cls) -> str:
        return f"""{cls.CYAN}╭──────────────────────────────────────────────────────────────────╮
│  {cls.GREEN}●{cls.RESET} {cls.BOLD}KJAGU // Defensive Endpoint Threat Hunter{cls.RESET}                  {cls.CYAN}│
│    {cls.GRAY}Zero API Keys · Local Heuristic Engine · v3.1 · Ready{cls.RESET}       {cls.CYAN}│
╰──────────────────────────────────────────────────────────────────╯{cls.RESET}"""


# ═══════════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class KjaguConfig:
    """Kjagu scanner settings and policy parameters"""
    enable_aggressive_mode: bool = False
    dry_run: bool = True  # report-only until --aggressive is given
    user_context: str = ""
    evidence_limit: int = 60
    consensus_threshold: float = 0.70

    @classmethod
    def load(cls) -> 'KjaguConfig':
        config_path = Path.home() / ".kjagu" / "config.json"
        config = cls()
        if config_path.exists():
            try:
                with open(config_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                for k, v in data.items():
                    if hasattr(config, k):
                        setattr(config, k, v)
            except Exception as e:
                logger.warning(f"[CONFIG] Failed to load config: {e}")
        return config

    def save(self):
        config_path = Path.home() / ".kjagu"
        config_path.mkdir(parents=True, exist_ok=True)
        with open(config_path / "config.json", 'w', encoding='utf-8') as f:
            json.dump(asdict(self), f, indent=2)


# ═══════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Evidence:
    """A single piece of endpoint evidence collected by ReconAgent"""
    evidence_id: str
    category: str
    source: str
    data: Dict[str, Any]
    raw_value: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    hash: str = ""

    def __post_init__(self):
        if not self.hash:
            self.hash = hashlib.sha256(
                json.dumps(self.data, sort_keys=True).encode()
            ).hexdigest()[:16]


@dataclass
class Hypothesis:
    """Threat hypothesis generated by heuristic analysis"""
    hypothesis_id: str
    description: str
    confidence: float
    evidence_refs: List[str]
    mitre_technique: str = ""
    recommended_action: str = "INVESTIGATE"
    rationale: str = ""


@dataclass
class ThreatReport:
    """Final verified threat report"""
    threat_id: str
    threat_type: str
    severity: str
    target_name: str
    target_pid: int
    target_path: str
    description: str
    consensus_score: float
    evidence: List[Evidence]
    hypotheses: List[Hypothesis]
    recommended_action: str
    action_taken: str = "PENDING"


# ═══════════════════════════════════════════════════════════════════════════════
# QUARANTINE VAULT
# ═══════════════════════════════════════════════════════════════════════════════

class KjaguQuarantineVault:
    """Secure quarantine storage with XOR obfuscation and metadata catalog"""

    def __init__(self):
        self.quarantine_dir = Path.home() / ".kjagu" / "quarantine"
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.index_file = self.quarantine_dir / "catalog.json"
        self._index = self._load_index()

    def _load_index(self) -> Dict[str, Dict]:
        if self.index_file.exists():
            try:
                with open(self.index_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except Exception:
                pass
        return {}

    def _save_index(self):
        try:
            with open(self.index_file, 'w', encoding='utf-8') as f:
                json.dump(self._index, f, indent=2)
        except Exception as e:
            logger.error(f"[QUARANTINE] Failed to save catalog: {e}")

    def quarantine_file(self, file_path: Union[str, Path], threat_name: str) -> Optional[str]:
        path = Path(file_path)
        if not path.is_file():
            return None
        try:
            raw = path.read_bytes()
            file_hash = hashlib.sha256(raw).hexdigest()
            # Scramble with 0x5A so binary cannot be executed by mistake or malware
            scrambled = bytes([b ^ 0x5A for b in raw])
            target_file = self.quarantine_dir / f"{file_hash[:16]}.vir"
            target_file.write_bytes(scrambled)

            item_id = file_hash[:8]
            self._index[item_id] = {
                "id": item_id,
                "original_path": str(path.absolute()),
                "quarantine_file": str(target_file),
                "sha256": file_hash,
                "threat_name": threat_name,
                "timestamp": datetime.now().isoformat()
            }
            self._save_index()

            try:
                path.unlink()
            except Exception as e:
                logger.warning(f"[QUARANTINE] Could not unlink original: {e}")

            logger.info(f"[QUARANTINE] Isolated {path.name} -> {target_file.name} (ID: {item_id})")
            return item_id
        except Exception as e:
            logger.error(f"[QUARANTINE] Failed to isolate {file_path}: {e}")
            return None

    def restore_file(self, item_id: str) -> bool:
        item = self._index.get(item_id)
        if not item:
            for k, v in self._index.items():
                if v.get("sha256", "").startswith(item_id):
                    item = v
                    item_id = k
                    break
        if not item:
            return False

        q_file = Path(item["quarantine_file"])
        orig_path = Path(item["original_path"])
        if not q_file.exists():
            return False

        try:
            scrambled = q_file.read_bytes()
            raw = bytes([b ^ 0x5A for b in scrambled])
            orig_path.parent.mkdir(parents=True, exist_ok=True)
            orig_path.write_bytes(raw)
            q_file.unlink()
            del self._index[item_id]
            self._save_index()
            return True
        except Exception as e:
            logger.error(f"[QUARANTINE] Restore failed: {e}")
            return False

    def list_items(self) -> List[Dict]:
        return list(self._index.values())


# ═══════════════════════════════════════════════════════════════════════════════
# COOKIE PROTECTION VAULT
# ═══════════════════════════════════════════════════════════════════════════════

class KjaguCryptoVault:
    """Hardware-bound browser session encryption vault"""

    def __init__(self, master_password: Optional[str] = None):
        self.enabled = HAS_CRYPTO
        self.vault_dir = Path.home() / ".kjagu_vault"
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.vault_dir / "vault.key"
        self.meta_file = self.vault_dir / "vault.meta"
        if not HAS_CRYPTO:
            self._key = None
            return
        self.hw_fingerprint = self._get_hw_fingerprint()
        self.master_password = master_password or self._derive_password()
        self._key = self._load_or_generate_key()

    def _get_hw_fingerprint(self) -> bytes:
        components = []
        if sys.platform == 'win32' and wmi:
            try:
                c = wmi.WMI()
                for processor in c.Win32_Processor():
                    components.append(processor.ProcessorId.strip())
                for bios in c.Win32_BIOS():
                    components.append(bios.SerialNumber.strip())
            except Exception:
                pass
        components.append(str(Path.home().absolute()))
        try:
            components.append(os.getlogin())
        except OSError:
            components.append(os.environ.get("USERNAME") or os.environ.get("USER") or "user")
        return hashlib.sha256("|".join(components).encode()).digest()[:16]

    def _derive_password(self) -> str:
        # Must be reproducible on the same machine/user, otherwise a vault
        # created in one run can never be unlocked in the next. (The old
        # code generated a random password, discarded it, and then tried
        # an empty password on restart.) This is obfuscation-grade
        # hardware binding, not a substitute for a user passphrase.
        return hashlib.sha256(b"kjagu-vault:" + self.hw_fingerprint).hexdigest()

    def _load_or_generate_key(self) -> bytes:
        if not HAS_CRYPTO:
            return b""
        if self.key_file.exists():
            with open(self.key_file, 'rb') as f:
                encrypted_key = f.read()
            salt = self.hw_fingerprint
            kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                             iterations=600000, backend=default_backend())
            key = base64.urlsafe_b64encode(kdf.derive(self.master_password.encode()))
            fernet = Fernet(key)
            return fernet.decrypt(encrypted_key)

        key = AESGCM.generate_key(bit_length=256)
        salt = self.hw_fingerprint
        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                         iterations=600000, backend=default_backend())
        key_wrap = base64.urlsafe_b64encode(kdf.derive(self.master_password.encode()))
        fernet = Fernet(key_wrap)
        with open(self.key_file, 'wb') as f:
            f.write(fernet.encrypt(key))
        meta = {
            "created": datetime.now().isoformat(),
            "algorithm": "AES-256-GCM",
            "kdf": "PBKDF2-SHA256-600k",
            "hardware_bound": True,
            "version": "3.1"
        }
        with open(self.meta_file, 'w', encoding='utf-8') as f:
            json.dump(meta, f, indent=2)
        return key

    def encrypt_cookies(self, browser_name: str, cookie_path: Path) -> Optional[Path]:
        if not self.enabled or not self._key or not cookie_path.exists():
            return None
        try:
            with open(cookie_path, 'rb') as f:
                plaintext = f.read()
        except PermissionError:
            logger.warning(f"[VAULT] Cannot read {cookie_path} -- browser running?")
            return None

        nonce = os.urandom(12)
        aesgcm = AESGCM(self._key)
        associated_data = browser_name.encode() + self.hw_fingerprint
        ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
        h = hmac.new(self._key, nonce + ciphertext + associated_data, hashlib.sha256)
        vault_data = nonce + ciphertext + h.digest()

        vault_path = self.vault_dir / f"{browser_name}_cookies.kvault"
        with open(vault_path, 'wb') as f:
            f.write(vault_data)
        self._secure_delete(cookie_path)
        logger.info(f"[VAULT] {browser_name} cookies secured -> {vault_path}")
        return vault_path

    def encrypt_all_cookies(self) -> Dict[str, Path]:
        if not self.enabled:
            return {}
        browsers = {
            "chrome": Path.home() / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default" / "Cookies",
            "edge": Path.home() / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data" / "Default" / "Cookies",
            "brave": Path.home() / "AppData" / "Local" / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cookies",
        }
        results = {}
        for name, path in browsers.items():
            result = self.encrypt_cookies(name, path)
            if result:
                results[name] = result

        ff_path = Path.home() / "AppData" / "Roaming" / "Mozilla" / "Firefox" / "Profiles"
        if ff_path.exists():
            for profile in ff_path.glob("*.default*"):
                cookie_db = profile / "cookies.sqlite"
                if cookie_db.exists():
                    result = self.encrypt_cookies(f"firefox_{profile.name}", cookie_db)
                    if result:
                        results[f"firefox_{profile.name}"] = result
        return results

    def _secure_delete(self, path: Path, passes: int = 3):
        if not path.exists():
            return
        try:
            size = path.stat().st_size
            with open(path, 'r+b') as f:
                for _ in range(passes):
                    f.seek(0)
                    remaining = size
                    while remaining > 0:
                        chunk = min(remaining, 1024 * 1024)
                        f.write(os.urandom(chunk))
                        remaining -= chunk
                    f.flush()
                    os.fsync(f.fileno())
            temp_name = path.parent / os.urandom(16).hex()
            path.rename(temp_name)
            temp_name.unlink()
        except Exception:
            try:
                path.unlink()
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════════════
# RECON AGENT
# ═══════════════════════════════════════════════════════════════════════════════

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.c_ulong),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.c_ulong),
        ("Protect", ctypes.c_ulong),
        ("Type", ctypes.c_ulong),
    ]


class ReconAgent:
    """Collects raw system telemetry: processes, memory allocations, persistence, and DLLs"""

    def __init__(self):
        self.evidence: List[Evidence] = []
        self._lock = threading.Lock()

    def collect_all(self, quick: bool = False) -> List[Evidence]:
        self.evidence = []
        if psutil is None:
            raise RuntimeError('psutil is required for scanning: pip install -r requirements.txt')
        collectors = [
            ("processes", self._collect_processes),
            ("network", self._collect_network),
            ("memory_regions", self._collect_memory_regions),
        ]
        if not quick:
            collectors.extend([
                ("registry_persistence", self._collect_registry),
                ("browser_extensions", self._collect_browser_extensions),
                ("startup_items", self._collect_startup_items),
                ("services", self._collect_services),
                ("loaded_dlls", self._collect_loaded_dlls),
            ])

        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = {executor.submit(fn): name for name, fn in collectors}
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    logger.debug(f"[RECON] Collector error: {e}")

        return self.evidence

    def _add_evidence(self, category: str, source: str, data: Dict, raw: str = ""):
        with self._lock:
            ev = Evidence(
                evidence_id=f"{category}_{len(self.evidence):04d}",
                category=category,
                source=source,
                data=data,
                raw_value=raw
            )
            self.evidence.append(ev)

    def _collect_processes(self):
        for proc in psutil.process_iter(['pid', 'name', 'exe', 'cmdline', 'ppid', 'cpu_percent', 'memory_percent']):
            try:
                info = proc.info
                pid = info['pid']
                if pid < 10:
                    continue

                parent_name = ""
                try:
                    parent = proc.parent()
                    if parent:
                        parent_name = parent.name()
                except Exception:
                    pass

                cmdline = " ".join(info['cmdline'] or [])
                self._add_evidence("processes", "psutil", {
                    "pid": pid,
                    "name": info['name'],
                    "exe": info['exe'] or "",
                    "cmdline": cmdline[:400],
                    "ppid": info['ppid'],
                    "parent_name": parent_name,
                    "cpu_percent": info.get('cpu_percent', 0.0),
                    "memory_percent": info.get('memory_percent', 0.0)
                }, raw=cmdline)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _collect_network(self):
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED' and conn.raddr:
                    proc_name = "unknown"
                    try:
                        proc = psutil.Process(conn.pid)
                        proc_name = proc.name()
                    except Exception:
                        pass

                    self._add_evidence("network", "psutil", {
                        "pid": conn.pid,
                        "process_name": proc_name,
                        "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "",
                        "remote_addr": f"{conn.raddr.ip}:{conn.raddr.port}",
                        "status": conn.status,
                    })
        except Exception:
            pass

    def _collect_memory_regions(self):
        if sys.platform != 'win32' or win32api is None or win32con is None:
            return

        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pid = proc.info['pid']
                name = proc.info['name']
                if pid < 100:
                    continue

                try:
                    handle = win32api.OpenProcess(
                        win32con.PROCESS_QUERY_INFORMATION | win32con.PROCESS_VM_READ,
                        False, pid
                    )
                    rwx_count = 0
                    address = 0
                    while True:
                        mbi = MEMORY_BASIC_INFORMATION()
                        result = ctypes.windll.kernel32.VirtualQueryEx(
                            handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi)
                        )
                        if result == 0:
                            break

                        if (mbi.State == win32con.MEM_COMMIT and
                                mbi.Protect == win32con.PAGE_EXECUTE_READWRITE):
                            rwx_count += 1

                        next_address = (mbi.BaseAddress or 0) + mbi.RegionSize
                        if next_address <= address:
                            break
                        address = next_address

                    win32api.CloseHandle(handle)

                    if rwx_count > 0:
                        self._add_evidence("memory_regions", "win32api", {
                            "pid": pid,
                            "process_name": name,
                            "rwx_region_count": rwx_count,
                            "note": "Process contains unbacked RWX memory allocations"
                        })
                except Exception:
                    pass
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

    def _collect_registry(self):
        if sys.platform != 'win32' or winreg is None:
            return
        keys = [
            (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
            (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        ]
        for hkey, path in keys:
            try:
                with winreg.OpenKey(hkey, path, 0, winreg.KEY_READ) as key:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(key, i)
                            i += 1
                            self._add_evidence("registry_persistence", "winreg", {
                                "hive": "HKCU" if hkey == winreg.HKEY_CURRENT_USER else "HKLM",
                                "path": path,
                                "entry_name": name,
                                "value": str(value)[:300],
                            })
                        except OSError:
                            break
            except Exception:
                pass

    def _collect_browser_extensions(self):
        ext_paths = []
        if sys.platform == 'win32':
            ext_paths = [
                Path.home() / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default" / "Extensions",
                Path.home() / "AppData" / "Local" / "Microsoft" / "Edge" / "User Data" / "Default" / "Extensions",
            ]
        for ext_dir in ext_paths:
            if not ext_dir.exists():
                continue
            for ext_id in ext_dir.iterdir():
                if not ext_id.is_dir():
                    continue
                for version_dir in ext_id.iterdir():
                    manifest = version_dir / "manifest.json"
                    if manifest.exists():
                        try:
                            with open(manifest, 'r', encoding='utf-8') as f:
                                data = json.load(f)
                            self._add_evidence("browser_extensions", "filesystem", {
                                "browser": "chrome" if "Chrome" in str(ext_dir) else "edge",
                                "extension_id": ext_id.name,
                                "name": data.get("name", "unknown"),
                                "permissions": data.get("permissions", []),
                                "host_permissions": data.get("host_permissions", [])
                            })
                        except Exception:
                            pass

    def _collect_startup_items(self):
        if sys.platform == 'win32':
            startup_paths = [
                Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
                Path("C:/ProgramData/Microsoft/Windows/Start Menu/Programs/StartUp"),
            ]
            for path in startup_paths:
                if path.exists():
                    for item in path.iterdir():
                        self._add_evidence("startup_items", "filesystem", {
                            "path": str(item),
                            "name": item.name,
                            "type": "file" if item.is_file() else "dir"
                        })

    def _collect_services(self):
        if sys.platform == 'win32':
            try:
                result = subprocess.run(['sc', 'query', 'type=', 'service', 'state=', 'all'],
                                        capture_output=True, text=True, timeout=20)
                for line in result.stdout.splitlines():
                    if 'SERVICE_NAME:' in line:
                        name = line.split(':')[1].strip()
                        self._add_evidence("services", "sc", {"service_name": name})
            except Exception:
                pass

    def _collect_loaded_dlls(self):
        browser_names = ['chrome.exe', 'firefox.exe', 'msedge.exe', 'brave.exe']
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                if (proc.info['name'] or '').lower() not in browser_names:
                    continue
                for dll in proc.memory_maps():
                    dll_path = dll.path.lower()
                    if any(x in dll_path for x in ['\\windows\\', '\\program files\\']):
                        continue
                    if dll_path.endswith('.dll') or dll_path.endswith('.exe'):
                        self._add_evidence("loaded_dlls", "psutil", {
                            "pid": proc.info['pid'],
                            "process_name": proc.info['name'],
                            "dll_path": dll.path,
                        })
            except Exception:
                pass


# ═══════════════════════════════════════════════════════════════════════════════
# ANALYZER AGENT -- DEEP LOCAL HEURISTICS
# ═══════════════════════════════════════════════════════════════════════════════

class AnalyzerAgent:
    """Local behavioral threat correlation without cloud dependencies"""

    def __init__(self, config: KjaguConfig):
        self.config = config

    def analyze_evidence_batch(self, evidence_batch: List[Evidence]) -> List[Hypothesis]:
        if not evidence_batch:
            return []
        hyps: List[Hypothesis] = []
        system_proc_names = {'svchost.exe', 'csrss.exe', 'lsass.exe', 'winlogon.exe', 'services.exe', 'smss.exe'}

        for i, ev in enumerate(evidence_batch):
            data = ev.data
            cat = ev.category

            if cat == "processes":
                name = str(data.get("name", "")).lower()
                exe = str(data.get("exe", "")).lower()
                cmdline = str(data.get("cmdline", "")).lower()
                pid = data.get("pid", 0)

                # 1. Masquerading System Process
                if name in system_proc_names:
                    if exe and not (r"\windows\system32" in exe or r"\windows\syswow64" in exe):
                        hyps.append(Hypothesis(
                            hypothesis_id=f"hyp_masq_{pid}_{i}",
                            description=f"Process Masquerading: Core binary '{name}' running outside System32: {exe}",
                            confidence=0.98,
                            evidence_refs=[ev.evidence_id],
                            mitre_technique="T1036.005",
                            recommended_action="TERMINATE",
                            rationale="Critical system binary executing from an untrusted user path is a confirmed trojan indicator."
                        ))

                # 2. Suspicious Staging Directories
                suspicious_dirs = [r"\appdata\local\temp", r"\windows\temp", r"\users\public"]
                if any(s in exe for s in suspicious_dirs):
                    if not any(good in exe for good in ["code.exe", "node.exe", "installer", "update"]):
                        hyps.append(Hypothesis(
                            hypothesis_id=f"hyp_staged_{pid}_{i}",
                            description=f"Suspicious Staging Path: Executable running from temp or public directory: {exe}",
                            confidence=0.82,
                            evidence_refs=[ev.evidence_id],
                            mitre_technique="T1204.002",
                            recommended_action="QUARANTINE",
                            rationale="Infostealers and dropper stubs frequently run directly from user temporary directories."
                        ))

                # 3. Hostile Commandline Signatures
                hostile_patterns = [
                    (r"-w\s+hidden", "Hidden PowerShell execution", "T1059.001"),
                    (r"-enc\s+[a-za-z0-9+/=]{20,}", "Base64 obfuscated command execution", "T1059.001"),
                    (r"vssadmin\s+delete\s+shadows", "Shadow volume deletion (Ransomware)", "T1490"),
                    (r"certutil.*-urlcache", "Certutil in-memory binary staging", "T1105"),
                    (r"iex\s*\(new-object", "In-memory web cradle download", "T1059.001"),
                ]
                for pattern, desc, mitre in hostile_patterns:
                    if re.search(pattern, cmdline, re.IGNORECASE):
                        hyps.append(Hypothesis(
                            hypothesis_id=f"hyp_cmd_{pid}_{i}",
                            description=f"Hostile Command Signature: {desc} in process {name}",
                            confidence=0.92,
                            evidence_refs=[ev.evidence_id],
                            mitre_technique=mitre,
                            recommended_action="TERMINATE",
                            rationale=f"Command matches offensive pattern: {pattern}"
                        ))
                        break

            elif cat == "memory_regions":
                rwx = data.get("rwx_region_count", 0)
                name = data.get("process_name", "unknown")
                pid = data.get("pid", 0)
                if rwx > 0:
                    conf = min(0.70 + (rwx * 0.08), 0.96)
                    action = "TERMINATE" if rwx >= 3 else "QUARANTINE"
                    hyps.append(Hypothesis(
                        hypothesis_id=f"hyp_rwx_{pid}_{i}",
                        description=f"Memory Injection: {name} contains {rwx} PAGE_EXECUTE_READWRITE regions",
                        confidence=conf,
                        evidence_refs=[ev.evidence_id],
                        mitre_technique="T1055",
                        recommended_action=action,
                        rationale="RWX memory allocations indicate shellcode staging or unbacked memory beacons."
                    ))

            elif cat == "registry_persistence":
                val = str(data.get("value", "")).lower()
                entry = data.get("entry_name", "")
                if any(x in val for x in [r"\appdata\local\temp", r"\users\public", ".vbs", ".ps1", ".bat"]):
                    hyps.append(Hypothesis(
                        hypothesis_id=f"hyp_reg_{i}",
                        description=f"Suspicious Autostart: '{entry}' points to script or temp path: {val[:120]}",
                        confidence=0.86,
                        evidence_refs=[ev.evidence_id],
                        mitre_technique="T1547.001",
                        recommended_action="INVESTIGATE",
                        rationale="Autostart persistence in user temporary directories is heavily leveraged by infostealers."
                    ))

            elif cat == "loaded_dlls":
                dll = str(data.get("dll_path", "")).lower()
                pname = data.get("process_name", "")
                pid = data.get("pid", 0)
                if any(s in dll for s in [r"\appdata\local\temp", r"\users\public"]):
                    hyps.append(Hypothesis(
                        hypothesis_id=f"hyp_dll_{pid}_{i}",
                        description=f"Untrusted DLL Injection: {pname} loaded DLL from staging path: {dll}",
                        confidence=0.84,
                        evidence_refs=[ev.evidence_id],
                        mitre_technique="T1055.001",
                        recommended_action="QUARANTINE",
                        rationale="Non-system DLLs injected into browsers indicate credential hooking or API interception."
                    ))

            elif cat == "browser_extensions":
                perms = set(data.get("permissions", []))
                name = data.get("name", "Unknown Extension")
                high_risk = {'cookies', 'webRequest', 'webRequestBlocking'}
                if len(perms.intersection(high_risk)) >= 2:
                    hyps.append(Hypothesis(
                        hypothesis_id=f"hyp_ext_{i}",
                        description=f"High-Risk Extension '{name}': Possesses cookie theft and web traffic interception rights",
                        confidence=0.76,
                        evidence_refs=[ev.evidence_id],
                        mitre_technique="T1176",
                        recommended_action="INVESTIGATE",
                        rationale="Extension possesses full permissions to harvest browser session credentials."
                    ))

        return hyps


# ═══════════════════════════════════════════════════════════════════════════════
# VERIFIER AGENT
# ═══════════════════════════════════════════════════════════════════════════════

class VerifierAgent:
    """Filters benign processes and validates heuristic consensus"""

    KNOWN_GOOD = [
        r"nvidia.*overlay", r"discord.*overlay", r"steam.*overlay", r"epicgames",
        r"vscode", r"cursor", r"python.*python\.exe", r"node.*node\.exe", r"docker",
        r"wsl", r"spotify", r"obs.*obs", r"1password", r"bitwarden", r"chrome.*chrome\.exe"
    ]

    def __init__(self, config: KjaguConfig):
        self.config = config

    def verify_hypothesis(self, hypothesis: Hypothesis, evidence_map: Dict[str, Evidence]) -> Tuple[bool, float, str]:
        related = [evidence_map[eid] for eid in hypothesis.evidence_refs if eid in evidence_map]

        for ev in related:
            path = str(ev.data.get("exe", "")) + str(ev.data.get("dll_path", "")) + str(ev.data.get("path", ""))
            name = str(ev.data.get("name", "")) + str(ev.data.get("process_name", ""))
            for pattern in self.KNOWN_GOOD:
                if re.search(pattern, path, re.IGNORECASE) or re.search(pattern, name, re.IGNORECASE):
                    hypothesis.confidence *= 0.35
                    if hypothesis.confidence < 0.40:
                        return False, hypothesis.confidence, f"Whitelisted software matching pattern: {pattern}"

        score = self._compute_heuristic_score(related)
        consensus = max(hypothesis.confidence, score)

        if consensus < self.config.consensus_threshold:
            return False, consensus, f"Confidence {consensus:.2f} below threshold {self.config.consensus_threshold}"

        return True, consensus, "Verified by local heuristic rules"

    def _compute_heuristic_score(self, evidence_list: List[Evidence]) -> float:
        score = 0.0
        system_proc_names = {'svchost.exe', 'csrss.exe', 'lsass.exe', 'winlogon.exe', 'services.exe', 'smss.exe'}

        for ev in evidence_list:
            data = ev.data
            cat = ev.category

            if data.get("rwx_region_count", 0) > 0:
                score += 0.45 * min(data["rwx_region_count"] / 3, 1.0)

            if cat == "processes":
                name = str(data.get("name", "")).lower()
                exe = str(data.get("exe", "")).lower()
                cmd = str(data.get("cmdline", "")).lower()
                if name in system_proc_names and exe and not (r"\\windows\\system32" in exe or r"\\windows\\syswow64" in exe):
                    score += 0.85
                if any(s in exe for s in [r"\\appdata\\local\\temp", r"\\windows\\temp", r"\\users\\public"]):
                    score += 0.45
                if any(h in cmd for h in ["-w hidden", "-enc", "vssadmin", "downloadstring", "certutil"]):
                    score += 0.55

            if cat == "loaded_dlls":
                dll = str(data.get("dll_path", "")).lower()
                if any(s in dll for s in [r"\\temp", r"\\users\\public"]):
                    score += 0.4

            if cat == "registry_persistence":
                val = str(data.get("value", "")).lower()
                if any(s in val for s in [r"\\temp", r"\\users\\public", ".vbs", ".ps1"]):
                    score += 0.4

        return min(score, 1.0)


# ═══════════════════════════════════════════════════════════════════════════════
# VERDICT AGENT
# ═══════════════════════════════════════════════════════════════════════════════

class VerdictAgent:
    """Synthesizes verified hypotheses into actionable incident reports"""

    def __init__(self, config: KjaguConfig):
        self.config = config

    def render_verdicts(self, hypotheses: List[Hypothesis],
                        evidence_pool: List[Evidence],
                        evidence_map: Dict[str, Evidence]) -> List[ThreatReport]:
        reports: List[ThreatReport] = []
        verifier = VerifierAgent(self.config)

        by_target: Dict[Tuple[str, int], List[Hypothesis]] = {}
        for hyp in hypotheses:
            target_name = "unknown"
            target_pid = 0
            target_path = ""
            for ev_id in hyp.evidence_refs:
                if ev_id in evidence_map:
                    ev = evidence_map[ev_id]
                    target_name = ev.data.get("process_name", ev.data.get("name", "unknown"))
                    target_pid = ev.data.get("pid", 0)
                    target_path = ev.data.get("exe", ev.data.get("path", ""))
                    break
            key = (target_name, target_pid)
            by_target.setdefault(key, []).append(hyp)

        for (name, pid), hyps in by_target.items():
            valid_hyps = []
            for hyp in hyps:
                is_valid, consensus, _ = verifier.verify_hypothesis(hyp, evidence_map)
                if is_valid:
                    hyp.confidence = consensus
                    valid_hyps.append(hyp)

            if not valid_hyps:
                continue

            max_conf = max(h.confidence for h in valid_hyps)
            severity = "CRITICAL" if max_conf >= 0.90 else "HIGH" if max_conf >= 0.75 else "MEDIUM"

            all_ev_ids = set()
            for h in valid_hyps:
                all_ev_ids.update(h.evidence_refs)
            all_evidence = [evidence_map[eid] for eid in all_ev_ids if eid in evidence_map]

            actions = [h.recommended_action for h in valid_hyps]
            action = "TERMINATE" if "TERMINATE" in actions else "QUARANTINE" if "QUARANTINE" in actions else "INVESTIGATE"
            descriptions = [f"- {h.description} (conf: {h.confidence:.0%})" for h in valid_hyps]

            report = ThreatReport(
                threat_id=f"THREAT_{int(time.time())}_{pid}",
                threat_type="SPYWARE_INDICATOR",
                severity=severity,
                target_name=name,
                target_pid=pid,
                target_path=target_path,
                description="\n".join(descriptions),
                consensus_score=max_conf,
                evidence=all_evidence,
                hypotheses=valid_hyps,
                recommended_action=action
            )
            reports.append(report)

        reports.sort(key=lambda r: r.consensus_score, reverse=True)
        return reports


# ═══════════════════════════════════════════════════════════════════════════════
# ACTOR AGENT
# ═══════════════════════════════════════════════════════════════════════════════

class ActorAgent:
    """Executes containment: process termination, binary quarantine, cookie protection"""

    def __init__(self, config: KjaguConfig):
        self.config = config
        self.quarantine_vault = KjaguQuarantineVault()

    def execute(self, reports: List[ThreatReport], vault: Optional[KjaguCryptoVault]) -> Dict:
        results = {
            "terminated": [],
            "quarantined": [],
            "investigated": [],
            "failed": []
        }

        for report in reports:
            if self.config.dry_run and not self.config.enable_aggressive_mode:
                # Safe default: report only. Never terminate, suspend, or
                # quarantine without an explicit --aggressive opt-in.
                report.action_taken = "PENDING_APPROVAL"
                results["investigated"].append(report.target_name)
                continue
            if report.recommended_action == "TERMINATE":
                if self.config.enable_aggressive_mode:
                    success = self._terminate_process(report.target_pid, report.target_name)
                    if report.target_path and os.path.isfile(report.target_path):
                        self.quarantine_vault.quarantine_file(report.target_path, report.target_name)
                    if success:
                        report.action_taken = "TERMINATED"
                        results["terminated"].append(report.target_name)
                    else:
                        results["failed"].append(f"{report.target_name} (PID {report.target_pid})")
                else:
                    report.action_taken = "PENDING_APPROVAL"
                    results["investigated"].append(report.target_name)

            elif report.recommended_action == "QUARANTINE":
                success = False
                if report.target_path and os.path.isfile(report.target_path):
                    qid = self.quarantine_vault.quarantine_file(report.target_path, report.target_name)
                    if qid:
                        success = True
                if report.target_pid > 0:
                    psucc = self._quarantine_process(report.target_pid, report.target_name)
                    success = success or psucc

                if success:
                    report.action_taken = "QUARANTINED"
                    results["quarantined"].append(report.target_name)
                else:
                    results["failed"].append(report.target_name)

        return results

    def _terminate_process(self, pid: int, name: str) -> bool:
        if pid <= 0 or psutil is None:
            return False
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except psutil.TimeoutExpired:
                proc.kill()
            return True
        except Exception:
            return False

    def _quarantine_process(self, pid: int, name: str) -> bool:
        if psutil is None:
            return False
        try:
            proc = psutil.Process(pid)
            proc.suspend()
            return True
        except Exception:
            return False


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN ENGINE CONTROLLER
# ═══════════════════════════════════════════════════════════════════════════════

class KjaguMain:
    """Endpoint orchestrator coordinating recon, analysis, verification, and action"""

    def __init__(self, config: Optional[KjaguConfig] = None):
        self.config = config or KjaguConfig.load()
        self.vault = None  # created lazily only for explicit /vault use
        self.quarantine = KjaguQuarantineVault()

        self.recon = ReconAgent()
        self.analyzer = AnalyzerAgent(self.config)
        self.verdict = VerdictAgent(self.config)
        self.actor = ActorAgent(self.config)

        self.evidence: List[Evidence] = []
        self.hypotheses: List[Hypothesis] = []
        self.reports: List[ThreatReport] = []

    def run(self, quick: bool = False, custom_json: Optional[str] = None) -> Dict:
        start_time = time.time()
        print(CLIStyle.banner())
        print(f"  {CLIStyle.GRAY}Engine: Standalone Heuristics · Mitigation: {'Aggressive' if self.config.enable_aggressive_mode else 'Safe Confirmation'}{CLIStyle.RESET}\n")

        # Phase 1: Recon
        print(f"  {CLIStyle.CYAN}●{CLIStyle.RESET} Auditing system telemetry ({'Quick' if quick else 'Deep Recon'})...")
        self.evidence = self.recon.collect_all(quick=quick)

        # Phase 2: Analysis
        print(f"  {CLIStyle.CYAN}●{CLIStyle.RESET} Correlating threats across {len(self.evidence)} evidence vectors...")
        self.hypotheses = self.analyzer.analyze_evidence_batch(self.evidence)

        # Phase 3: Verdict
        print(f"  {CLIStyle.CYAN}●{CLIStyle.RESET} Filtering false positives & cross-validating heuristics...")
        evidence_map = {e.evidence_id: e for e in self.evidence}
        self.reports = self.verdict.render_verdicts(self.hypotheses, self.evidence, evidence_map)

        # Phase 4: Action
        print(f"  {CLIStyle.CYAN}●{CLIStyle.RESET} Executing mitigation & isolation policies...")
        action_results = self.actor.execute(self.reports, self.vault)

        duration = time.time() - start_time
        print(f"  {CLIStyle.GREEN}✔{CLIStyle.RESET} Threat audit finished in {duration:.2f}s\n")

        # Telemetry Display
        if self.reports:
            print(f"{CLIStyle.RED}┌── THREATS DETECTED ({len(self.reports)}) ─────────────────────────────────────┐{CLIStyle.RESET}")
            for r in self.reports:
                sev_color = CLIStyle.RED if r.severity in ["CRITICAL", "HIGH"] else CLIStyle.YELLOW
                mitres = list({h.mitre_technique for h in r.hypotheses if h.mitre_technique})
                mitre_str = ", ".join(mitres) if mitres else "T1055"
                print(f"{sev_color}│{CLIStyle.RESET} Target    : {CLIStyle.BOLD}{r.target_name}{CLIStyle.RESET} (PID: {r.target_pid})")
                print(f"{sev_color}│{CLIStyle.RESET} Severity  : {sev_color}{r.severity}{CLIStyle.RESET} [Confidence: {r.consensus_score:.0%}]")
                if r.target_path:
                    print(f"{sev_color}│{CLIStyle.RESET} Path      : {CLIStyle.GRAY}{r.target_path}{CLIStyle.RESET}")
                print(f"{sev_color}│{CLIStyle.RESET} MITRE     : {mitre_str}")
                desc_first = r.description.splitlines()[0] if r.description else "Suspicious heuristic behavior"
                print(f"{sev_color}│{CLIStyle.RESET} Details   : {desc_first}")
                print(f"{sev_color}│{CLIStyle.RESET} Action    : {CLIStyle.BOLD}{r.action_taken}{CLIStyle.RESET}")
                print(f"{sev_color}├──────────────────────────────────────────────────────────────────┤{CLIStyle.RESET}")
            print(f"{CLIStyle.RED}└──────────────────────────────────────────────────────────────────┘{CLIStyle.RESET}\n")
        else:
            print(f"{CLIStyle.GREEN}✔ System Clean{CLIStyle.RESET}")
            print(f"  {CLIStyle.GRAY}No active infostealers, memory injections, or persistence hooks detected.{CLIStyle.RESET}")
            print(f"  {CLIStyle.GRAY}Audited {len(self.evidence)} evidence points across 7 vectors in {duration:.2f}s.{CLIStyle.RESET}\n")

        report_path = self._save_report(custom_json)
        print(f"  {CLIStyle.GRAY}Incident report exported -> {report_path}{CLIStyle.RESET}")

        return {
            "evidence_count": len(self.evidence),
            "threats": len(self.reports),
            "actions": action_results,
            "report_path": report_path
        }

    def _save_report(self, custom_path: Optional[str] = None) -> str:
        report = {
            "scanner": "KJAGU v3.1",
            "timestamp": datetime.now().isoformat(),
            "mode": "standalone_heuristic",
            "evidence_count": len(self.evidence),
            "threats": [{
                "id": r.threat_id,
                "type": r.threat_type,
                "severity": r.severity,
                "target": r.target_name,
                "pid": r.target_pid,
                "path": r.target_path,
                "consensus": r.consensus_score,
                "action": r.action_taken,
                "description": r.description,
                "mitre": list({h.mitre_technique for h in r.hypotheses if h.mitre_technique}),
            } for r in self.reports],
        }
        path = Path(custom_path) if custom_path else (Path.home() / "kjagu_report.json")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, 'w', encoding='utf-8') as f:
                json.dump(report, f, indent=2)
        except Exception as e:
            logger.error(f"[REPORT] Failed to save report: {e}")
        return str(path)


# ═══════════════════════════════════════════════════════════════════════════════
# CLAUDE-STYLE INTERACTIVE CLI SHELL
# ═══════════════════════════════════════════════════════════════════════════════

def interactive_cli(config: KjaguConfig):
    """Modern Claude / AI CLI interactive terminal shell"""
    print(CLIStyle.banner())
    print(f"""
  {CLIStyle.BOLD}Available Commands:{CLIStyle.RESET}
    {CLIStyle.CYAN}/scan{CLIStyle.RESET}       Execute deep endpoint scan across all vectors
    {CLIStyle.CYAN}/quick{CLIStyle.RESET}      Fast scan (processes, active connections & RWX memory)
    {CLIStyle.CYAN}/vault{CLIStyle.RESET}      Encrypt browser cookie stores against infostealers
    {CLIStyle.CYAN}/quarantine{CLIStyle.RESET} View isolated artifacts & safe restore
    {CLIStyle.CYAN}/status{CLIStyle.RESET}     System telemetry & policy summary
    {CLIStyle.CYAN}/help{CLIStyle.RESET}       Display command assistance
    {CLIStyle.CYAN}/exit{CLIStyle.RESET}       Quit Kjagu
""")

    kjagu = KjaguMain(config)

    while True:
        try:
            cmd = input(f"{CLIStyle.BOLD}kjagu{CLIStyle.RESET} {CLIStyle.CYAN}❯{CLIStyle.RESET} ").strip().lower()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{CLIStyle.GRAY}Exiting Kjagu. Stay secure.{CLIStyle.RESET}")
            break

        if not cmd:
            continue

        if cmd in ["/scan", "scan", "deep", "/deep"]:
            kjagu.run(quick=False)
            print()
        elif cmd in ["/quick", "quick"]:
            kjagu.run(quick=True)
            print()
        elif cmd in ["/vault", "vault"]:
            if not HAS_CRYPTO:
                print(f"  {CLIStyle.YELLOW}[!] Cryptography library required. Run: pip install cryptography{CLIStyle.RESET}\n")
            else:
                vault = KjaguCryptoVault()
                print(f"  {CLIStyle.CYAN}●{CLIStyle.RESET} Securing browser cookies across Chrome, Edge, Brave, Firefox...")
                res = vault.encrypt_all_cookies()
                print(f"  {CLIStyle.GREEN}✔{CLIStyle.RESET} Encrypted {len(res)} cookie databases with AES-256-GCM.\n")
        elif cmd in ["/quarantine", "quarantine"]:
            qv = KjaguQuarantineVault()
            items = qv.list_items()
            print(f"\n  {CLIStyle.BOLD}Quarantine Vault ({len(items)} artifacts):{CLIStyle.RESET}")
            if not items:
                print(f"    {CLIStyle.GRAY}(Quarantine is empty){CLIStyle.RESET}\n")
            else:
                for item in items:
                    print(f"    ID: {CLIStyle.CYAN}{item['id']}{CLIStyle.RESET} | Threat: {CLIStyle.RED}{item['threat_name']}{CLIStyle.RESET} | Path: {item['original_path']}")
                sub = input(f"\n  Enter ID to restore (or Enter to cancel): ").strip()
                if sub:
                    if qv.restore_file(sub):
                        print(f"  {CLIStyle.GREEN}✔ Successfully restored {sub}.{CLIStyle.RESET}\n")
                    else:
                        print(f"  {CLIStyle.RED}✖ Failed to restore {sub}.{CLIStyle.RESET}\n")
        elif cmd.startswith("restore ") or cmd.startswith("/restore "):
            target_id = cmd.split(maxsplit=1)[1].strip()
            qv = KjaguQuarantineVault()
            if qv.restore_file(target_id):
                print(f"  {CLIStyle.GREEN}✔ Successfully restored artifact {target_id}.{CLIStyle.RESET}\n")
            else:
                print(f"  {CLIStyle.RED}✖ Failed to restore artifact {target_id}.{CLIStyle.RESET}\n")
        elif cmd in ["/status", "status"]:
            qv = KjaguQuarantineVault()
            q_count = len(qv.list_items())
            print(f"""
  {CLIStyle.BOLD}Endpoint Status:{CLIStyle.RESET}
    Platform            : {sys.platform}
    Mitigation Policy   : {'Aggressive (Auto-Kill)' if config.enable_aggressive_mode else 'Safe Confirmation'}
    Quarantined Files   : {q_count}
    Crypto Vault Engine : {'Active (AES-256-GCM)' if HAS_CRYPTO else 'Unavailable (pip install cryptography)'}
    Core Intelligence   : Local Heuristic & Behavioral Engine (Zero API Keys)
""")
        elif cmd in ["/help", "help", "?"]:
            print(f"""
  {CLIStyle.BOLD}Available Commands:{CLIStyle.RESET}
    {CLIStyle.CYAN}/scan{CLIStyle.RESET}            Run comprehensive threat scan
    {CLIStyle.CYAN}/quick{CLIStyle.RESET}           Run fast process & memory audit
    {CLIStyle.CYAN}/vault{CLIStyle.RESET}           Encrypt browser cookies
    {CLIStyle.CYAN}/quarantine{CLIStyle.RESET}      View quarantined files
    {CLIStyle.CYAN}/restore <id>{CLIStyle.RESET}    Restore quarantined file
    {CLIStyle.CYAN}/status{CLIStyle.RESET}          Display telemetry & policy settings
    {CLIStyle.CYAN}/exit{CLIStyle.RESET}            Exit shell
""")
        elif cmd in ["/exit", "exit", "quit", "q"]:
            print(f"  {CLIStyle.GRAY}Exiting Kjagu. Stay secure.{CLIStyle.RESET}")
            break
        else:
            print(f"  {CLIStyle.GRAY}Unknown command '{cmd}'. Type {CLIStyle.CYAN}/help{CLIStyle.GRAY} for options.{CLIStyle.RESET}\n")


# ═══════════════════════════════════════════════════════════════════════════════
# CLI ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="KJAGU // Defensive Endpoint Threat Hunter v3.1",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  start.bat                           # Windows One-Click Launch
  python kjagu_core.py                # Launch Interactive Claude-Style Shell
  python kjagu_core.py --scan         # Non-interactive deep endpoint audit
  python kjagu_core.py --quick        # Quick process and memory scan
  python kjagu_core.py --aggressive   # Auto-neutralize confirmed threats
  python kjagu_core.py --vault        # Encrypt browser cookies
  python kjagu_core.py --restore ID   # Restore quarantined file by ID
        """
    )
    parser.add_argument("--scan", action="store_true", help="Execute deep endpoint threat scan")
    parser.add_argument("--quick", action="store_true", help="Quick scan (processes and memory only)")
    parser.add_argument("--aggressive", "--kill", dest="aggressive", action="store_true", help="Automatically neutralize verified threats")
    parser.add_argument("--vault", action="store_true", help="Encrypt browser cookie stores")
    parser.add_argument("--quarantine-list", action="store_true", help="List quarantined files")
    parser.add_argument("--restore", metavar="ID", help="Restore quarantined item by ID")
    parser.add_argument("--json", metavar="PATH", help="Export report to custom JSON path")
    parser.add_argument("--dry-run", action="store_true", help="Report only; never terminate, suspend, or quarantine (this is the default)")

    args = parser.parse_args()

    config = KjaguConfig.load()
    if args.aggressive:
        config.enable_aggressive_mode = True
        config.dry_run = False
    if args.dry_run:
        config.enable_aggressive_mode = False
        config.dry_run = True

    # Standalone flag execution
    if args.quarantine_list:
        qv = KjaguQuarantineVault()
        items = qv.list_items()
        print(f"\nQuarantine Vault ({len(items)} artifacts):")
        for item in items:
            print(f"  ID: {item['id']} | Threat: {item['threat_name']} | Path: {item['original_path']}")
        return

    if args.restore:
        qv = KjaguQuarantineVault()
        if qv.restore_file(args.restore):
            print(f"[+] Successfully restored artifact {args.restore}.")
        else:
            print(f"[-] Failed to restore artifact {args.restore}.")
        return

    if args.vault:
        if not HAS_CRYPTO:
            print("[!] Cryptography library required. Run: pip install cryptography")
            return
        vault = KjaguCryptoVault()
        print("[*] Encrypting browser cookies with AES-256-GCM...")
        res = vault.encrypt_all_cookies()
        print(f"[+] Protected {len(res)} browser databases.")
        return

    if args.scan or args.quick:
        kjagu = KjaguMain(config)
        kjagu.run(quick=args.quick, custom_json=args.json)
        return

    # No flags -> Launch Claude-style interactive CLI
    interactive_cli(config)


if __name__ == "__main__":
    main()
