"""Discover mount prerequisites; cache recipes, never licence values or Guest success.

Only management code runs on Host. Signed redistributables run in the bound
Windows Sandbox. Application activation and launch remain separate operations.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import mmap
import os
import re
import shutil
import struct
import subprocess
import uuid
import urllib.request
from pathlib import Path

from .app_preparation import quote
from . import config

VERSION = 1
VC14 = re.compile(r"^(?:msvcp140(?:_\d+|_atomic_wait|_codecvt_ids)?|vcruntime140(?:_1)?|concrt140|vccorlib140|vcomp140|mfc140u?|mfcm140u?)\.dll$", re.I)
LEGACY = re.compile(r"^(?:msvcp|msvcr|mfc|vcomp)(?:80|90|100|110|120).*\.dll$", re.I)
HNC_KEYS = ["SOFTWARE\\WOW6432Node\\HNC\\Shared\\Install Information\\" + n
            for n in ("HOffice120", "Hwp120")]


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cache_root():
    return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "SecureCUA" / "program-dependencies-v1"


def plain(path, *, allow_hardlinks=False):
    path = Path(path)
    if any(p.is_symlink() or p.is_junction() for p in (path, *path.parents)):
        raise ValueError("dependency path contains a link")
    if not allow_hardlinks and path.is_file() and path.stat().st_nlink > 1:
        raise ValueError("dependency cache contains a hard link")
    return path


def atomic_json(path, data):
    plain(path.parent).mkdir(parents=True, exist_ok=True)
    plain(path)
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        temp.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


def pe_imports(path):
    """Read regular and delay imports without loading/executing application code."""
    with Path(path).open("rb") as stream:
        if os.fstat(stream.fileno()).st_size < 64:
            raise ValueError("truncated PE")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            def u(fmt, offset):
                return struct.unpack_from(fmt, data, offset)[0]
            pe = u("<I", 60)
            if data[:2] != b"MZ" or data[pe:pe+4] != b"PE\0\0":
                raise ValueError("invalid PE")
            arch = {0x14c: "x86", 0x8664: "x64", 0xaa64: "arm64"}.get(u("<H", pe+4), "unknown")
            count, size = u("<H", pe+6), u("<H", pe+20)
            if count > 96:
                raise ValueError("invalid PE sections")
            opt = pe+24
            magic = u("<H", opt)
            if magic not in (0x10b, 0x20b):
                raise ValueError("invalid PE optional header")
            dirs = opt + (96 if magic == 0x10b else 112)
            image_base = u("<I" if magic == 0x10b else "<Q", opt+(28 if magic == 0x10b else 24))
            sections = []
            for i in range(count):
                off = opt+size+i*40
                sections.append((u("<I", off+12), u("<I", off+16), u("<I", off+20)))
            def offset(rva):
                for va, length, raw in sections:
                    if va <= rva < va+length:
                        result = raw+rva-va
                        if result < len(data):
                            return result
                raise ValueError("PE RVA outside file")
            names = set()
            available = min(u("<I", dirs-4), (opt+size-dirs)//8)
            for index, stride in ((1, 20), (13, 32)):
                if index >= available:
                    continue
                rva, length = u("<I", dirs+index*8), u("<I", dirs+index*8+4)
                if not rva:
                    continue
                for i in range(min(length//stride, 4096)):
                    off = offset(rva+i*stride)
                    if data[off:off+stride] == bytes(stride):
                        break
                    name_rva = u("<I", off+(12 if index == 1 else 4))
                    if index == 13 and not u("<I", off) & 1:
                        name_rva -= image_base
                    start = offset(name_rva)
                    end = data.find(b"\0", start, min(start+260, len(data)))
                    if end < 0:
                        raise ValueError("invalid import name")
                    name = data[start:end].decode("ascii").lower()
                    if not re.fullmatch(r"[a-z0-9_.-]+", name):
                        raise ValueError("invalid import name")
                    names.add(name)
            return arch, sorted(names)


def registration_profile(found):
    # A scoped, verified adapter; never guess/export unrelated credential hives.
    parts = Path(found.exe).parts
    if ([p.lower() for p in parts] == ["hoffice120", "bin", "hwp.exe"] and
            (found.root / "HOffice120" / "Bin" / "HncOfficeModule.dll").is_file()):
        return "hancom-office-2022"
    return None


def discover(found, root=None):
    root = root or cache_root()
    inventory, binaries = [], []
    for directory, dirs, files in os.walk(found.root):
        for name in dirs:
            plain(Path(directory) / name)
        for name in files:
            if Path(name).suffix.lower() not in (".exe", ".dll", ".config", ".json", ".manifest"):
                continue
            p = plain(Path(directory) / name, allow_hardlinks=True)
            st = p.stat()
            inventory.append([p.relative_to(found.root).as_posix(), st.st_size, st.st_mtime_ns, st.st_ctime_ns])
            if p.suffix.lower() in (".exe", ".dll"):
                binaries.append(p)
            if len(inventory) > 60000:
                raise ValueError("dependency inventory limit exceeded")
    identity = [VERSION, str(found.root.resolve()), found.exe, digest(found.root / found.exe), sorted(inventory)]
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    cache = root / "recipes" / (fingerprint + ".json")
    profile = registration_profile(found)
    try:
        cached = json.loads(plain(cache).read_text(encoding="utf-8"))
        # Cached data never supplies commands, source paths or registry scopes.
        if cached["version"] == VERSION and cached["fingerprint"] == fingerprint and cached["profile"] == profile:
            if all(a in ("x86", "x64", "arm64", "unknown") and isinstance(n, list) and
                   all(isinstance(v, str) and re.fullmatch(r"[a-z0-9_.-]+", v) for v in n)
                   for a, n in cached["imports"].items()) and isinstance(cached["scan_errors"], int):
                return dict(cached, cache_hit=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    imports, errors = {}, 0
    for path in binaries:
        try:
            arch, names = pe_imports(path)
            imports.setdefault(arch, set()).update(names)
        except (OSError, ValueError, struct.error, OverflowError):
            errors += 1
    recipe = dict(version=VERSION, fingerprint=fingerprint, profile=profile,
                  imports={a: sorted(n) for a, n in imports.items()}, scan_errors=errors)
    atomic_json(cache, recipe)
    return dict(recipe, cache_hit=False)


def registration(found, profile):
    """Read fresh registration data; no licence values in the persistent cache."""
    payload = {"registry": [], "files": []}
    if profile != "hancom-office-2022":
        return payload
    import winreg
    for path in HNC_KEYS:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                installed, _ = winreg.QueryValueEx(key, "Path")
                if Path(installed).resolve() != found.root.resolve():
                    raise ValueError("registration belongs to another installation")
                values = []
                for name in ("Company", "Name", "Path", "ProductID", "Type"):
                    try:
                        value, kind = winreg.QueryValueEx(key, name)
                    except FileNotFoundError:
                        if name in ("Company", "Name", "Type"):
                            continue
                        raise
                    if kind not in (winreg.REG_SZ, winreg.REG_DWORD):
                        raise ValueError("unexpected registration value type")
                    values.append(dict(name=name, kind="String" if kind == winreg.REG_SZ else "DWord",
                                       value=found.guest_root + "\\" if name == "Path" else value))
                payload["registry"].append(dict(path=path, values=values))
        except FileNotFoundError:
            raise ValueError("local Hancom registration is incomplete") from None
    source = plain(Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "HNC/Hnc120/WinHCc.ini")
    if source.stat().st_size > 1024*1024:
        raise ValueError("registration file too large")
    payload["files"].append(dict(path=r"C:\ProgramData\HNC\Hnc120\WinHCc.ini",
                                 bytes=base64.b64encode(source.read_bytes()).decode()))
    return payload


def signed_microsoft(path, arch=None):
    script = ("$ErrorActionPreference='Stop'; Import-Module (Join-Path $PSHOME 'Modules\\Microsoft.PowerShell.Security'); "
              "$s=Get-AuthenticodeSignature -LiteralPath " + quote(str(path)) +
              "; $v=(Get-Item -LiteralPath " + quote(str(path)) + ").VersionInfo; "
              "if($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match "
              "'(^|, )O=Microsoft Corporation(,|$)' -and $v.ProductName -like 'Microsoft Visual C++*'" +
              (" -and $v.OriginalFilename -ieq " + quote("VC_redist." + arch + ".exe") if arch else "") +
              "){exit 0}; exit 1")
    encoded = base64.b64encode(script.encode("utf-16le")).decode()
    ps = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe")
    result = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                            capture_output=True, timeout=60,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return result.returncode == 0


def runtime_installer(arch, root):
    if arch not in ("x86", "x64", "arm64"):
        raise ValueError("unsupported runtime architecture")
    target = plain(root / "installers" / ("vc_redist." + arch + ".exe"))
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_file() and signed_microsoft(target, arch):
        return target
    temporary = target.with_name(uuid.uuid4().hex + ".exe")
    try:
        local = Path.home() / "Downloads" / target.name
        if local.is_file() and signed_microsoft(plain(local), arch):
            shutil.copyfile(local, temporary)
        else:
            with urllib.request.urlopen("https://aka.ms/vc14/" + target.name, timeout=60) as response:
                if not response.url.startswith("https://"):
                    raise ValueError("redistributable redirect is not HTTPS")
                with temporary.open("xb") as stream:
                    total = 0
                    while chunk := response.read(1024*1024):
                        total += len(chunk)
                        if total > 50*1024*1024:
                            raise ValueError("redistributable size limit")
                        stream.write(chunk)
        if not signed_microsoft(temporary, arch):
            raise ValueError("redistributable signature invalid")
        temporary.replace(target)
        return target
    finally:
        temporary.unlink(missing_ok=True)


def guest_exit(manager, session, script, timeout=120):
    encoded = base64.b64encode(script.encode("utf-16le")).decode()
    return manager.wsb.exec(session.sandbox_id,
                            "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded,
                            logon_wait_s=0, timeout=timeout)


def runtime_probe(arch, names):
    folder = r"C:\Windows\SysWOW64" if arch == "x86" else r"C:\Windows\System32"
    checks = ";".join("if(!(Test-Path -LiteralPath " + quote(folder + "\\" + n) + ")){exit 3}" for n in names)
    return "$ErrorActionPreference='Stop';" + checks + ";exit 0"


def apply_registration_script(source, sha):
    return r"""$ErrorActionPreference='Stop'
try {
 if((Get-FileHash -LiteralPath SOURCE -Algorithm SHA256).Hash -ne DIGEST){exit 10}
 $d=Get-Content -LiteralPath SOURCE -Raw | ConvertFrom-Json
 # Keep Guest activation changes on subsequent Host connections. Compare scoped
 # registry values, but do not overwrite the application's evolved licence file.
 $same=$true
 foreach($entry in $d.registry){
  foreach($v in $entry.values){
   try{$actual=Get-ItemPropertyValue -LiteralPath ('HKLM:\'+$entry.path) -Name $v.name; if($actual -ne $v.value){$same=$false}}
   catch{$same=$false}
  }
 }
 foreach($file in $d.files){if(!(Test-Path -LiteralPath $file.path -PathType Leaf)){$same=$false}}
 if($same){exit 0}
 foreach($entry in $d.registry){
  $key='HKLM:\'+$entry.path
  if(!(Test-Path -LiteralPath $key)){New-Item -Path $key -Force | Out-Null}
  foreach($v in $entry.values){New-ItemProperty -LiteralPath $key -Name $v.name -PropertyType $v.kind -Value $v.value -Force | Out-Null}
 }
 foreach($file in $d.files){
  New-Item -ItemType Directory -Path (Split-Path $file.path -Parent) -Force | Out-Null
  [IO.File]::WriteAllBytes($file.path,[Convert]::FromBase64String($file.bytes))
  if([Convert]::ToBase64String([IO.File]::ReadAllBytes($file.path)) -ne $file.bytes){exit 12}
 }
 foreach($entry in $d.registry){foreach($v in $entry.values){
  if((Get-ItemPropertyValue -LiteralPath ('HKLM:\'+$entry.path) -Name $v.name) -ne $v.value){exit 12}
 }}
 exit 0
}catch{exit 11}
""".replace("SOURCE", quote(source)).replace("DIGEST", quote(sha))


def observe_window(manager, session, found, row, root):
    """Learn evidence from a separately launched app, never launch it as a probe."""
    fingerprint = row.get("fingerprint")
    if not fingerprint:
        return row
    evidence = root / "verified-windows" / (fingerprint + ".json")
    script = ("$ErrorActionPreference='Stop'; try {$p=Get-Process -ErrorAction SilentlyContinue | Where-Object {" +
              "$_.Path -eq " + quote(found.for_agent()["exe"]) +
              " -and $_.MainWindowHandle -ne 0 -and $_.Responding}; if($p){exit 0}; exit 3}catch{exit 4}")
    try:
        code = guest_exit(manager, session, script)
        row["window_verified"] = code == 0
        if code == 0:
            atomic_json(evidence, {"fingerprint": fingerprint, "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                                  "proof": "matching_executable_with_responding_window", "activation_verified": False})
        if evidence.is_file():
            record = json.loads(plain(evidence).read_text(encoding="utf-8"))
            if record.get("fingerprint") == fingerprint:
                row["previous_window_verified_at"] = record.get("observed_at")
    except Exception:
        row["window_verified"] = False
    return row


def prepare(manager, session, found):
    """Called under Manager's session lock. Persist intent BEFORE each mutation."""
    key = "dependencies:" + found.name
    previous = session.app_preparations.get(key)
    if previous and previous.get("generation") == session.generation:
        if previous["status"] in ("PREPARING", "UNKNOWN", "FAILED", "RESTART_REQUIRED"):
            return dict(previous, status="UNKNOWN" if previous["status"] == "PREPARING" else previous["status"])
    root = cache_root()
    row = dict(status="DISCOVERING", prepared=False, workload_started=False,
               launch_verified=False, generation=session.generation)
    dispatched = False
    stage = None
    phase = "discovery"
    try:
        recipe = discover(found, root)
        phase = "registration_discovery"
        payload = registration(found, recipe["profile"])
        registration_hash = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        signature = [recipe["fingerprint"], registration_hash]
        runtimes = {a: [n for n in names if VC14.fullmatch(n)] for a, names in recipe["imports"].items()}
        runtimes = {a: n for a, n in runtimes.items() if n}
        # Cache never proves Guest readiness: probe on every mount, even same generation.
        missing = []
        phase = "runtime_probe"
        for arch, names in runtimes.items():
            if arch not in ("x86", "x64"):
                raise ValueError("runtime architecture not supported by this Windows Sandbox preparation")
            code = guest_exit(manager, session, runtime_probe(arch, names))
            if code not in (0, 3):
                raise ValueError("Guest runtime probe failed")
            if code == 3:
                missing.append(arch)
        if previous and previous.get("signature") == signature and previous.get("generation") == session.generation and not missing:
            return observe_window(manager, session, found, previous, root)
        row.update(status="PREPARING", signature=signature, cache_hit=recipe["cache_hit"],
                   fingerprint=recipe["fingerprint"], runtime_architectures=list(runtimes),
                   registration_profile=recipe["profile"], registration_applied=False,
                   scan_errors=recipe["scan_errors"], unsupported_runtimes=sorted({n for ns in recipe["imports"].values() for n in ns if LEGACY.fullmatch(n)}),
                   coverage="static_PE_imports_and_scoped_registration_adapter", activation="application_managed")
        session.app_preparations[key] = row
        manager._event(session, "PROGRAM_DEPENDENCIES_PREPARING", name=found.name, fingerprint=recipe["fingerprint"])
        stage = session.package_dir / "program-dependencies" / uuid.uuid4().hex
        stage.mkdir(parents=True)
        guest = config.GUEST_PACKAGE + "\\program-dependencies\\" + stage.name
        for arch in missing:
            phase = "runtime_acquisition"
            source = runtime_installer(arch, root)
            target = stage / source.name
            shutil.copyfile(source, target)
            manager._sync_app_package(session)
            remote = guest + "\\" + target.name
            script = ("$ErrorActionPreference='Stop';try {if((Get-FileHash -LiteralPath " + quote(remote) +
                      " -Algorithm SHA256).Hash -ne " + quote(digest(target)) + "){exit 10};" +
                      "$p=Start-Process -FilePath " + quote(remote) +
                      " -ArgumentList '/install /quiet /norestart' -Wait -PassThru;exit $p.ExitCode}catch{exit 11}")
            dispatched = True
            phase = "runtime_install"
            code = guest_exit(manager, session, script, timeout=900)
            dispatched = False
            if code in (3010, 1641):
                row.update(status="RESTART_REQUIRED")
                manager._event(session, "PROGRAM_DEPENDENCIES_RESTART_REQUIRED", name=found.name)
                return row
            if code != 0 or guest_exit(manager, session, runtime_probe(arch, runtimes[arch])) != 0:
                raise ValueError("Guest runtime installation or verification failed")
        if payload["registry"] or payload["files"]:
            phase = "registration_apply"
            target = stage / "registration.json"
            atomic_json(target, payload)
            manager._sync_app_package(session)
            dispatched = True
            code = guest_exit(manager, session, apply_registration_script(guest + r"\registration.json", digest(target)))
            dispatched = False
            if code != 0:
                raise ValueError("Guest registration import failed")
            row["registration_applied"] = True
        partial = bool(row["unsupported_runtimes"] or row["scan_errors"])
        row.update(status="PARTIAL" if partial else "PREPARED", prepared=not partial,
                   next_step="verify_guest_launch_and_activation")
        observe_window(manager, session, found, row, root)
        manager._event(session, "PROGRAM_DEPENDENCIES_PREPARED", name=found.name, status=row["status"])
    except Exception as exc:
        # Never put exception text here: registry/installer errors can include secrets.
        row.update(status="UNKNOWN" if dispatched else "FAILED", prepared=False,
                   failure_phase=phase, failure_type=type(exc).__name__,
                   next_step="inspect_dependencies_no_automatic_replay")
        session.app_preparations[key] = row
        manager._event(session, "PROGRAM_DEPENDENCIES_FAILED", name=found.name, status=row["status"])
    finally:
        if stage and not dispatched:
            # Current request's private staging, never the persistent cache or app root.
            if stage.resolve().parent == (session.package_dir / "program-dependencies").resolve():
                shutil.rmtree(stage)
    return row
