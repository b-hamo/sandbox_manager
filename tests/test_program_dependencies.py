import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandbox_manager import program_dependencies as dep
from sandbox_manager.programs import FoundProgram


def pe(path, arch=0x14c, name=b'MSVCP140.dll', delay=False):
    data = bytearray(1024)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 60, 128)
    data[128:132] = b'PE\0\0'
    struct.pack_into('<HH', data, 132, arch, 1)
    struct.pack_into('<H', data, 148, 224)
    struct.pack_into('<H', data, 152, 0x10b)
    struct.pack_into('<I', data, 244, 16)
    struct.pack_into('<II', data, 248+(13 if delay else 1)*8, 4096, 64 if delay else 40)
    struct.pack_into('<III', data, 388, 4096, 512, 512)
    if delay:
        struct.pack_into('<II', data, 512, 1, 4200)
    else:
        struct.pack_into('<I', data, 524, 4200)
    data[616:616+len(name)+1] = name+b'\0'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


@pytest.fixture
def app(tmp_path, monkeypatch):
    root = tmp_path / 'program'
    pe(root / 'app.exe')
    monkeypatch.setattr(dep, 'cache_root', lambda: tmp_path / 'cache')
    return FoundProgram('app-test', root, 'app.exe', source='explicit_path')


def test_imports_and_delay_imports(tmp_path):
    for delay in (False, True):
        assert dep.pe_imports(pe(tmp_path/'a.exe', delay=delay)) == ('x86', ['msvcp140.dll'])
    with pytest.raises(ValueError):
        (tmp_path/'a.exe').write_bytes(b'MZ')
        dep.pe_imports(tmp_path/'a.exe')


def test_cache_hit_invalidation_corruption(app, monkeypatch):
    first = dep.discover(app)
    assert not first['cache_hit']
    with monkeypatch.context() as patch:
        patch.setattr(dep, 'pe_imports', lambda _: pytest.fail('cache must reuse analysis'))
        assert dep.discover(app)['cache_hit']
    pe(app.root/'a.dll', name=b'VCRUNTIME140.dll')
    changed = dep.discover(app)
    assert changed['fingerprint'] != first['fingerprint']
    assert 'vcruntime140.dll' in changed['imports']['x86']
    target = dep.cache_root()/'recipes'/(changed['fingerprint']+'.json')
    target.write_text('{broken')
    assert not dep.discover(app)['cache_hit']
    data = json.loads(target.read_text())
    data['imports'] = {'x86': ["x';Start-Process calc;'"]}
    target.write_text(json.dumps(data))
    assert not dep.discover(app)['cache_hit']


class Manager:
    def __init__(self):
        self.calls = []
        self.runtime = False
        self.fail = False
        self.wsb = SimpleNamespace(exec=self.execute)

    def execute(self, sid, cmd, **kwargs):
        import base64
        script = base64.b64decode(cmd.split()[-1]).decode('utf-16le')
        self.calls.append(script)
        if 'Start-Process' in script:
            if self.fail:
                raise TimeoutError('secret should not appear')
            self.runtime = True
        if 'Test-Path' in script and 'SysWOW64' in script:
            return 0 if self.runtime else 3
        return 0

    def _event(self, *args, **kwargs):
        pass

    def _sync_app_package(self, session):
        pass


def session(tmp_path, generation=1):
    package = tmp_path / str(generation) / 'package'
    package.mkdir(parents=True)
    return SimpleNamespace(app_preparations={}, generation=generation, package_dir=package, sandbox_id='one')


def test_prepare_reuses_recipe_but_installs_in_new_guest(app, tmp_path, monkeypatch):
    installer = tmp_path/'vc.exe'
    installer.write_bytes(b'installer')
    monkeypatch.setattr(dep, 'runtime_installer', lambda *a: installer)
    m = Manager()
    s = session(tmp_path)
    first = dep.prepare(m, s, app)
    assert first['prepared'] and not first['launch_verified']
    assert len([c for c in m.calls if 'Start-Process' in c]) == 1
    assert dep.prepare(m, s, app) == first
    assert len([c for c in m.calls if 'Start-Process' in c]) == 1
    second = dep.prepare(Manager(), session(tmp_path, 2), app)
    assert second['prepared'] and second['cache_hit']


def test_unknown_install_never_replayed(app, tmp_path, monkeypatch):
    installer = tmp_path/'vc.exe'
    installer.write_bytes(b'installer')
    monkeypatch.setattr(dep, 'runtime_installer', lambda *a: installer)
    m, s = Manager(), session(tmp_path)
    m.fail = True
    first = dep.prepare(m, s, app)
    assert first['status'] == 'UNKNOWN'
    before = len(m.calls)
    assert dep.prepare(m, s, app)['status'] == 'UNKNOWN'
    assert len(m.calls) == before
    assert 'secret' not in json.dumps(first)


def test_registration_not_cached_or_logged(app, tmp_path, monkeypatch):
    m, s = Manager(), session(tmp_path)
    m.runtime = True
    secret = 'PRIVATE-PRODUCT-NUMBER'
    monkeypatch.setattr(dep, 'registration', lambda *a: {'registry': [{'path': 'test', 'values': [{'value': secret}]}], 'files': []})
    result = dep.prepare(m, s, app)
    assert result['registration_applied']
    assert secret not in json.dumps(result)
    assert secret not in ''.join(m.calls)
    assert not list(s.package_dir.rglob('registration.json'))
    assert all(secret not in p.read_text() for p in dep.cache_root().rglob('*.json'))


def test_legacy_dependency_and_malformed_pe_not_claimed_ready(app, tmp_path):
    pe(app.root/'legacy.dll', name=b'msvcr120.dll')
    (app.root/'bad.dll').write_bytes(b'MZ')
    m = Manager()
    m.runtime = True
    result = dep.prepare(m, session(tmp_path), app)
    assert result['status'] == 'PARTIAL'
    assert not result['prepared'] and not result['launch_verified']
    assert result['unsupported_runtimes'] == ['msvcr120.dll']


def test_signature_failure_is_not_published(tmp_path, monkeypatch):
    root = tmp_path/'cache'
    local = tmp_path/'Downloads/vc_redist.x86.exe'
    local.parent.mkdir()
    local.write_bytes(b'untrusted')
    monkeypatch.setattr(Path, 'home', lambda: tmp_path)
    monkeypatch.setattr(dep, 'signed_microsoft', lambda *a: False)
    class Response:
        url = 'https://download.microsoft.com/test'
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self, size):
            if getattr(self, 'done', False): return b''
            self.done = True
            return b'untrusted'
    monkeypatch.setattr(dep.urllib.request, 'urlopen', lambda *a, **kw: Response())
    with pytest.raises(ValueError, match='signature'):
        dep.runtime_installer('x86', root)
    assert not list(root.rglob('*.exe'))


def test_hancom_registration_accepts_missing_optional_type(app, tmp_path, monkeypatch):
    import sys
    class Key:
        def __init__(self, path): self.path = path
        def __enter__(self): return self
        def __exit__(self, *args): pass
    def query(key, name):
        if name == 'Type' and key.path.endswith('Hwp120'):
            raise FileNotFoundError()
        return {'Path': str(app.root), 'ProductID': 'private-key', 'Name': 'private-name', 'Company': '', 'Type': 0}[name], (4 if name == 'Type' else 1)
    registry = SimpleNamespace(OpenKey=lambda hive,path,*a: Key(path), QueryValueEx=query,
                               HKEY_LOCAL_MACHINE=0, KEY_READ=1, KEY_WOW64_64KEY=2, REG_SZ=1, REG_DWORD=4)
    monkeypatch.setitem(sys.modules, 'winreg', registry)
    monkeypatch.setenv('ProgramData', str(tmp_path/'data'))
    source = tmp_path/'data/HNC/Hnc120/WinHCc.ini'
    source.parent.mkdir(parents=True)
    source.write_bytes(b'opaque registration')
    result = dep.registration(app, 'hancom-office-2022')
    assert len(result['registry']) == 2
    assert len(result['registry'][1]['values']) == 4
    assert len(result['files']) == 1


def test_registration_script_preserves_existing_guest_activation():
    script = dep.apply_registration_script(r'C:\RunnerPackage\registration.json', 'a'*64)
    assert script.index('if($same){exit 0}') < script.index('New-ItemProperty')
    assert 'Get-ItemPropertyValue' in script and 'ReadAllBytes' in script
