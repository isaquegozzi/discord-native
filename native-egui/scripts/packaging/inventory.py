"""Offline evidence from explicit inputs and static readelf, never ldd or a loader."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from .archive import json_bytes, parse_json, read_regular, relative_name, require, sha

PROGRAMS = ('discord-native-egui', 'discord-captcha-helper')
LICENSES = {
    **{'LICENSES/' + name: 'native-egui/LICENSES/' + name for name in (
        'Fastframe-MIT.txt', 'Lucide.txt', 'SpeexDSP-BSD.txt', 'libdave', 'mlspp', 'nlohmann-json', 'openssl')},
    **{'LICENSES/' + name: 'native-egui/assets/fonts/' + name for name in (
        'LICENSE-noto-cjk.txt', 'LICENSE-noto-fonts.txt', 'OFL-NotoColorEmoji.txt')},
    'LICENSES/eframe-MIT.txt': 'native-egui/vendor/eframe/LICENSE-MIT',
    'LICENSES/eframe-APACHE.txt': 'native-egui/vendor/eframe/LICENSE-APACHE',
    'LICENSES/dave-fixture.txt': 'native-egui/vendor/dave-fixture/LICENSE',
}
README = '''Discord Native — local Linux research package

Extract with package-linux.py --verify ARCHIVE --extract NEW_DIRECTORY.
Run ./run-native.sh --help to inspect options; default startup is offline.
Official-account interaction requires explicit manual --live startup.

This package is same-host staging, not a portable or signed distribution.
System libraries, graphics drivers, portals and desktop services are not bundled.
See PACKAGE.json for ELF interpreter, direct DT_NEEDED and symbol requirements.
The optional manual CAPTCHA helper requires system GTK3/WebKitGTK 4.1.

INVENTORY.json records partial license and source evidence. Redistribution
clearance and full dependency notices are unresolved, including inherited login
branding/fonts/default avatars and transitive Rust dependencies. No additional
proprietary assets are copied as loose package files. libdave includes an
independent pending-exports patch; it is not byte-identical upstream.

Hashes establish integrity relative to a trusted manifest/digest, not authorship.
Build reproducibility of Rust/C++ is not established by deterministic packaging.
'''.encode()


def run(root, *command):
    if command[0] == 'git':
        command = ('git', '-c', 'safe.directory=' + str(root), *command[1:])
    return subprocess.run(command, cwd=root, env=dict(os.environ, LC_ALL='C'),
                          check=True, capture_output=True, text=True, timeout=30).stdout


def hex_value(value, size=64):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{' + str(size) + '}', value),
            'Invalid digest/revision in provenance')
    return value


def read_json(root, name):
    return parse_json(read_regular(root / name))


def elf_metadata(root, data):
    readelf = shutil.which('readelf')
    require(readelf is not None, 'Install/provide readelf for static ELF inspection')
    require(data[:4] == b'\x7fELF', 'Program must be ELF')
    # Inspect the snapshot which will actually be distributed, avoiding a second
    # read of mutable executable inputs. This does not execute the ELF loader.
    with tempfile.TemporaryDirectory(prefix='.elf-', dir=root / 'work/packaging') as folder:
        path = Path(folder) / 'input.elf'
        path.write_bytes(data)
        output = run(root, readelf, '--file-header', '--program-headers', '--dynamic',
                     '--version-info', '--wide', str(path))
    def field(label):
        match = re.search(r'^\s*' + re.escape(label) + r':\s*(.+)$', output, re.M)
        require(match is not None, 'Missing ELF field: ' + label)
        return match.group(1).strip()
    interpreter = re.search(r'Requesting program interpreter: ([^\]]+)', output)
    require(interpreter is not None, 'Expected dynamic Linux ELF interpreter')
    needed = sorted(set(re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', output)))
    require(needed, 'No DT_NEEDED found; unexpected program format')
    search_paths = re.findall(r'\((?:RPATH|RUNPATH)\).*?\[([^\]]*)\]', output)
    require(not search_paths, 'RPATH/RUNPATH is unsupported; inspect before packaging')
    requirements = {}
    library = None
    for line in output.splitlines():
        match = re.search(r'File: (\S+)\s+Cnt:', line)
        if match:
            library = match.group(1)
            requirements[library] = []
        match = re.search(r'Name: (\S+)\s+Flags: (\S+)\s+Version:', line)
        if match and library:
            requirements[library].append({'name': match.group(1), 'weak': match.group(2) == 'WEAK'})
    for values in requirements.values():
        values.sort(key=lambda entry: entry['name'])
    return {'sha256': sha(data), 'bytes': len(data), 'class': field('Class'),
            'machine': field('Machine'), 'type': field('Type'),
            'interpreter': interpreter.group(1), 'needed': needed,
            'version_requirements': requirements, 'rpath_runpath': search_paths,
            'dependency_inventory_complete': False,
            'scope': 'direct ELF dependencies only; transitive/dlopen/services not resolved'}


def source_inventory(root, baseline):
    tracked = run(root, 'git', 'ls-files', '-z').split('\0')
    def selected(name):
        return (name.startswith(('native-egui/src/', 'native-egui/crates/', 'native-egui/vendor/',
                                 'native-egui/assets/', 'native-deps/libdave/', 'captcha-helper/src/'))
                or name in ('native-egui/Cargo.toml', 'native-egui/Cargo.lock', 'native-egui/build.rs',
                            'captcha-helper/Cargo.toml', 'captcha-helper/Cargo.lock', 'captcha-helper/build.rs',
                            'run-native.sh'))
    files = {}
    blob_hashes = {}
    import hashlib
    for name in sorted(n for n in tracked if n and selected(n)):
        relative_name(name)
        data = read_regular(root / name)
        files[name] = {'sha256': sha(data), 'bytes': len(data)}
        blob_hashes[name] = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
    commit = hex_value(baseline['runtime_source_commit'], 40)
    tree = run(root, 'git', 'ls-tree', '-rz', '--full-tree', commit)
    expected = {}
    for entry in tree.split('\0'):
        if entry:
            metadata, name = entry.split('\t', 1)
            if selected(name):
                mode, kind, object_id = metadata.split()
                require(kind == 'blob' and mode in ('100644', '100755'), 'Unexpected source tree entry')
                expected[name] = object_id
    return {'files': files, 'sha256': sha(json_bytes(files)),
            'declared_runtime_source_commit': commit,
            'snapshot_matches_declared_commit': expected == blob_hashes,
            'binary_source_association': 'producer baseline claim; not a rebuilt-source attestation'}


def asset_inventory(root, source):
    references = {}
    for name in source['files']:
        if name.startswith('native-egui/src/') and name.endswith('.rs'):
            text = read_regular(root / name).decode()
            for match in re.finditer(r'include_(?:bytes|str|image)!\(\s*"([^"]+)"', text):
                path = Path(os.path.normpath(str(Path(name).parent / match.group(1)))).as_posix()
                if path.startswith('native-egui/assets/'):
                    require(path in source['files'], 'Referenced asset missing from source inventory')
                    references.setdefault(path, []).append(name)
    ui = read_json(root, 'native-egui/assets/ui/PROVENANCE.json')
    login = read_json(root, 'native-egui/assets/login/PROVENANCE.json')
    fonts = read_json(root, 'native-egui/assets/fonts/UI_FALLBACK_PROVENANCE.json')
    declared = {}
    for name, value in ui['files'].items():
        declared['native-egui/assets/ui/' + relative_name(name)] = hex_value(value)
    for entry in login['assets'] + login['derived']:
        declared['native-egui/assets/login/' + relative_name(entry['file'])] = hex_value(entry['sha256'])
    for entry in fonts:
        declared['native-egui/assets/fonts/' + relative_name(entry['file'])] = hex_value(entry['sha256'])
    for name, expected in declared.items():
        require(source['files'].get(name, {}).get('sha256') == expected,
                'Asset differs from provenance: ' + name)
    assets = {}
    for name, refs in sorted(references.items()):
        if '/ui/' in name:
            status = 'project MIT claim; standalone project license text missing'
        elif '/login/' in name or '/avatars/' in name:
            status = 'inherited branding/font/avatar; redistribution evidence incomplete'
        else:
            status = 'Noto license texts included; provenance evidence partial'
        assets[name] = dict(source['files'][name], referenced_by=sorted(set(refs)),
                            declared_hash_verified=name in declared, license_evidence=status)
    return {'scope': 'literal asset references in current native-egui/src; not binary extraction',
            'files': assets, 'raw_proprietary_assets_added': False,
            'all_declared_asset_hashes_verified': True}


def collect(root, baseline_path, epoch):
    baseline = parse_json(read_regular(baseline_path))
    require(set(baseline.get('programs', {})) == set(PROGRAMS), 'Baseline must list exactly both programs')
    binaries = {name: read_regular(root / name) for name in PROGRAMS}
    for name, data in binaries.items():
        require(baseline['programs'][name] == {'sha256': sha(data), 'bytes': len(data)},
                'Binary baseline mismatch: ' + name + '; provide matching producer --baseline, do not rebuild blindly')
    # Explicit files only: never recursively copy work/, LICENSES/, profile or home data.
    files = {name: (data, 0o755) for name, data in binaries.items()}
    files['run-native.sh'] = (read_regular(root / 'run-native.sh'), 0o755)
    for target, source in LICENSES.items():
        files[target] = (read_regular(root / source), 0o644)
    (root / 'work/packaging').mkdir(parents=True, exist_ok=True)
    programs = {name: elf_metadata(root, data) for name, data in binaries.items()}
    source = source_inventory(root, baseline)
    pending = read_json(root, 'native-deps/libdave/DAVE_PENDING_EXPORTS.json')
    for key, name in (('patch_sha256', 'native-deps/libdave/patches/pending-exports.patch'),
                      ('archive_sha256', 'native-deps/libdave/lib/libdave.a')):
        require(hex_value(pending[key]) == source['files'][name]['sha256'], 'libdave provenance mismatch: ' + key)
    # Reconstruct minimal evidence; raw compiler_command contains historical private paths.
    provenance = {key: hex_value(pending[key], 40 if key == 'upstream_revision' else 64)
                  for key in ('upstream_revision', 'patch_sha256', 'archive_sha256',
                              'upstream_session_sha256', 'patched_session_sha256')}
    provenance.update({'independent_pending_exports_patch': True,
                       'raw_provenance_sha256': source['files']['native-deps/libdave/DAVE_PENDING_EXPORTS.json']['sha256'],
                       'compiler_command_omitted': 'historical host paths; not needed by runtime'})
    inventory = {'schema_version': 1, 'license_inventory_complete': False, 'distribution_ready': False,
                 'license_files': {name: {'source': LICENSES[name], 'sha256': sha(data)}
                                   for name, (data, _) in files.items() if name in LICENSES},
                 'source_snapshot': source, 'assets': asset_inventory(root, source),
                 'libdave': provenance,
                 'gaps': ['Full transitive Rust dependency notices and default-font provenance',
                          'Project MIT declaration exists but standalone project license text is absent',
                          'Inherited login branding/fonts/default avatars need distribution evidence',
                          'System runtime transitive libraries, dlopen plugins, drivers and services',
                          'Rebuilding these binaries from source with a captured toolchain/environment'],
                 'runtime_services': ['X11/Wayland and GL/EGL libraries/drivers loaded at runtime',
                                      'D-Bus portals, Secret Service and optional system tray',
                                      'Optional GTK3/WebKitGTK helper subprocess runtime']}
    files['provenance/libdave.json'] = (json_bytes(provenance), 0o644)
    files['INVENTORY.json'] = (json_bytes(inventory), 0o644)
    files['README.txt'] = (README, 0o644)
    package = {'schema_version': 2, 'kind': 'same-host Linux staging', 'source_date_epoch': epoch,
               'programs': programs, 'binary_baseline_verified': True,
               'license_inventory_complete': False, 'runtime_compatibility_validated': False,
               'windows_validated': False, 'reproducibility_scope': 'identical input bytes and epoch; same Python/zlib packaging implementation',
               'source_snapshot_sha256': source['sha256']}
    return files, package
