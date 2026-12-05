"""Strict deterministic Linux package format; never execute inputs or extractall."""
import ctypes
import errno
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import tempfile
import zlib

ROOT = 'discord-native'
ARCHIVE = 'discord-native-linux.tar.gz'
MAX_BYTES = 512 * 1024 * 1024
MAX_FILES = 8192
MAX_JSON = 16 * 1024 * 1024


class PackageError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise PackageError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode()


def parse_json(data):
    require(len(data) <= MAX_JSON, 'JSON exceeds size limit')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'Duplicate JSON key')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique)


def relative_name(name):
    require(isinstance(name, str) and name and '\\' not in name, 'Invalid relative path')
    require(all(32 <= ord(c) < 127 for c in name), 'Non-printable/non-ASCII path')
    require(not any(p in ('', '.', '..') for p in name.split('/')), 'Unsafe path component')
    return name


def read_regular(path, limit=MAX_BYTES):
    """Open each component without following links, then read a stable regular fd."""
    path = Path(os.path.abspath(path))
    directory = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    finally:
        os.close(directory)
    with os.fdopen(fd, 'rb') as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode), 'Input must be a regular file')
        require(before.st_size <= limit, 'Input exceeds size limit')
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    require(len(data) <= limit and len(data) == before.st_size and
            (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
            (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
            'Input changed during read; retry from stable inputs')
    return data


def file_record(data, mode):
    return {'sha256': sha(data), 'bytes': len(data), 'mode': mode}


def records(files):
    return {name: file_record(data, mode) for name, (data, mode) in sorted(files.items())}


def tar_entries(files):
    directories = {ROOT}
    for name in files:
        relative_name(name)
        directories.update(str(p) for p in PurePosixPath(ROOT, name).parents if str(p) != '.')
    require(not any(ROOT + '/' + name in directories for name in files), 'File/directory collision')
    entries = {name: (None, 0o755) for name in directories}
    entries.update({ROOT + '/' + name: value for name, value in files.items()})
    return sorted(entries.items())


def tar_header(name, data, mode, epoch):
    info = tarfile.TarInfo(name)
    info.type = tarfile.DIRTYPE if data is None else tarfile.REGTYPE
    info.mode = mode
    info.size = 0 if data is None else len(data)
    info.mtime = epoch
    info.uid = info.gid = 0
    info.uname = info.gname = ''
    return info


def make_archive(files, epoch):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, (data, mode) in tar_entries(files):
            archive.addfile(tar_header(name, data, mode, epoch), None if data is None else io.BytesIO(data))
    compressed = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=compressed, mtime=epoch, compresslevel=9) as stream:
        stream.write(raw.getvalue())
    return compressed.getvalue()


def verify_bytes(blob, external=None, expected_sha=None):
    """Validate exact bytes later extracted, including hidden headers and trailers."""
    require(len(blob) <= MAX_BYTES, 'Archive exceeds compressed size limit')
    if expected_sha is not None:
        require(sha(blob) == expected_sha, 'Archive SHA-256 mismatch')
    require(blob[:4] == b'\x1f\x8b\x08\x00', 'Expected gzip without optional fields')
    decoder = zlib.decompressobj(31)
    raw = decoder.decompress(blob, MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES and decoder.eof and not decoder.unused_data,
            'Truncated, oversized, or concatenated gzip stream')
    files, members = {}, {}
    offset = 0
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
        for member in archive:
            require(len(members) < MAX_FILES, 'Too many archive members')
            name = relative_name(member.name)
            require(name == ROOT or name.startswith(ROOT + '/'), 'Wrong archive root')
            require(name not in members, 'Duplicate tar member')
            require(member.type in (tarfile.REGTYPE, tarfile.DIRTYPE), 'Links and special tar members forbidden')
            require(not member.pax_headers and member.offset == offset and member.offset_data == offset + 512,
                    'Extended/hidden tar headers forbidden')
            require(0 <= member.size <= MAX_BYTES, 'Invalid member size')
            require(member.uid == member.gid == 0 and not member.uname and not member.gname,
                    'Unexpected tar ownership')
            require(not member.linkname and not member.devmajor and not member.devminor,
                    'Unexpected tar link/device metadata')
            if member.isdir():
                require(member.mode == 0o755 and member.size == 0, 'Invalid directory metadata')
            else:
                require(member.mode in (0o644, 0o755), 'Unsafe file permissions')
                require(name != ROOT, 'Archive root must be a directory')
                data = archive.extractfile(member).read()
                require(len(data) == member.size, 'Truncated member')
                files[name[len(ROOT) + 1:]] = (data, member.mode)
            members[name] = member
            offset += 512 + ((member.size + 511) // 512) * 512
    require('PACKAGE.json' in files, 'Missing PACKAGE.json')
    package = parse_json(files['PACKAGE.json'][0])
    require(isinstance(package, dict) and package.get('schema_version') == 2, 'Unsupported package schema')
    epoch = package.get('source_date_epoch')
    require(type(epoch) is int and 0 <= epoch <= 0xffffffff, 'Invalid SOURCE_DATE_EPOCH')
    require(int.from_bytes(blob[4:8], 'little') == epoch, 'Gzip timestamp mismatch')
    expected_files = records({k: v for k, v in files.items() if k != 'PACKAGE.json'})
    require(package.get('files') == expected_files, 'Payload differs from PACKAGE.json')
    require(files['PACKAGE.json'][1] == 0o644, 'Invalid manifest permissions')
    expected_entries = tar_entries(files)
    require(list(members) == [name for name, _ in expected_entries], 'Unexpected, missing, or out-of-order tar member')
    for name, (data, mode) in expected_entries:
        member = members[name]
        header = tar_header(name, data, mode, epoch).tobuf(format=tarfile.USTAR_FORMAT)
        require(raw[member.offset:member.offset + 512] == header, 'Noncanonical tar metadata: ' + name)
        end = member.offset_data + member.size
        require(not any(raw[end:end + (-member.size) % 512]), 'Nonzero member padding')
    tail = raw[offset:]
    expected_tail = (-offset) % tarfile.RECORDSIZE
    if expected_tail < 1024:
        expected_tail += tarfile.RECORDSIZE
    require(len(tail) == expected_tail and not any(tail), 'Invalid tar trailer or appended content')
    if external is not None:
        require(external == outer_manifest(blob, files), 'External manifest mismatch')
    return files, package


def outer_manifest(blob, files):
    return {'schema_version': 2, 'archive': {'name': ARCHIVE, 'sha256': sha(blob), 'bytes': len(blob)},
            'files': records(files)}


def safe_directory(path):
    path = Path(os.path.abspath(path))
    for component in reversed([path, *path.parents]):
        try:
            component.mkdir(mode=0o755)
        except FileExistsError:
            pass
        require(stat.S_ISDIR(component.lstat().st_mode), 'Output parent must be a real directory')
    return path


def rename_new(source, target):
    """Publish a verified directory without replacing an existing destination.

    Some FUSE filesystems (including ntfs-3g) reject RENAME_NOREPLACE. The
    fallback only works inside a private, caller-owned parent directory:
    POSIX rename remains atomic, and no other account can create a destination
    between the existence check and rename. Other processes using the same
    account must coordinate output names, as for ordinary local build output.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    require(hasattr(libc, 'renameat2'), 'Linux renameat2 required for atomic publication')
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(source), -100, os.fsencode(target), 1) != 0:
        code = ctypes.get_errno()
        if code == errno.EEXIST:
            raise PackageError('Destination already exists; preserved. Choose a new --output.')
        if code in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
            rename_new_private_parent(source, target)
            return
        raise OSError(code, os.strerror(code))


def rename_new_private_parent(source, target):
    """Fallback only for a controlled parent on filesystems lacking renameat2."""
    parent = Path(target).parent
    metadata = parent.stat()
    require(metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022,
            'Atomic no-replace rename unsupported and output parent is not private')
    require(not os.path.lexists(target),
            'Destination already exists; preserved. Choose a new --output.')
    os.rename(source, target)


def write_file(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())


def publish(target, writer):
    target = Path(os.path.abspath(target))
    parent = safe_directory(target.parent)
    require(not os.path.lexists(target), 'Destination already exists; preserved. Choose a new --output.')
    temporary = Path(tempfile.mkdtemp(prefix='.' + target.name + '.tmp-', dir=parent))
    try:
        writer(temporary)
        for directory in [temporary, *sorted(p for p in temporary.rglob('*') if p.is_dir())]:
            os.chmod(directory, 0o755)
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        rename_new(temporary, target)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


def extract_files(files, output):
    def writer(temporary):
        for name, (data, mode) in sorted(files.items()):
            write_file(temporary / ROOT / relative_name(name), data, mode)
    publish(output, writer)


def stage(files, package, output):
    files = dict(files)
    package = dict(package, schema_version=2, files=records(files))
    files['PACKAGE.json'] = (json_bytes(package), 0o644)
    blob = make_archive(files, package['source_date_epoch'])
    manifest = outer_manifest(blob, files)
    verify_bytes(blob, manifest)
    def writer(temporary):
        for name, (data, mode) in sorted(files.items()):
            write_file(temporary / ROOT / name, data, mode)
        write_file(temporary / ARCHIVE, blob, 0o644)
        write_file(temporary / 'manifest.json', json_bytes(manifest), 0o644)
        actual = {str(p.relative_to(temporary / ROOT)): (read_regular(p), stat.S_IMODE(p.stat().st_mode))
                  for p in (temporary / ROOT).rglob('*') if p.is_file()}
        for name in sorted(set(files) | set(actual)):
            require(name in files and name in actual,
                    'Staging tree differs from payload: missing or unexpected entry ' + name)
            require(actual[name][1] == files[name][1],
                    'Staging tree differs from payload: file mode ' + name)
            require(actual[name][0] == files[name][0],
                    'Staging tree differs from payload: bytes ' + name)
        verify_bytes(read_regular(temporary / ARCHIVE), parse_json(read_regular(temporary / 'manifest.json')))
    publish(output, writer)
    return manifest
