"""Adversarial archive/atomicity regression tests. Only synthetic files."""
import gzip
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from packaging import archive as a


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        scratch = Path(__file__).resolve().parents[3] / 'work/packaging'
        scratch.mkdir(parents=True, exist_ok=True)
        self.folder = tempfile.TemporaryDirectory(dir=scratch)
        self.root = Path(self.folder.name)
        self.files = {'run-native.sh': (b'#!/bin/sh\nexit 0\n', 0o755),
                      'LICENSES/test.txt': (b'synthetic license\n', 0o644)}
        self.package = {'source_date_epoch': 123456789}

    def tearDown(self):
        self.folder.cleanup()

    def payload(self):
        files = dict(self.files)
        files['PACKAGE.json'] = (a.json_bytes(dict(self.package, schema_version=2, files=a.records(files))), 0o644)
        return files

    def blob(self):
        return a.make_archive(self.payload(), self.package['source_date_epoch'])

    def altered(self, change):
        raw = gzip.decompress(self.blob())
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            entries = [(m, tar.extractfile(m).read() if m.isfile() else None) for m in tar]
        entries = change(entries)
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as tar:
            for member, data in entries:
                tar.addfile(member, io.BytesIO(data) if data is not None else None)
        return gzip.compress(stream.getvalue(), mtime=self.package['source_date_epoch'])

    def test_round_trip_and_external_manifest(self):
        blob = self.blob()
        files, package = a.verify_bytes(blob, a.outer_manifest(blob, self.payload()), a.sha(blob))
        self.assertEqual(files, self.payload())
        self.assertEqual(package['files'], a.records(self.files))

    def test_reproduction_ignores_file_order(self):
        self.assertEqual(self.blob(), a.make_archive(dict(reversed(list(self.payload().items()))), 123456789))

    def test_changed_epoch_changes_digest(self):
        self.assertNotEqual(a.sha(self.blob()), a.sha(a.make_archive(self.payload(), 123456790)))

    def test_payload_corruption_detected_without_external_manifest(self):
        def change(entries):
            return [(m, b'X' * len(data) if m.name.endswith('test.txt') else data) for m, data in entries]
        with self.assertRaisesRegex(a.PackageError, 'Payload differs'):
            a.verify_bytes(self.altered(change))

    def test_external_manifest_tampering(self):
        manifest = a.outer_manifest(self.blob(), self.payload())
        manifest['archive']['sha256'] = '0' * 64
        with self.assertRaisesRegex(a.PackageError, 'External manifest'):
            a.verify_bytes(self.blob(), manifest)

    def test_wrong_trusted_digest(self):
        with self.assertRaisesRegex(a.PackageError, 'SHA-256 mismatch'):
            a.verify_bytes(self.blob(), expected_sha='0' * 64)

    def test_duplicate_member_rejected(self):
        with self.assertRaisesRegex(a.PackageError, 'Duplicate tar'):
            a.verify_bytes(self.altered(lambda entries: entries + [entries[-1]]))

    def test_unsafe_paths(self):
        for name in ('../escape', '/absolute', 'discord-native/../escape', 'discord-native//a',
                     'discord-native/./a', 'discord-native/back\\slash', 'discord-native/new\nline'):
            with self.subTest(name=name):
                def change(entries):
                    entries[-1][0].name = name
                    return entries
                with self.assertRaises(a.PackageError):
                    a.verify_bytes(self.altered(change))

    def test_special_members(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE):
            with self.subTest(kind=kind):
                def change(entries):
                    member = entries[-1][0]
                    member.type, member.size, member.linkname = kind, 0, '../escape'
                    entries[-1] = (member, None)
                    return entries
                with self.assertRaisesRegex(a.PackageError, 'special tar'):
                    a.verify_bytes(self.altered(change))

    def test_mode_owner_and_mtime_tampering(self):
        for attribute, value in (('mode', 0o4755), ('uid', 1000), ('mtime', 12), ('uname', 'person')):
            with self.subTest(attribute=attribute):
                def change(entries):
                    setattr(entries[-1][0], attribute, value)
                    return entries
                with self.assertRaises(a.PackageError):
                    a.verify_bytes(self.altered(change))

    def test_extra_or_missing_members(self):
        with self.assertRaises(a.PackageError):
            a.verify_bytes(self.altered(lambda entries: entries[:-1]))
        def extra(entries):
            member = a.tar_header('discord-native/private.log', b'secret', 0o644, 123456789)
            return entries + [(member, b'secret')]
        with self.assertRaises(a.PackageError):
            a.verify_bytes(self.altered(extra))

    def test_gzip_corruption_truncation_and_concatenation(self):
        blob = self.blob()
        for invalid in (blob[:-5], blob + blob, blob + b'garbage'):
            with self.subTest(length=len(invalid)), self.assertRaises(a.PackageError):
                a.verify_bytes(invalid)
        corrupt = bytearray(blob)
        corrupt[-8] ^= 1
        import zlib
        with self.assertRaises(zlib.error):
            a.verify_bytes(bytes(corrupt))

    def test_hidden_tar_content_after_trailer(self):
        blob = gzip.compress(gzip.decompress(self.blob()) + b'hidden', mtime=123456789)
        with self.assertRaisesRegex(a.PackageError, 'trailer'):
            a.verify_bytes(blob)

    def test_extended_header_rejected(self):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.PAX_FORMAT) as tar:
            member = a.tar_header('discord-native', None, 0o755, 123456789)
            member.pax_headers = {'comment': 'hidden metadata'}
            tar.addfile(member)
        with self.assertRaisesRegex(a.PackageError, 'hidden tar'):
            a.verify_bytes(gzip.compress(stream.getvalue(), mtime=123456789))

    def test_duplicate_json_keys_rejected(self):
        with self.assertRaisesRegex(a.PackageError, 'Duplicate JSON'):
            a.parse_json(b'{"files":{},"files":{}}')

    def test_file_directory_collision(self):
        with self.assertRaisesRegex(a.PackageError, 'collision'):
            a.make_archive({'a': (b'x', 0o644), 'a/b': (b'y', 0o644)}, 0)

    def test_size_limit(self):
        with patch.object(a, 'MAX_BYTES', 1024):
            with self.assertRaises(a.PackageError):
                a.verify_bytes(self.blob())

    def test_regular_inputs_reject_links_and_fifo(self):
        source = self.root / 'source'
        source.write_bytes(b'known')
        link = self.root / 'link'
        link.symlink_to(source)
        with self.assertRaises(OSError):
            a.read_regular(link)
        directory_link = self.root / 'alias'
        directory_link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            a.read_regular(directory_link / 'source')
        fifo = self.root / 'fifo'
        os.mkfifo(fifo)
        with self.assertRaisesRegex(a.PackageError, 'regular file'):
            a.read_regular(fifo)
        self.assertEqual(a.read_regular(source), b'known')

    def test_stage_and_extraction_permissions_under_restrictive_umask(self):
        mask = os.umask(0o077)
        try:
            target = self.root / 'package'
            manifest = a.stage(self.files, self.package, target)
            files, _ = a.verify_bytes(a.read_regular(target / a.ARCHIVE), manifest)
            extracted = self.root / 'extracted'
            a.extract_files(files, extracted)
        finally:
            os.umask(mask)
        for name, (data, mode) in files.items():
            path = extracted / a.ROOT / name
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
        for path in extracted.rglob('*'):
            if path.is_dir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)

    def test_failure_rolls_back_partial_staging(self):
        target = self.root / 'failed'
        original = a.write_file
        calls = 0
        def fail(path, data, mode):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError('synthetic disk failure')
            original(path, data, mode)
        with patch.object(a, 'write_file', side_effect=fail):
            with self.assertRaisesRegex(OSError, 'disk failure'):
                a.stage(self.files, self.package, target)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.root.glob('.failed.tmp-*')), [])
        a.stage(self.files, self.package, target)
        self.assertTrue((target / a.ARCHIVE).is_file())

    def test_disk_corruption_blocks_publication(self):
        target = self.root / 'failed'
        original = a.write_file
        def corrupt(path, data, mode):
            original(path, data + b'bad' if path.name == a.ARCHIVE else data, mode)
        with patch.object(a, 'write_file', side_effect=corrupt):
            with self.assertRaises(a.PackageError):
                a.stage(self.files, self.package, target)
        self.assertFalse(target.exists())

    def test_staged_license_corruption_blocks_publication_without_weakening_inventory(self):
        target = self.root / 'wrong-payload'
        original = a.write_file
        def corrupt(path, data, mode):
            original(path, data + b'changed' if path.name == 'test.txt' else data, mode)
        with patch.object(a, 'write_file', side_effect=corrupt):
            with self.assertRaisesRegex(a.PackageError, 'Staging tree differs from payload: bytes LICENSES/test.txt'):
                a.stage(self.files, self.package, target)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.root.glob('.wrong-payload.tmp-*')), [])

    def test_no_replace_fallback_requires_private_parent_and_preserves_destination(self):
        parent = self.root / 'public'
        parent.mkdir(mode=0o755)
        source = parent / 'temporary'
        source.mkdir()
        target = parent / 'destination'
        parent.chmod(0o777)
        try:
            with self.assertRaisesRegex(a.PackageError, 'not private'):
                a.rename_new_private_parent(source, target)
            self.assertTrue(source.is_dir())
        finally:
            parent.chmod(0o755)
        target.mkdir()
        (target / 'keep').write_bytes(b'original')
        with self.assertRaisesRegex(a.PackageError, 'already exists'):
            a.rename_new_private_parent(source, target)
        self.assertEqual((target / 'keep').read_bytes(), b'original')

    def test_existing_target_and_race_preserved(self):
        target = self.root / 'occupied'
        target.mkdir()
        with self.assertRaises(a.PackageError):
            a.stage(self.files, self.package, target)
        self.assertEqual(list(target.iterdir()), [])
        target.rmdir()
        def writer(temporary):
            target.mkdir()
            (target / 'user-data').write_text('preserve')
        with self.assertRaisesRegex(a.PackageError, 'already exists'):
            a.publish(target, writer)
        self.assertEqual((target / 'user-data').read_text(), 'preserve')

    def test_symlink_output_parent_rejected(self):
        link = self.root / 'alias'
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(a.PackageError, 'real directory'):
            a.stage(self.files, self.package, link / 'target')

    def test_unexpected_profile_and_logs_are_not_packaged(self):
        target = self.root / 'package'
        (self.root / 'profile.json').write_text('synthetic private data')
        (self.root / 'debug.log').write_text('synthetic log')
        manifest = a.stage(self.files, self.package, target)
        self.assertEqual(set(manifest['files']), set(self.files) | {'PACKAGE.json'})


if __name__ == '__main__':
    unittest.main()
