#!/usr/bin/env python3
"""Inspect, stage, verify and safely extract existing Linux binaries offline.

Never builds, installs, starts, signs or publishes. Inspect is the default.
Packaging requires a producer baseline; runtime remains same-host and licenses
remain incomplete. See LINUX_PACKAGING_REPORT.md for guarantees and commands.
"""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zlib

from packaging.archive import (ARCHIVE, PackageError, extract_files, json_bytes,
                               parse_json, read_regular, require, sha, stage, verify_bytes)
from packaging.inventory import collect


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument('--stage', action='store_true', help='atomically create a new package directory')
    action.add_argument('--verify', type=Path, metavar='ARCHIVE', help='check gzip/tar, paths, metadata and every payload hash')
    parser.add_argument('--output', type=Path, help='new destination for --stage; existing destinations are preserved')
    parser.add_argument('--baseline', type=Path, help='producer JSON with runtime_source_commit and both program SHA-256/bytes')
    parser.add_argument('--source-date-epoch', type=int, help='fixed timestamp; otherwise SOURCE_DATE_EPOCH or 0')
    parser.add_argument('--manifest', type=Path, help='also compare the external manifest when verifying')
    parser.add_argument('--expect-sha256', help='trusted archive digest to check before parsing')
    parser.add_argument('--extract', type=Path, metavar='NEW_DIRECTORY', help='with --verify, atomically extract verified bytes')
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[2]
    try:
        if args.verify:
            require(not args.stage and args.output is None and args.baseline is None and args.source_date_epoch is None,
                    '--output/--baseline/--source-date-epoch apply only to input inspection/staging')
            blob = read_regular(args.verify)
            external = parse_json(read_regular(args.manifest)) if args.manifest else None
            files, package = verify_bytes(blob, external, args.expect_sha256)
            if args.extract:
                extract_files(files, args.extract)
            result = {'verified': True, 'archive_sha256': sha(blob), 'payload_files': len(files),
                      'external_manifest_verified': external is not None,
                      'trusted_digest_verified': args.expect_sha256 is not None,
                      'extracted': str(args.extract) if args.extract else None}
        else:
            require(not any((args.manifest, args.expect_sha256, args.extract)),
                    '--manifest/--expect-sha256/--extract require --verify ARCHIVE')
            require(args.output is None or args.stage, '--output requires --stage')
            epoch = args.source_date_epoch if args.source_date_epoch is not None else int(os.environ.get('SOURCE_DATE_EPOCH', '0'))
            require(0 <= epoch <= 0xffffffff, 'SOURCE_DATE_EPOCH must be an integer from 0 through 4294967295')
            baseline = args.baseline or root / 'work/packaging/INPUT_BASELINE.json'
            files, package = collect(root, baseline, epoch)
            if args.stage:
                identity = sha(json_bytes({'package': package, 'files': {k: sha(v[0]) for k, v in files.items()}}))[:16]
                output = args.output or root / 'work/packages' / ('linux-' + identity)
                manifest = stage(files, package, output)
                result = {'output': str(output), 'archive_sha256': manifest['archive']['sha256'],
                          'archive_bytes': manifest['archive']['bytes'], 'payload_files': len(manifest['files']),
                          'verified_before_publication': True}
            else:
                result = dict(package, payload_files=len(files) + 1,
                              source_snapshot_matches_declared_commit=parse_json(files['INVENTORY.json'][0])['source_snapshot']['snapshot_matches_declared_commit'])
        print(json_bytes(result).decode(), end='')
        return 0
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as error:
        print('package-linux: ' + str(error) + '\nNo successful package result was emitted; retry with stable inputs and a fresh destination.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
