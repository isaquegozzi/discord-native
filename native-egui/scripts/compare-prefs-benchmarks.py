#!/usr/bin/env python3
"""Compare two eligible isolated native app measurements; never run an app.

Use only JSON artifacts from benchmark-native.py. Refuse mismatched workloads,
invalidated sampling windows and unknown/missing metrics rather than print a
misleading improvement. No profiles, PIDs, messages or raw samples are copied.
"""
import argparse
import json
from pathlib import Path


METRICS = {
    'pss_final_5s_median_kib': ('metrics', 'final_5s_median_tree_pss_kib'),
    'pss_steady_peak_kib': ('metrics', 'peak_tree_pss_kib'),
    'rss_steady_peak_kib': ('metrics', 'peak_summed_rss_kib'),
    'processes_peak': ('metrics', 'peak_processes'),
    'cpu_steady_one_core_percent': ('idle_cpu', 'steady_percent_one_core'),
    'cpu_final_5s_one_core_percent': ('idle_cpu', 'final_5s_percent_one_core'),
}


def metric(run, path):
    obj = run
    for field in path:
        obj = obj[field]
    if type(obj) not in (int, float) or not (float('-inf') < obj < float('inf')):
        raise ValueError(f'missing/nonfinite metric: {path[-1]}')
    return obj


def compare(before, after):
    for label, run in [('before', before), ('after', after)]:
        if (run.get('protocol') != 'native-egui-idle-30s-v2'
                or run.get('eligible') is not True
                or run.get('ram_eligible') is not True
                or run.get('ineligibility_reasons') != []
                or run.get('exit_code') != 0):
            raise ValueError(f'{label} is not an eligible 30s run')
        if run.get('network') != 'offline':
            raise ValueError(f'{label} is not offline')
    for field in ('mode', 'network', 'expected_dpr', 'flags'):
        if before.get(field) != after.get(field):
            raise ValueError(f'incomparable workload: {field}')
    size_before = before.get('expected_size', [1100, 760])
    size_after = after.get('expected_size', [1100, 760])
    if size_before != size_after:
        raise ValueError('incomparable viewport size')
    first_sha = before.get('binary_sha256')
    second_sha = after.get('binary_sha256')
    if not all(isinstance(sha, str) and len(sha) == 64
               and all(c in '0123456789abcdef' for c in sha)
               for sha in (first_sha, second_sha)):
        raise ValueError('unidentified binary')
    if first_sha == second_sha:
        raise ValueError('identical binary hashes; no before/after comparison')
    rows = {}
    for name, path in METRICS.items():
        old, new = metric(before, path), metric(after, path)
        rows[name] = {
            'before': old,
            'after': new,
            'delta': round(new - old, 3),
            'change_percent': round(100 * (new - old) / old, 3) if old else None,
        }
    for name, run in [('before', before), ('after', after)]:
        ready = metric(run, ('ready_probe', 'repaint_count'))
        done = metric(run, ('final_probe', 'repaint_count'))
        rows.setdefault('idle_repaints_30s', {})[name] = done - ready
    rows['idle_repaints_30s']['delta'] = rows['idle_repaints_30s']['after'] - rows['idle_repaints_30s']['before']
    return {
        'mode': before['mode'], 'network': 'offline',
        'dpr': before['expected_dpr'], 'size': size_before,
        'before_sha256': first_sha, 'after_sha256': second_sha,
        'measurements': rows,
        'notice': 'PSS counts shared pages; RSS sums mappings. Hardware and competing load must still be controlled.',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        result = compare(json.loads(args.before.read_text()), json.loads(args.after.read_text()))
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        parser.exit(2, f'Comparison rejected: {exc}\n')
    data = json.dumps(result, indent=2, allow_nan=False) + '\n'
    if args.output:
        args.output.write_text(data)
    else:
        print(data, end='')


if __name__ == '__main__':
    main()
