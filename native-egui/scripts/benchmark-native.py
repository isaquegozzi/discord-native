#!/usr/bin/env python3
"""Isolated native idle benchmark; no account actions or browser automation."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import queue
import re
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time

PROJECT = Path(__file__).resolve().parents[1]
WORKSPACE = PROJECT.parent
BASELINE = PROJECT.parent / 'benchmark-support'
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASELINE))
from benchmark_core import summarize
from memory_sampler import sample

FIELDS = {'mode', 'width', 'height', 'dpr', 'rendered', 'network', 'messages',
          'retained_messages', 'retained_content_bytes', 'repaint_count', 'voice_device_active'}
MARKERS = ('NATIVE_READY', 'NATIVE_DONE')
SUPPORTED_DPRS = (1, 1.25, 1.5, 1.75, 2)
BROWSER = re.compile(r'webkit|javascriptcore|chromium|electron|libcef|libxul|libmozjs|libqt[56]webengine', re.I)


def finite_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def valid_dpr(value):
    return finite_number(value) and value in SUPPORTED_DPRS


def validate_marker(value, mode, network, expected_dpr=1, expected_size=(1100, 760)):
    errors = []
    expected_fields = FIELDS | ({'protocol_load'} if mode == 'protocol-load' else set())
    if not isinstance(value, dict) or set(value) != expected_fields:
        return ['marker_schema']
    if mode == 'protocol-load':
        expected = dict(schema_version=2, guilds=150, channels=3000, dms=1, dave_native=True, dave_mls_loaded=True, opus_samples=1920, relationships=2048, presences=2048, pins=50)
        actual=value.get('protocol_load')
        if not isinstance(actual,dict) or actual != expected or any(type(actual.get(k)) is not type(v) for k,v in expected.items()):
            errors.append('protocol_load_incomplete')
    if value['mode'] != mode or value['network'] != network:
        errors.append('workload_or_network')
    if not all(finite_number(value[k]) for k in ('width', 'height', 'dpr')) or (
            value['width'], value['height'], value['dpr']) != (*expected_size, expected_dpr) or not valid_dpr(expected_dpr):
        errors.append('geometry')
    if value['rendered'] is not True or value['voice_device_active'] is not False:
        errors.append('blank_or_voice_active')
    for key in ('messages', 'retained_messages', 'retained_content_bytes', 'repaint_count'):
        if type(value[key]) is not int or value[key] < 0:
            errors.append('invalid_' + key)
    if errors:
        return errors
    if (value['messages'], value['retained_messages']) != ((10000, 512) if mode in ('demo','protocol-load') else (0, 0)):
        errors.append('message_counts')
    if (mode in ('demo','protocol-load') and value['retained_content_bytes'] == 0) or (
            mode == 'login' and value['retained_content_bytes'] != 0):
        errors.append('retained_content_bytes')
    if value['repaint_count'] < 3:
        errors.append('preceding_frame_count')
    return errors


def parse_marker(line):
    """Keep only protocol data, never arbitrary stdout or malformed payload text."""
    key, separator, payload = line.partition('=')
    if key not in MARKERS or not separator:
        return None
    try:
        def unique_object(pairs):
            result = {}
            for name, value in pairs:
                if name in result:
                    raise ValueError('duplicate key')
                result[name] = value
            return result
        value = json.loads(payload, object_pairs_hook=unique_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite')))
    except (ValueError, RecursionError):
        return key, None
    return key, value


def library_basenames(text):
    """maps identifies mappings; smaps_rollup only supplies accounting."""
    names = set()
    for line in text.splitlines():
        fields = line.split(None, 5)
        if len(fields) == 6 and fields[5].startswith('/'):
            name = Path(fields[5].removesuffix(' (deleted)')).name
            if '.so' in name.lower() or BROWSER.search(name):
                names.add(name)
    return sorted(names)


def capture_libraries(pids):
    libraries, missing = set(), []
    for pid in pids:
        try:
            mappings = Path(f'/proc/{pid}/maps').read_text()
            if not mappings.strip():
                missing.append(pid)
            libraries.update(library_basenames(mappings))
        except (OSError, UnicodeError):
            missing.append(pid)
    return sorted(libraries), missing


def compiling():
    """Conservative guard: refuse GUI measurements during visible native builds."""
    for directory in Path('/proc').iterdir():
        if directory.name.isdigit():
            try:
                if (directory / 'comm').read_text().strip() in {
                        'cargo', 'rustc', 'rust-lld', 'cc1', 'cc1plus', 'cmake', 'ninja', 'make'}:
                    return True
            except OSError:
                pass
    return False


def capture_rollup(pid, destination):
    # Keep numeric memory accounting, never the mapping header with addresses.
    lines = Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines()
    values = [line for line in lines if re.fullmatch(r'[A-Za-z_]+:\s+\d+\s+kB', line)]
    if not any(line.startswith('Pss:') for line in values):
        raise OSError('Missing PSS accounting')
    destination.write_text('\n'.join(values) + '\n')


def idle_cpu(samples, ready, end, root_pid):
    points = [(s['elapsed_seconds'], p['cpu_seconds']) for s in samples
              if ready is not None and end is not None and ready <= s['elapsed_seconds'] <= end
              for p in s['processes'] if p['pid'] == root_pid]
    def percent(items):
        if len(items) < 2 or items[-1][0] - items[0][0] < 4:
            return None
        return round(100 * max(0, items[-1][1] - items[0][1]) /
                     (items[-1][0] - items[0][0]), 3)
    return {'steady_percent_one_core': percent(points),
            'final_5s_percent_one_core': percent([p for p in points if p[0] >= end - 5]) if end is not None else None}


def phase_metrics(samples, ready, end):
    phases = {'startup': [s for s in samples if ready is None or s['elapsed_seconds'] <= ready],
              'steady': [s for s in samples if ready is not None and end is not None and ready <= s['elapsed_seconds'] <= end],
              'final_5s': [s for s in samples if ready is not None and end is not None and max(ready, end - 5) <= s['elapsed_seconds'] <= end]}
    result = {}
    for name, points in phases.items():
        counters = {}
        for point in points:
            for process in point['processes']:
                key = (process['pid'], process['start_ticks'])
                counters.setdefault(key, []).append(process['cpu_seconds'])
        cpu_delta = sum(max(0, values[-1] - values[0]) for values in counters.values())
        result[name] = {'samples': len(points),
                        'sampled_cpu_delta_seconds': round(cpu_delta, 4) if points else None,
                        **{f'{metric}_{stat}_kib': fn(s[metric + '_kib'] for s in points) if points else None
                           for metric in ('pss', 'rss') for stat, fn in [('peak', max), ('median', statistics.median)]}}
    return result


def assess(ready_probe, final_probe, ready, end, samples, root_pid, mode, network,
           protocol_errors=(), maps_missing=False, browser_libraries=(), exit_code=0,
           timed_out=False, interrupted=False, build_overlap=False, expected_dpr=1,
           expected_size=(1100, 760)):
    reasons = list(protocol_errors)
    for label, value in [('ready', ready_probe), ('done', final_probe)]:
        reasons.extend(label + ':' + e for e in validate_marker(value, mode, network, expected_dpr, expected_size))
    if ready is None or end is None or not 29.5 <= end - ready <= 32:
        reasons.append('duration_not_30s')
    if not reasons:
        if any(ready_probe[k] != final_probe[k] for k in FIELDS - {'repaint_count'}):
            reasons.append('workload_changed')
        if final_probe['repaint_count'] < ready_probe['repaint_count']:
            reasons.append('repaint_count_decreased')
    if exit_code != 0 or timed_out or interrupted:
        reasons.append('exit_or_timeout_or_interruption')
    if build_overlap:
        reasons.append('build_overlap')
    if maps_missing:
        reasons.append('maps_unreadable_or_exited')
    if browser_libraries:
        reasons.append('browser_libraries_present')
    window = [s for s in samples if ready is not None and end is not None
              and ready <= s['elapsed_seconds'] <= end]
    if len(window) < 250 or not window or window[0]['elapsed_seconds'] > ready + .5 or window[-1]['elapsed_seconds'] < end - .5:
        reasons.append('missing_measurement_window')
    for s in samples:
        processes = s['processes']
        if s['processes_unreadable_or_exited'] or s['processes_observed'] != 1 or len(processes) != 1 or processes[0]['pid'] != root_pid:
            reasons.append('helper_or_missing_process')
            break
        if s['pss_kib'] <= 0 or s['rss_kib'] <= 0 or processes[0]['start_ticks'] <= 0:
            reasons.append('blank_memory_or_identity')
            break
    identities = {p['start_ticks'] for s in samples for p in s['processes'] if p['pid'] == root_pid}
    if len(identities) != 1:
        reasons.append('process_identity_changed_or_missing')
    intervals = [b['elapsed_seconds'] - a['elapsed_seconds'] for a, b in zip(window, window[1:])]
    if any(v > .5 or v <= 0 for v in intervals):
        reasons.append('sampling_gap')
    return sorted(set(reasons))


def run(args):
    if compiling():
        raise RuntimeError('Build active: wait for final compilation/tests before benchmarking.')
    binary = args.binary.resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError('Native executable is not ready.')
    if args.public_bootstrap:
        raise RuntimeError('Stage 4 automated measurements are offline or loopback only.')
    protocol_load = getattr(args, 'protocol_load', False)
    if protocol_load and not args.demo:
        raise RuntimeError('Protocol load requires offline demo.')
    expected_dpr = getattr(args, 'dpr', 1)
    expected_size = tuple(map(int, getattr(args, 'size', '1100x760').split('x')))
    if not valid_dpr(expected_dpr):
        raise RuntimeError('DPR must be one of 1, 1.25, 1.5, 1.75, 2.')
    mode = 'protocol-load' if protocol_load else 'demo' if args.demo else 'login'
    network = 'public-bootstrap' if args.public_bootstrap else 'offline'
    profiles = WORKSPACE / 'work/native-egui/profiles'
    bench = WORKSPACE / 'work/native-egui/bench'
    profiles.mkdir(parents=True, exist_ok=True)
    bench.mkdir(parents=True, exist_ok=True)
    profile = Path(tempfile.mkdtemp(prefix=mode + '-', dir=profiles))
    output = bench / (profile.name + '.json')
    env = dict(os.environ, XDG_CONFIG_HOME=str(profile / 'config'),
               XDG_CACHE_HOME=str(profile / 'cache'), XDG_DATA_HOME=str(profile / 'data'),
               WINIT_X11_SCALE_FACTOR=str(expected_dpr))
    flags = ['--benchmark'] + (['--demo'] if args.demo else []) + (['--protocol-load'] if protocol_load else [])
    if expected_size != (1100, 760):
        flags += ['--benchmark-size', f'{expected_size[0]}x{expected_size[1]}']
    events = queue.Queue(maxsize=32)
    protocol_overflow = threading.Event()
    samples, errors, libraries = [], [], set()
    maps_missing = timed_out = interrupted = build_overlap = False
    ready = end = None
    probes = {}
    rollup_path = output.with_suffix('.smaps_rollup.txt')
    rollup_captured = False
    start = time.monotonic()
    proc = subprocess.Popen([str(binary), *flags], env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, errors='replace', start_new_session=True)
    def reader():
        def enqueue(event):
            try:
                events.put_nowait(event)
            except queue.Full:
                protocol_overflow.set()
        # Bound retained protocol lines; discard all other output without persisting it.
        while True:
            line = proc.stdout.readline(16385)
            if not line:
                break
            if len(line) > 16384 or not line.endswith('\n'):
                while line and not line.endswith('\n'):
                    line = proc.stdout.readline(16385)
                enqueue(('protocol_error', None, time.monotonic() - start))
                continue
            parsed = parse_marker(line.rstrip('\r\n'))
            if parsed:
                enqueue((*parsed, time.monotonic() - start))
    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    previous_handlers = {}
    def stop(_signum, _frame):
        nonlocal interrupted
        interrupted = True
    for sig in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[sig] = signal.signal(sig, stop)
    next_sample = start
    next_build_check = start
    def drain():
        nonlocal ready, end
        while True:
            try:
                key, value, elapsed = events.get_nowait()
            except queue.Empty:
                break
            if key not in MARKERS:
                errors.append('invalid_stdout_protocol')
            elif key in probes:
                errors.append('duplicate_' + key)
            else:
                if key == 'NATIVE_DONE' and 'NATIVE_READY' not in probes:
                    errors.append('done_before_ready')
                if key == 'NATIVE_READY':
                    ready = elapsed
                else:
                    end = elapsed
                marker_errors = validate_marker(value, mode, network, expected_dpr, expected_size)
                errors.extend(key + ':' + e for e in marker_errors)
                # Do not persist unvalidated payloads, even from a local producer.
                probes[key] = value if not marker_errors else None
    forced_exit = False
    try:
        while not interrupted:
            drain()
            now = time.monotonic()
            if now - start > 85:
                timed_out = True
                break
            if now >= next_build_check:
                build_overlap |= compiling()
                next_build_check = now + 1
                if build_overlap:
                    break
            if proc.poll() is not None:
                thread.join(timeout=1)
                drain()
                break
            if end is not None:
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    forced_exit = True
                thread.join(timeout=.2)
                drain()
                break
            if ready is not None and not rollup_captured:
                try:
                    capture_rollup(proc.pid, rollup_path)
                    rollup_captured = True
                except OSError:
                    errors.append('smaps_snapshot_unavailable')
            observation = sample(proc.pid, 'native-shell')
            observation['elapsed_seconds'] = time.monotonic() - start
            names, missing = capture_libraries([proc.pid] + [p['pid'] for p in observation['processes'] if p['pid'] != proc.pid])
            if missing or not observation['processes']:
                # A natural close can fall between poll(), smaps and maps reads.
                # Reconcile the producer's terminal marker before calling this
                # final incomplete observation a missing/helper process.
                thread.join(timeout=.2)
                drain()
                if end is not None and observation['elapsed_seconds'] >= end and proc.poll() == 0:
                    break
            samples.append(observation)
            libraries.update(names)
            maps_missing |= bool(missing)
            next_sample += .1
            time.sleep(max(0, next_sample - time.monotonic()))
    finally:
        if proc.poll() is None:
            forced_exit = True
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
        thread.join(timeout=1)
        drain()
        proc.stdout.close()
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
    if forced_exit:
        errors.append('did_not_close_naturally')
    if protocol_overflow.is_set():
        errors.append('protocol_overflow')
    browser_libraries = sorted(n for n in libraries if BROWSER.search(n))
    reasons = assess(probes.get('NATIVE_READY'), probes.get('NATIVE_DONE'), ready, end,
                     samples, proc.pid, mode, network, errors, maps_missing, browser_libraries,
                     proc.returncode, timed_out, interrupted, build_overlap, expected_dpr, expected_size)
    metrics = summarize(samples, ready, end)
    cpu = idle_cpu(samples, ready, end, proc.pid)
    threshold = 220 if args.demo else 150
    ram_eligible = not reasons
    measured = metrics['final_5s_median_tree_pss_kib']
    cpu_pass = ram_eligible and cpu['steady_percent_one_core'] is not None and cpu['final_5s_percent_one_core'] is not None and max(cpu.values()) <= args.idle_cpu_percent
    result = {
        'protocol': 'native-egui-idle-30s-v2', 'kind': 'native-shell', 'mode': mode,
        'network': network, 'expected_dpr': expected_dpr, 'expected_size': expected_size,
        'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
        'profile': str(profile), 'flags': flags, 'sampling_target_ms': 100,
        'ready_at_seconds': ready, 'end_at_seconds': end,
        'ready_probe': probes.get('NATIVE_READY'), 'final_probe': probes.get('NATIVE_DONE'),
        'exit_code': proc.returncode, 'timed_out': timed_out, 'interrupted': interrupted,
        'build_overlap': build_overlap, 'ram_eligible': ram_eligible, 'ineligibility_reasons': reasons,
        'libraries': sorted(libraries), 'browser_libraries': browser_libraries,
        'browser_libraries_absent_observed': not maps_missing and bool(libraries) and not browser_libraries,
        'smaps_rollup_snapshot': str(rollup_path) if rollup_captured else None,
        'metrics': metrics, 'phase_metrics': phase_metrics(samples, ready, end),
        'idle_cpu': cpu, 'idle_cpu_threshold_percent_one_core': args.idle_cpu_percent,
        'idle_cpu_pass': cpu_pass, 'ram_threshold_mib': threshold,
        'ram_threshold_metric': 'final_5s_median_tree_pss_kib',
        'ram_threshold_pass': ram_eligible and measured is not None and measured < threshold * 1024,
        'samples': samples,
        'readiness_evidence': {'authority': 'own application source and separately verified native captures', 'preceding_real_frames': 3,
                               'startup_stabilization_seconds': 1,
                               'marker_repaint_count_checked': True, 'gpu_presentation_measured_by_harness': False},
        'baseline_modules_sha256': {name: hashlib.sha256((BASELINE / name).read_bytes()).hexdigest()
                                    for name in ('benchmark_core.py', 'memory_sampler.py')},
        'limitations': ['Offline login/demo and synthetic protocol/MLS load are distinct from an authenticated Discord workload.',
                       'rendered and preceding GPU frames depend on the producer contract; stdout is not visual proof.',
                       'Process/maps polling can miss helpers and libraries with lifetimes shorter than 100 ms.',
                       'PSS shares mapped pages; summed RSS double counts shared mappings.',
                       'CPU is sampled process time, expressed relative to one core, not full-system CPU.',
                       'Idle CPU threshold is a harness policy, not a Discord compatibility guarantee.']}
    result['eligible'] = ram_eligible
    output.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
    print(json.dumps({'output': str(output), 'ram_eligible': ram_eligible, 'reasons': reasons,
                      'ram_threshold_pass': result['ram_threshold_pass'], 'idle_cpu_pass': cpu_pass}))
    return 0 if ram_eligible and result['ram_threshold_pass'] and cpu_pass else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', type=Path,
                        default=WORKSPACE / 'work/native-egui/target/release/discord-native-egui')
    parser.add_argument('--dpr', type=float, default=1,
                        help='Required measured scale: 1, 1.25, 1.5, 1.75, 2; checks both markers.')
    parser.add_argument('--size', choices=['1100x760', '780x400'], default='1100x760',
                        help='Native benchmark viewport (regular or compact; both checked).')
    parser.add_argument('--demo', action='store_true')
    parser.add_argument('--protocol-load', action='store_true')
    parser.add_argument('--public-bootstrap', action='store_true')
    parser.add_argument('--idle-cpu-percent', type=float, default=5,
                        help='Maximum steady and final 5s CPU relative to one core (default 5%%).')
    args = parser.parse_args()
    if not valid_dpr(args.dpr):
        parser.error('--dpr must be one of 1, 1.25, 1.5, 1.75, 2')
    if not finite_number(args.idle_cpu_percent) or args.idle_cpu_percent <= 0:
        parser.error('--idle-cpu-percent must be finite and positive')
    try:
        return run(args)
    except (RuntimeError, OSError) as error:
        parser.exit(2, str(error) + '\n')


if __name__ == '__main__':
    raise SystemExit(main())
