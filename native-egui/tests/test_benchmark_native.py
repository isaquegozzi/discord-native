"""Synthetic protocol and /proc fixtures; these tests never launch an app."""
import importlib.util
import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch
from types import SimpleNamespace

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/benchmark-native.py'
spec = importlib.util.spec_from_file_location('benchmark_native', SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def marker(mode='login', network='offline', **changes):
    return dict(mode=mode, width=1100, height=760, dpr=1, rendered=True,
                network=network, messages=10000 if mode == 'demo' else 0,
                retained_messages=512 if mode == 'demo' else 0,
                retained_content_bytes=4096 if mode == 'demo' else 0,
                repaint_count=3, voice_device_active=False) | changes


def samples():
    return [dict(elapsed_seconds=i / 10, pss_kib=100000, rss_kib=150000,
                 processes_observed=1, processes_unreadable_or_exited=0,
                 processes=[dict(pid=7, start_ticks=42, cpu_seconds=.1 + i * .0001,
                                 role='native-shell', pss_kib=100000, rss_kib=150000)])
            for i in range(311)]


def assess(**changes):
    params = dict(ready_probe=marker(), final_probe=marker(repaint_count=4), ready=1,
                  end=31, samples=samples(), root_pid=7, mode='login', network='offline')
    return bench.assess(**(params | changes))


class ContractTests(unittest.TestCase):
    def test_valid_workloads(self):
        self.assertEqual(assess(), [])
        self.assertEqual(bench.validate_marker(marker('demo'), 'demo', 'offline'), [])
        self.assertEqual(bench.validate_marker(marker(network='public-bootstrap'), 'login', 'public-bootstrap'), [])

    def test_protocol_load_requires_real_retained_mls_and_expected_schema(self):
        value=marker('demo')|dict(mode='protocol-load',protocol_load=dict(schema_version=2,guilds=150,channels=3000,dms=1,dave_native=True,dave_mls_loaded=True,opus_samples=1920,relationships=2048,presences=2048,pins=50))
        self.assertEqual(bench.validate_marker(value,'protocol-load','offline'),[])
        for changes in [dict(dave_mls_loaded=False),dict(dave_native=False),dict(guilds=59),dict(channels=True),dict(opus_samples=0),dict(relationships=0),dict(presences=True),dict(pins=0),dict(schema_version=1)]:
            bad=value|dict(protocol_load=value['protocol_load']|changes)
            self.assertIn('protocol_load_incomplete',bench.validate_marker(bad,'protocol-load','offline'))
        legacy=value|dict(protocol_load={k:v for k,v in value['protocol_load'].items() if k not in ('schema_version','relationships','presences','pins')})
        self.assertIn('protocol_load_incomplete',bench.validate_marker(legacy,'protocol-load','offline'))
        self.assertTrue(bench.validate_marker(value,'demo','offline'))

    def test_geometry_must_be_exact_and_numeric(self):
        for change in [dict(width=1099), dict(dpr=2), dict(dpr=True), dict(height=float('nan'))]:
            self.assertIn('geometry', bench.validate_marker(marker(**change), 'login', 'offline'))

    def test_compact_geometry_is_explicit_and_never_accepted_as_regular(self):
        compact = marker(width=780, height=400)
        self.assertEqual(bench.validate_marker(compact, 'login', 'offline', expected_size=(780, 400)), [])
        self.assertIn('geometry', bench.validate_marker(compact, 'login', 'offline'))
        self.assertEqual(assess(ready_probe=compact,
                                final_probe=marker(width=780, height=400, repaint_count=4),
                                expected_size=(780, 400)), [])
        self.assertIn('ready:geometry', assess(ready_probe=marker(),
                                             final_probe=marker(repaint_count=4),
                                             expected_size=(780, 400)))

    def test_explicit_scale_checks_ready_done_and_rejects_mismatch(self):
        for scale in (1, 1.25, 1.5, 1.75, 2):
            self.assertEqual(bench.validate_marker(marker(dpr=scale), 'login', 'offline', scale), [])
            self.assertEqual(assess(ready_probe=marker(dpr=scale), final_probe=marker(dpr=scale, repaint_count=4), expected_dpr=scale), [])
            self.assertTrue(assess(ready_probe=marker(dpr=scale), final_probe=marker(dpr=2 if scale != 2 else 1.5), expected_dpr=scale))
        for scale in (True, 0, -1, float('nan'), float('inf'), 1.1, 3):
            self.assertTrue(bench.validate_marker(marker(), 'login', 'offline', scale))

    def test_blank_voice_failed_pending_or_wrong_network(self):
        for change in [dict(rendered=False), dict(voice_device_active=True), dict(network='pending'),
                       dict(network='failed'), dict(network='public-bootstrap')]:
            self.assertTrue(bench.validate_marker(marker(**change), 'login', 'offline'))

    def test_frames_counts_and_retention(self):
        for change in [dict(repaint_count=2), dict(messages=True), dict(messages=-1),
                       dict(retained_messages=512), dict(retained_content_bytes=1)]:
            self.assertTrue(bench.validate_marker(marker(**change), 'login', 'offline'))
        self.assertTrue(bench.validate_marker(marker('demo', retained_messages=511), 'demo', 'offline'))
        self.assertTrue(bench.validate_marker(marker('demo', retained_content_bytes=0), 'demo', 'offline'))

    def test_protocol_rejects_duplicates_nonfinite_and_unknown_data(self):
        self.assertIsNone(bench.parse_marker('ordinary output'))
        for text in ['NATIVE_READY={"width":1,"width":2}', 'NATIVE_READY={"dpr":NaN}', 'NATIVE_READY=broken']:
            self.assertEqual(bench.parse_marker(text), ('NATIVE_READY', None))
        self.assertTrue(bench.validate_marker(marker(extra='not allowed'), 'login', 'offline'))

    def test_both_markers_duration_and_stable_workload(self):
        for change in [dict(final_probe=None), dict(ready_probe=None), dict(end=20), dict(end=35),
                       dict(final_probe=marker(width=1000)), dict(final_probe=marker(repaint_count=2))]:
            self.assertTrue(assess(**change))
        self.assertIn('workload_changed', assess(ready_probe=marker('demo'),
            final_probe=marker('demo', retained_content_bytes=5000), mode='demo'))

    def test_exit_helpers_missing_or_blank_memory_disqualify(self):
        for change in [dict(exit_code=1), dict(timed_out=True), dict(interrupted=True),
                       dict(maps_missing=True), dict(build_overlap=True), dict(browser_libraries=['libwebkit.so'])]:
            self.assertTrue(assess(**change))
        for key, value in [('processes_unreadable_or_exited', 1), ('processes_observed', 2), ('pss_kib', 0), ('rss_kib', 0)]:
            observations = samples()
            observations[100][key] = value
            self.assertTrue(assess(samples=observations))
        observations = samples()
        observations[50]['processes'].append(dict(pid=8, start_ticks=43, cpu_seconds=0))
        self.assertIn('helper_or_missing_process', assess(samples=observations))
        observations = samples()
        observations[50]['processes'] = []
        self.assertIn('helper_or_missing_process', assess(samples=observations))

    def test_sparse_gapped_or_replaced_process_disqualifies(self):
        self.assertIn('missing_measurement_window', assess(samples=samples()[::2]))
        observations = samples()
        del observations[100:106]
        self.assertIn('sampling_gap', assess(samples=observations))
        observations = samples()
        observations[150]['processes'][0]['start_ticks'] = 99
        self.assertIn('process_identity_changed_or_missing', assess(samples=observations))

    def test_maps_basenames_browser_detection_and_deleted_mapping(self):
        names = bench.library_basenames('''7-8 r-xp 0 00:00 1 /private/path/libEGL.so.1
8-9 r-xp 0 00:00 1 /another/libwebkit2gtk-4.1.so.0 (deleted)
9-a rw-p 0 00:00 0 [heap]
a-b r-xp 0 00:00 1 /private/path/libEGL.so.1
b-c r-xp 0 00:00 1 /bin/native-app
''')
        self.assertEqual(names, ['libEGL.so.1', 'libwebkit2gtk-4.1.so.0'])
        self.assertTrue(bench.BROWSER.search(names[1]))
        self.assertFalse(bench.BROWSER.search(names[0]))
        with patch.object(Path, 'read_text', side_effect=FileNotFoundError):
            self.assertEqual(bench.capture_libraries([7]), ([], [7]))
        with patch.object(Path, 'read_text', return_value=''):
            self.assertEqual(bench.capture_libraries([7]), ([], [7]))

    def test_cpu_and_phase_metrics_exclude_startup_from_idle(self):
        observations = samples()
        cpu = bench.idle_cpu(observations, 1, 31, 7)
        self.assertAlmostEqual(cpu['steady_percent_one_core'], .1)
        self.assertAlmostEqual(cpu['final_5s_percent_one_core'], .1)
        phases = bench.phase_metrics(observations, 1, 31)
        self.assertEqual(phases['final_5s']['samples'], 51)
        self.assertEqual(phases['steady']['rss_peak_kib'], 150000)
        self.assertEqual(phases['startup']['samples'], 11)
        self.assertIsNone(bench.idle_cpu([], None, None, 7)['steady_percent_one_core'])

    def test_frozen_modules_are_imported_in_place(self):
        self.assertEqual(Path(sys.modules['benchmark_core'].__file__).resolve().parent, bench.BASELINE)
        self.assertEqual(Path(sys.modules['memory_sampler'].__file__).resolve().parent, bench.BASELINE)
        self.assertTrue(sys.dont_write_bytecode)

    def test_public_bootstrap_cannot_launch_in_stage4(self):
        args=SimpleNamespace(binary=Path(sys.executable),public_bootstrap=True)
        with patch.object(bench, 'compiling', return_value=False), patch.object(bench.subprocess,'Popen') as launch:
            with self.assertRaisesRegex(RuntimeError,'offline or loopback'):
                bench.run(args)
            launch.assert_not_called()

    def test_invalid_scale_never_launches(self):
        with patch.object(bench, 'compiling', return_value=False), patch.object(bench.subprocess, 'Popen') as launch:
            for scale in (0, True, 2.5, float('inf')):
                with self.assertRaisesRegex(RuntimeError, 'DPR'):
                    bench.run(SimpleNamespace(binary=Path(sys.executable), public_bootstrap=False,
                                              protocol_load=False, demo=False, dpr=scale))
            launch.assert_not_called()

    def test_build_guard_never_launches(self):
        with patch.object(bench, 'compiling', return_value=True), patch.object(bench.subprocess, 'Popen') as launch:
            with self.assertRaisesRegex(RuntimeError, 'Build active'):
                bench.run(SimpleNamespace())
            launch.assert_not_called()

    def test_full_collector_with_simulated_clock_and_process(self):
        """Exercise launch API, scheduling, markers, profile isolation and JSON output."""
        clock = SimpleNamespace(now=0.0)
        scenario = SimpleNamespace(close_race=False, dpr=1)
        class Process:
            pid = 7
            returncode = None
            stdout = io.StringIO('')
            def poll(self):
                return self.returncode
            def wait(self, timeout):
                clock.now = max(clock.now, 31.1)
                self.returncode = 0
                return 0
        process = Process()
        class TimedQueue:
            ready = done = False
            def get_nowait(self):
                if clock.now >= 1 and not self.ready:
                    self.ready = True
                    return 'NATIVE_READY', marker(dpr=scenario.dpr), 1.0
                if clock.now >= 31 and not self.done:
                    self.done = True
                    return 'NATIVE_DONE', marker(dpr=scenario.dpr, repaint_count=4), 31.0
                raise bench.queue.Empty
        class NoThread:
            def __init__(self, **kwargs):
                pass
            def start(self):
                pass
            def join(self, **kwargs):
                pass
        def fake_sleep(seconds):
            clock.now += max(seconds, .00001)
        def observation(pid, role):
            point = samples()[0]
            if scenario.close_race and clock.now >= 30.9:
                clock.now += .2
                process.returncode = 0
                point.update(processes=[], processes_observed=0,
                             processes_unreadable_or_exited=1, pss_kib=0, rss_kib=0)
                return point
            point['processes'][0]['cpu_seconds'] = .1 + clock.now * .001
            point['processes'][0]['role'] = role
            return point
        with tempfile.TemporaryDirectory(prefix='native-harness-test-') as directory:
            root = Path(directory)
            binary = root / 'synthetic-binary'
            binary.write_bytes(b'not executed')
            binary.chmod(0o700)
            args = SimpleNamespace(binary=binary, demo=False, public_bootstrap=False, idle_cpu_percent=5)
            with contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(bench, 'WORKSPACE', root))
                stack.enter_context(patch.object(bench, 'compiling', return_value=False))
                launch = stack.enter_context(patch.object(bench.subprocess, 'Popen', return_value=process))
                stack.enter_context(patch.object(bench.threading, 'Thread', NoThread))
                stack.enter_context(patch.object(bench.queue, 'Queue', return_value=TimedQueue()))
                stack.enter_context(patch.object(bench.time, 'monotonic', side_effect=lambda: clock.now))
                stack.enter_context(patch.object(bench.time, 'sleep', side_effect=fake_sleep))
                stack.enter_context(patch.object(bench, 'sample', side_effect=observation))
                stack.enter_context(patch.object(bench, 'capture_libraries', return_value=(['libEGL.so.1'], [])))
                stack.enter_context(patch.object(bench, 'capture_rollup', side_effect=lambda pid,path:path.write_text('Pss: 75000 kB\nRss: 150000 kB\n')))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(bench.run(args), 0)
                    # The app exits while /proc is being sampled, but DONE is
                    # already in flight. This must not invent a helper process.
                    clock.now = 0.0
                    scenario.close_race = True
                    process.returncode = None
                    process.stdout = io.StringIO('')
                    bench.queue.Queue.return_value = TimedQueue()
                    self.assertEqual(bench.run(args), 0)
                    clock.now = 0.0
                    scenario.close_race = False
                    scenario.dpr = args.dpr = 2
                    process.returncode = None
                    process.stdout = io.StringIO('')
                    bench.queue.Queue.return_value = TimedQueue()
                    self.assertEqual(bench.run(args), 0)
            calls = launch.call_args_list
            reports = list((root / 'work/native-egui/bench').glob('*.json'))
            self.assertEqual(len(reports), 3)
            self.assertEqual(len(calls), 3)
            # Directory iteration order is unspecified (notably on NTFS). Put
            # DPR1 first deliberately: it must not be paired with the last
            # launch, which used DPR2 and a different isolated profile.
            results = sorted((json.loads(report.read_text()) for report in reports),
                             key=lambda result: result['expected_dpr'])
            self.assertEqual([result['expected_dpr'] for result in results], [1, 1, 2])
            by_config = {str(Path(result['profile']) / 'config'): result for result in results}
            self.assertEqual(len(by_config), 3)
            self.assertEqual({call.kwargs['env']['XDG_CONFIG_HOME'] for call in calls}, set(by_config))
            for call in calls:
                result = by_config[call.kwargs['env']['XDG_CONFIG_HOME']]
                self.assertEqual(float(call.kwargs['env']['WINIT_X11_SCALE_FACTOR']), result['expected_dpr'])
                self.assertEqual(call.args[0], [str(binary), '--benchmark'])
                self.assertTrue(result['ram_eligible'])
                self.assertTrue(result['ram_threshold_pass'])
                self.assertTrue(result['idle_cpu_pass'])
                self.assertTrue(result['browser_libraries_absent_observed'])
                self.assertEqual(Path(result['smaps_rollup_snapshot']).read_text(),'Pss: 75000 kB\nRss: 150000 kB\n')
                self.assertEqual(result['metrics']['window_duration_seconds'], 30)
                self.assertEqual(result['samples'][0]['processes'][0]['role'], 'native-shell')
                self.assertEqual(result['readiness_evidence']['preceding_real_frames'], 3)


if __name__ == '__main__':
    unittest.main()
