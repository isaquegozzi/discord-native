"""No app launch, no profile access: synthetic eligibility/comparison tests."""
import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/compare-prefs-benchmarks.py'
spec = importlib.util.spec_from_file_location('compare_prefs_benchmarks', SCRIPT)
comparator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(comparator)


def run(sha, pss=100_000):
    return dict(
        protocol='native-egui-idle-30s-v2', mode='demo', network='offline',
        eligible=True, ram_eligible=True, ineligibility_reasons=[], exit_code=0,
        expected_dpr=2, expected_size=[1100, 760], flags=['--benchmark', '--demo'],
        binary_sha256=sha,
        metrics=dict(final_5s_median_tree_pss_kib=pss, peak_tree_pss_kib=pss + 1000,
                     peak_summed_rss_kib=pss + 8000, peak_processes=1),
        idle_cpu=dict(steady_percent_one_core=0.9, final_5s_percent_one_core=0.5),
        ready_probe=dict(repaint_count=12), final_probe=dict(repaint_count=14),
    )


class CompareTests(unittest.TestCase):
    def test_comparable_runs_report_deltas_not_raw_samples(self):
        before = run('a' * 64)
        after = run('b' * 64, pss=90_000)
        report = comparator.compare(before, after)
        self.assertEqual(report['measurements']['pss_final_5s_median_kib'],
                         dict(before=100_000, after=90_000, delta=-10_000, change_percent=-10.0))
        self.assertEqual(report['measurements']['idle_repaints_30s'],
                         dict(before=2, after=2, delta=0))
        self.assertNotIn('profile', report)

    def test_invalid_or_incomparable_artifacts_are_rejected(self):
        before = run('a' * 64)
        for mutation in (
            dict(ineligibility_reasons=['build_overlap']), dict(eligible=False),
            dict(network='public-bootstrap'), dict(mode='login'),
            dict(flags=['--benchmark']), dict(expected_dpr=1),
            dict(expected_size=[780, 400]), dict(binary_sha256='a' * 64),
            dict(metrics=dict(before['metrics'], final_5s_median_tree_pss_kib=None)),
            dict(idle_cpu=dict(before['idle_cpu'], steady_percent_one_core=float('nan'))),
        ):
            with self.subTest(mutation=mutation):
                with self.assertRaises(ValueError):
                    comparator.compare(before, run('b' * 64) | mutation)


if __name__ == '__main__':
    unittest.main()
