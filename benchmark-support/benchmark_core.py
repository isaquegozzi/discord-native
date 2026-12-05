"""Common 100 ms scheduler and process-tree metrics for isolated GUI benchmarks."""
import statistics
from memory_sampler import sample

def summarize(samples, ready, end):
    window=[s for s in samples if ready is not None and end is not None and ready<=s['elapsed_seconds']<=end]
    tail=[s for s in window if s['elapsed_seconds']>=end-5]
    intervals=[b['elapsed_seconds']-a['elapsed_seconds'] for a,b in zip(samples,samples[1:])]
    cpu={}
    for s in samples:
        for p in s['processes']:
            key=(p['pid'],p['start_ticks']);cpu[key]=max(cpu.get(key,0),p['cpu_seconds'])
    sorted_intervals=sorted(intervals)
    return {
      'startup_peak_pss_kib':max((s['pss_kib'] for s in samples if ready is None or s['elapsed_seconds']<=ready),default=0),
      'peak_tree_pss_kib':max((s['pss_kib'] for s in window),default=0),
      'median_tree_pss_kib':statistics.median(s['pss_kib'] for s in window) if window else None,
      'final_5s_median_tree_pss_kib':statistics.median(s['pss_kib'] for s in tail) if tail else None,
      'peak_summed_rss_kib':max((s['rss_kib'] for s in window),default=0),
      'peak_processes':max((s['processes_observed'] for s in window),default=0),
      'window_samples':len(window),
      'window_duration_seconds':round(end-ready,3) if ready is not None and end is not None else None,
      'sampled_tree_cpu_seconds':round(sum(cpu.values()),3),
      'median_sample_interval_ms':round(statistics.median(intervals)*1000,2) if intervals else None,
      'p95_sample_interval_ms':round(sorted_intervals[int((len(sorted_intervals)-1)*.95)]*1000,2) if intervals else None,
      'samples_with_unreadable_processes':sum(s['processes_unreadable_or_exited']>0 for s in window),
      'peak_sample':max(window,key=lambda s:s['pss_kib']) if window else None
    }

def geometry(probe):
    if not probe:return None
    return (probe.get('viewportWidth',probe.get('width')),probe.get('viewportHeight',probe.get('height')),probe.get('devicePixelRatio'))

def eligible(ready_probe,final_probe,ready,end):
    return bool(ready_probe and final_probe and ready is not None and end is not None
        and end-ready>=29.5
        and all(p.get('officialOrigin') and p.get('loginFormPresent') and p.get('documentReady') for p in [ready_probe,final_probe])
        and geometry(ready_probe)==geometry(final_probe))
