from pathlib import Path
import os

def sample(root_pid, root_role="rust-shell"):
    parents = {}
    stats = {}
    for directory in Path('/proc').iterdir():
        if not directory.name.isdigit():
            continue
        try:
            # Stat's parent PID follows the command field, which may contain spaces.
            fields = (directory / 'stat').read_text().rsplit(')', 1)[1].split()
            parents[int(directory.name)] = int(fields[1])
            stats[int(directory.name)] = (int(fields[19]),int(fields[11])+int(fields[12]))
        except (OSError, ValueError, IndexError):
            continue
    owned = {root_pid}
    while True:
        more = {pid for pid, parent in parents.items() if parent in owned}
        if more.issubset(owned):
            break
        owned |= more
    rss = pss = observed = missing = 0
    details = []
    for pid in owned:
        try:
            metrics = {}
            for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines():
                if line.startswith(('Rss:', 'Pss:')):
                    key, value, *_ = line.split()
                    metrics[key] = int(value)
            rss += metrics.get('Rss:', 0)
            pss += metrics.get('Pss:', 0)
            observed += 1
            name = Path(f'/proc/{pid}/comm').read_text().strip()
            role = root_role if pid == root_pid else 'webkit-renderer' if name.startswith('WebKitWeb') else 'webkit-network' if name.startswith('WebKitNetwork') else 'graphics' if name.startswith('WebKitGPU') else 'helper'
            if root_role == 'electron-main' and pid != root_pid:
                # Inspect only this owned tree; retain role, never command-line values.
                arguments = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
                if b'--type=renderer' in arguments: role = 'electron-renderer'
                elif b'--type=gpu-process' in arguments: role = 'graphics'
                elif b'--utility-sub-type=network.mojom.NetworkService' in arguments: role = 'electron-network'
                elif b'--type=zygote' in arguments: role = 'electron-zygote'
                elif b'--type=utility' in arguments: role = 'electron-utility'
            start_ticks,cpu_ticks=stats.get(pid,(0,0))
            details.append({'pid': pid, 'name': name, 'role': role, 'pss_kib':metrics.get('Pss:',0), 'rss_kib':metrics.get('Rss:',0),
                            'start_ticks':start_ticks,'cpu_seconds':cpu_ticks/os.sysconf('SC_CLK_TCK')})
        except (OSError, ValueError):
            missing += 1
    return {'rss_kib': rss, 'pss_kib': pss, 'processes_observed': observed, 'processes_unreadable_or_exited': missing, 'processes':details}
