import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

SIM = Path('/tmp/lg_sim_scenario.json')
BASE = os.environ.get('LG_BASE_URL', 'http://127.0.0.1:8000')
GAP = float(os.environ.get('LG_PACE', '1.0'))
SHOWN = []


def line(text=''):
    print(text, flush=True)


def api(path, method='GET', body=None):
    data = None if body is None else json.dumps(body).encode('utf-8')
    request = urllib.request.Request(BASE + path, data=data, method=method, headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=240) as response:
        return json.loads(response.read().decode('utf-8'))


def write_sim(metrics, logs, processes, service):
    SIM.write_text(json.dumps({'enabled': True, 'metrics': metrics, 'logs': logs, 'processes': processes, 'service_info': service}, ensure_ascii=False), encoding='utf-8')


def clear_sim():
    if SIM.exists():
        SIM.unlink()


def normal_state():
    return (
        {'cpu_percent': 12.0, 'ram_percent': 24.0, 'disk_percent': 38.0},
        ['systemd[1]: Started Daily apt upgrade and clean activities.'],
        [{'pid': 812, 'name': 'bash', 'cpu_percent': 1.0, 'memory_percent': 0.4, 'memory_mb': 8.0}],
        {'service': 'nginx', 'status': 'active', 'is_running': True},
    )


def run_state(title, subtitle, cycles, gap, metrics, logs, processes, service):
    line('')
    line('-' * 64)
    line(title)
    line(subtitle)
    write_sim(metrics, logs, processes, service)
    time.sleep(gap)
    rounds = []
    for _ in range(cycles):
        rounds.append(api('/runner/step', 'POST', {}))
        time.sleep(gap)
    analyzed = None
    suppressed = None
    for item in rounds:
        report = item.get('ai_report') or {}
        if str(report.get('mode')) in ('ollama', 'fallback') and analyzed is None:
            analyzed = item
        if item.get('ai_suppressed') and suppressed is None:
            suppressed = item
    result = analyzed or rounds[-1]
    payload = result.get('payload') or {}
    report = result.get('ai_report') or {}
    sources = payload.get('triggered_sources') or []
    severity = str(payload.get('severity'))
    line('  Reading: severity ' + severity + ' | sources: ' + (', '.join(sources) if sources else 'none'))
    if analyzed:
        line('  Model: ' + str(report.get('model_name')) + ' | mode: ' + str(report.get('mode')) + ' | latency: ' + str(report.get('latency_ms')) + ' ms')
        line('  Diagnosis: ' + str(report.get('summary')))
        line('  Suggested commands: ' + str(report.get('recommended_action')))
        if suppressed:
            line('  After the first analysis the following cycles in this state were suppressed (cooldown) so the same analysis is not repeated.')
    elif suppressed:
        line('  This state will not reach the model: the same alert was analysed already and is still in cooldown (' + str(suppressed.get('ai_suppressed')) + ').')
    elif str(report.get('mode')) == 'skipped':
        line('  No alert in this state, so there is no model call at all.')
    else:
        line('  This state is still below the required streak, so it will not reach the model right now.')
    if sources:
        SHOWN.append((title, severity, ', '.join(sources), 'analysed' if analyzed else 'no model call'))
    return result


def main():
    line('')
    line('LinuxGuard AI - walkthrough of every state')
    line('Keep the dashboard open on ' + BASE + ' so you see the same state change with every step.')
    try:
        health = api('/health')
    except Exception as error:
        line('Cannot reach the backend on ' + BASE + ' (' + str(error) + ').')
        line('Start the server first from inside apps: python3 -m uvicorn backend.main:app --host 0.0.0.0 --port 8000')
        return 1
    line('Server is up. Cycles so far: ' + str(health.get('total_cycles')) + ' | dedup cooldown: ' + str(health.get('dedup_cooldown_sec')) + ' s')
    probe = api('/observe')
    service_state = str(((probe.get('evidence') or {}).get('service') or {}).get('severity'))
    if service_state == 'ignored':
        line('Note: service monitoring is off on this server, so the service-down state will be observed but will not alert. To enable it start the server with MONITOR_NGINX_SERVICE=true ALERT_ON_NGINX_DOWN=true')
    metrics, logs, processes, service = normal_state()
    run_state('1) Normal state', 'Everything below its threshold: no alert and no model call.', 1, GAP, metrics, logs, processes, service)
    run_state('2) CPU in the warning zone - 82%', 'High usage but not critical, and the alert needs 3 readings in a row.', 3, 2.2,
              {'cpu_percent': 82.0, 'ram_percent': 24.0, 'disk_percent': 38.0}, logs,
              [{'pid': 4211, 'name': 'stress-ng', 'cpu_percent': 74.0, 'memory_percent': 2.1, 'memory_mb': 41.0}], service)
    run_state('3) CPU in the critical zone - 96%', 'Same state but worse: the process burning the CPU is stress-ng.', 3, 2.2,
              {'cpu_percent': 96.0, 'ram_percent': 26.0, 'disk_percent': 38.0}, logs,
              [{'pid': 4211, 'name': 'stress-ng', 'cpu_percent': 88.0, 'memory_percent': 2.4, 'memory_mb': 46.0}], service)
    run_state('4) RAM in the warning zone - 85%', 'Memory is getting close to its limit, and the alert needs 3 readings.', 3, 2.2,
              {'cpu_percent': 14.0, 'ram_percent': 85.0, 'disk_percent': 38.0}, logs,
              [{'pid': 5512, 'name': 'chrome', 'cpu_percent': 6.0, 'memory_percent': 41.5, 'memory_mb': 900.0}], service)
    run_state('5) RAM in the critical zone - 95%', 'Memory is about to fall over, and the browser is what is holding it.', 3, 2.2,
              {'cpu_percent': 18.0, 'ram_percent': 95.0, 'disk_percent': 38.0}, logs,
              [{'pid': 5512, 'name': 'chrome', 'cpu_percent': 9.0, 'memory_percent': 55.0, 'memory_mb': 1200.0}], service)
    run_state('6) Disk in the warning zone - 84%', 'Space is running out, and here the alert needs 2 readings, not 3.', 2, 5.2,
              {'cpu_percent': 11.0, 'ram_percent': 30.0, 'disk_percent': 84.0}, logs, processes, service)
    run_state('7) Disk in the critical zone - 94%', 'The disk is nearly full, which is what stops services afterwards.', 2, 5.2,
              {'cpu_percent': 12.0, 'ram_percent': 32.0, 'disk_percent': 94.0}, logs, processes, service)
    run_state('8) Repeated errors in the logs', 'The word error and a segfault are enough for an alert from the first reading.', 1, 2.0,
              {'cpu_percent': 15.0, 'ram_percent': 34.0, 'disk_percent': 40.0},
              ['kernel: segfault at 0000000000000000 ip 00007f', 'sshd[912]: error: kex protocol error', 'systemd[1]: failed to start session-3.scope'],
              processes, service)
    run_state('9) Service down - nginx', 'The service is not running, and the alert needs 2 readings so a momentary blip does not raise it.', 2, 2.2,
              {'cpu_percent': 8.0, 'ram_percent': 22.0, 'disk_percent': 44.0}, logs, processes,
              {'service': 'nginx', 'status': 'inactive', 'is_running': False})
    run_state('10) Unknown service state', 'The system cannot read the service state at all, and that is neither an alert nor a success.', 2, 2.2,
              {'cpu_percent': 9.0, 'ram_percent': 23.0, 'disk_percent': 44.0}, logs, processes,
              {'service': 'nginx', 'status': 'unknown', 'is_running': False})
    run_state('11) More than one problem at once', 'CPU and RAM and logs together: severity takes the highest and every source is recorded.', 3, 2.2,
              {'cpu_percent': 93.0, 'ram_percent': 96.0, 'disk_percent': 45.0},
              ['kernel: out of memory: killed process 5512 (chrome)'],
              [{'pid': 5512, 'name': 'chrome', 'cpu_percent': 91.0, 'memory_percent': 55.0, 'memory_mb': 1200.0}], service)
    metrics, logs, processes, service = normal_state()
    run_state('12) Recovery', 'Everything is back to normal: severity clears and the counters start over.', 2, 2.2, metrics, logs, processes, service)
    clear_sim()
    api('/runner/step', 'POST', {})
    line('')
    line('=' * 64)
    line('Summary')
    for title, severity, sources, ai in SHOWN:
        line('  ' + title + ' | severity: ' + severity + ' | sources: ' + sources + ' | ' + ai)
    line('')
    line('Sim file deleted, the system is reading the real machine again.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
