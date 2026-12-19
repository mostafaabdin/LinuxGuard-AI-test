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
    line('  القراءة: الخطورة ' + severity + ' | المصادر: ' + (', '.join(sources) if sources else 'مفيش'))
    if analyzed:
        line('  الموديل: ' + str(report.get('model_name')) + ' | الوضع: ' + str(report.get('mode')) + ' | الوقت: ' + str(report.get('latency_ms')) + ' مللي ثانية')
        line('  التشخيص: ' + str(report.get('summary')))
        line('  الأوامر المقترحة: ' + str(report.get('recommended_action')))
        if suppressed:
            line('  بعد أول تحليل، اللفات اللي بعده في نفس الحالة اتكتمت (فترة التهدئة) عشان مايتكررش نفس التحليل.')
    elif suppressed:
        line('  الحالة دي مش هتوصل للموديل: نفس التنبيه اتحلل قبل كده ولسه في فترة التهدئة (' + str(suppressed.get('ai_suppressed')) + ').')
    elif str(report.get('mode')) == 'skipped':
        line('  مفيش تنبيه في الحالة دي، فمفيش استدعاء للموديل خالص.')
    else:
        line('  الحالة دي لسه تحت حد التكرار المطلوب، يعني مش هتوصل للموديل في اللحظة دي.')
    if sources:
        SHOWN.append((title, severity, ', '.join(sources), 'اتحلل' if analyzed else 'مش هتوصل للموديل'))
    return result


def main():
    line('')
    line('LinuxGuard AI - عرض كل الحالات')
    line('سيب الداشبورد مفتوح على ' + BASE + ' عشان تشوف نفس الحالة بتتغير مع كل خطوة.')
    try:
        health = api('/health')
    except Exception as error:
        line('مش قادر أوصل للباك اند على ' + BASE + ' (' + str(error) + ').')
        line('شغّل السيرفر الأول من جوه apps: python3 -m uvicorn backend.main:app --host 0.0.0.0 --port 8000')
        return 1
    line('السيرفر شغال. عدد اللفات اللي اتعملت لحد دلوقتي: ' + str(health.get('total_cycles')) + ' | فترة التهدئة: ' + str(health.get('dedup_cooldown_sec')) + ' ثانية')
    probe = api('/observe')
    service_state = str(((probe.get('evidence') or {}).get('service') or {}).get('severity'))
    if service_state == 'ignored':
        line('تنبيه: مراقبة الخدمة متقفلة على السيرفر ده، فحالة الخدمة الواقعة هتظهر كمشاهدة بس مش هتنبه. لو عايزها تنبه شغّل السيرفر بـ MONITOR_NGINX_SERVICE=true ALERT_ON_NGINX_DOWN=true')
    metrics, logs, processes, service = normal_state()
    run_state('1) الحالة الطبيعية', 'كل حاجة تحت الحدود، مفيش أي تنبيه ومفيش استدعاء للموديل.', 1, GAP, metrics, logs, processes, service)
    run_state('2) المعالج في منطقة التحذير - 82%', 'استهلاك عالي بس مش خطر، والتنبيه بيطلع بعد 3 قراءات ورا بعض.', 3, 2.2,
              {'cpu_percent': 82.0, 'ram_percent': 24.0, 'disk_percent': 38.0}, logs,
              [{'pid': 4211, 'name': 'stress-ng', 'cpu_percent': 74.0, 'memory_percent': 2.1, 'memory_mb': 41.0}], service)
    run_state('3) المعالج في منطقة الخطر - 96%', 'الحالة نفسها بس أخطر: العملية اللي بتحرق المعالج هي stress-ng.', 3, 2.2,
              {'cpu_percent': 96.0, 'ram_percent': 26.0, 'disk_percent': 38.0}, logs,
              [{'pid': 4211, 'name': 'stress-ng', 'cpu_percent': 88.0, 'memory_percent': 2.4, 'memory_mb': 46.0}], service)
    run_state('4) الرام في منطقة التحذير - 85%', 'الذاكرة بدأت تقرب من حدها، والتنبيه بعد 3 قراءات.', 3, 2.2,
              {'cpu_percent': 14.0, 'ram_percent': 85.0, 'disk_percent': 38.0}, logs,
              [{'pid': 5512, 'name': 'chrome', 'cpu_percent': 6.0, 'memory_percent': 41.5, 'memory_mb': 900.0}], service)
    run_state('5) الرام في منطقة الخطر - 95%', 'الذاكرة على وشها تقع، والمتصفح هو اللي واخدها.', 3, 2.2,
              {'cpu_percent': 18.0, 'ram_percent': 95.0, 'disk_percent': 38.0}, logs,
              [{'pid': 5512, 'name': 'chrome', 'cpu_percent': 9.0, 'memory_percent': 55.0, 'memory_mb': 1200.0}], service)
    run_state('6) الديسك في منطقة التحذير - 84%', 'المساحة بتخلص، والتنبيه هنا بعد قراءتين مش 3.', 2, 5.2,
              {'cpu_percent': 11.0, 'ram_percent': 30.0, 'disk_percent': 84.0}, logs, processes, service)
    run_state('7) الديسك في منطقة الخطر - 94%', 'الديسك قرب يتملى خالص، وده اللي بيوقف الخدمات بعد كده.', 2, 5.2,
              {'cpu_percent': 12.0, 'ram_percent': 32.0, 'disk_percent': 94.0}, logs, processes, service)
    run_state('8) أخطاء متكررة في اللوجز', 'كلمة error و segfault في اللوجز كفاية لتنبيه من أول قراءة.', 1, 2.0,
              {'cpu_percent': 15.0, 'ram_percent': 34.0, 'disk_percent': 40.0},
              ['kernel: segfault at 0000000000000000 ip 00007f', 'sshd[912]: error: kex protocol error', 'systemd[1]: failed to start session-3.scope'],
              processes, service)
    run_state('9) خدمة واقعة - nginx', 'الخدمة مش شغالة، والتنبيه بعد قراءتين عشان مايطلعش على تقلبة لحظية.', 2, 2.2,
              {'cpu_percent': 8.0, 'ram_percent': 22.0, 'disk_percent': 44.0}, logs, processes,
              {'service': 'nginx', 'status': 'inactive', 'is_running': False})
    run_state('10) حالة خدمة غير معروفة', 'النظام مش قادر يقرأ حالة الخدمة أصلاً، وده مش تنبيه ولا نجاح.', 2, 2.2,
              {'cpu_percent': 9.0, 'ram_percent': 23.0, 'disk_percent': 44.0}, logs, processes,
              {'service': 'nginx', 'status': 'unknown', 'is_running': False})
    run_state('11) أكتر من مشكلة في نفس الوقت', 'معالج ورام ولوجز مع بعض: الخطورة بتاخد أعلى واحدة والمصادر كلها بتتسجل.', 3, 2.2,
              {'cpu_percent': 93.0, 'ram_percent': 96.0, 'disk_percent': 45.0},
              ['kernel: out of memory: killed process 5512 (chrome)'],
              [{'pid': 5512, 'name': 'chrome', 'cpu_percent': 91.0, 'memory_percent': 55.0, 'memory_mb': 1200.0}], service)
    metrics, logs, processes, service = normal_state()
    run_state('12) التعافي', 'كل حاجة رجعت طبيعية: الخطورة بتصفّر والعدادات بترجع من الأول.', 2, 2.2, metrics, logs, processes, service)
    clear_sim()
    api('/runner/step', 'POST', {})
    line('')
    line('=' * 64)
    line('الملخص')
    for title, severity, sources, ai in SHOWN:
        line('  ' + title + ' | الخطورة: ' + severity + ' | المصادر: ' + sources + ' | ' + ai)
    line('')
    line('تم حذف ملف المحاكاة، والنظام رجع يقرأ الجهاز الحقيقي.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
