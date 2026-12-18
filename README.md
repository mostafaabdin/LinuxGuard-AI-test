# LinuxGuard-AI

مراقب لحالة سيرفر لينكس. بيقرا المعالج والرام والديسك والبروسيسات وآخر اللوجز كل شوية، ولما حاجة تعدي الحد المسموح لمدة كام قراءة ورا بعض بيعمل تنبيه، وبيبعت الحالة لموديل Ollama محلي يشرح المشكلة ويقترح أوامر للتشخيص.

بيشتغل على Ubuntu وعلى WSL. مش بيعدل حاجة في الجهاز، القراءة بس.

## المتطلبات

- Python 3.10 أو أحدث
- Ollama شغال على نفس الجهاز ومعاه الموديل

```bash
ollama pull qwen2.5:3b
```

## التثبيت

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## التشغيل

المراقب، بيلف لوحده ويكتب تقرير في apps/reports لما يحصل تنبيه:

```bash
cd apps
python runner.py
```

الـ API والداشبورد:

```bash
cd apps
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

بعد كده الداشبورد على http://127.0.0.1:8000

## متغيرات البيئة

كلها اختيارية، ولو مش متظبطة بتمشي على القيم اللي في الجدول.

| المتغير | القيمة الافتراضية |
| --- | --- |
| OLLAMA_URL | http://127.0.0.1:11434/api/generate |
| OLLAMA_MODEL | qwen2.5:3b |
| OLLAMA_TIMEOUT | 90 |
| CPU_WARNING_PCT | 75 |
| CPU_CRITICAL_PCT | 90 |
| CPU_PERSISTENCE_COUNT | 3 |
| CPU_CHECK_INTERVAL_SEC | 2 |
| RAM_WARNING_PCT | 80 |
| RAM_CRITICAL_PCT | 92 |
| RAM_PERSISTENCE_COUNT | 3 |
| RAM_CHECK_INTERVAL_SEC | 2 |
| DISK_WARNING_PCT | 80 |
| DISK_CRITICAL_PCT | 92 |
| DISK_PERSISTENCE_COUNT | 2 |
| DISK_CHECK_INTERVAL_SEC | 5 |
| LOG_KEYWORDS | error,failed,fatal,panic,out of memory,oom,segfault,permission denied |
| WSL_IGNORED_LOG_PATTERNS | dxgkio_query_adapter_info,apparmor_restrict_unprivileged_userns,snap auto-import,pam_lastlog.so,failed unmounting init.mount |
| LOG_ERROR_PERSISTENCE_COUNT | 1 |
| LOG_CHECK_INTERVAL_SEC | 2 |
| MONITOR_NGINX_SERVICE | false |
| ALERT_ON_NGINX_DOWN | false |
| SERVICE_DOWN_PERSISTENCE_COUNT | 2 |
| SERVICE_CHECK_INTERVAL_SEC | 2 |

القيم اللي فيها أكتر من كلمة بتتكتب بينها فاصلة.

## Docker

```bash
docker compose up -d ollama
docker compose exec ollama ollama pull qwen2.5:3b
docker compose up --build
```

جوه الكونتينر مفيش systemctl ولا journalctl، فالخدمة واللوجز مش بيتقروا، والباقي شغال عادي.
