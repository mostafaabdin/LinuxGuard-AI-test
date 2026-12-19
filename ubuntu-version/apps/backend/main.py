from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from backend.schemas import (
    AiAnalysisResponse,
    ArchiveResponse,
    ObserveResponse,
    RunnerStatusResponse,
)
from backend.service import (
    analyze_if_needed,
    get_archive_records,
    get_current_observation,
    get_health,
    get_runner_status,
    run_single_step,
)


class AnalyzePayloadRequest(BaseModel):
    observation: dict | None = Field(default=None)


app = FastAPI(title="LinuxGuard Backend", version="0.11.0")


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>LinuxGuard AI — Live Multi-Page Dashboard</title>
  <style>
    :root {
      --bg: #070a10;
      --panel: #0e141f;
      --panel-2: #141d2c;
      --text: #e8eef7;
      --muted: #8b9bb4;
      --accent: #00f0ff;
      --accent-soft: rgba(0, 240, 255, 0.14);
      --neon-purple: #7c5cff;
      --warn: #ffb020;
      --crit: #ff4d6d;
      --ok: #00e5a0;
      --border: #1e2d42;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body {
      margin: 0;
      background:
        radial-gradient(circle at 12% 0%, rgba(0, 240, 255, 0.08), transparent 36%),
        radial-gradient(circle at 90% 10%, rgba(124, 92, 255, 0.08), transparent 35%),
        var(--bg);
      color: var(--text);
      padding: 22px;
      min-height: 100vh;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      margin-bottom: 16px;
      padding: 16px 18px;
      border-radius: 14px;
      background: rgba(14, 20, 31, 0.88);
      border: 1px solid var(--border);
      box-shadow: 0 0 0 1px rgba(0, 240, 255, 0.04), 0 12px 30px rgba(0, 0, 0, 0.35);
    }
    h1 {
      margin: 0;
      font-size: 20px;
      color: var(--accent);
      letter-spacing: 0.2px;
      text-shadow: 0 0 16px rgba(0, 240, 255, 0.22);
    }
    .sub { color: var(--muted); font-size: 13px; margin-top: 3px; }
    .controls { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .nav-bar { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
    button {
      background: var(--accent);
      color: #041016;
      border: 0;
      padding: 8px 14px;
      border-radius: 9px;
      font-weight: 700;
      cursor: pointer;
      font-size: 13px;
      transition: transform 0.12s ease, box-shadow 0.15s ease, border-color 0.15s ease;
    }
    button:hover { transform: translateY(-1px); box-shadow: 0 0 14px rgba(0, 240, 255, 0.25); }
    button:disabled { opacity: 0.55; cursor: wait; transform: none; box-shadow: none; }
    button.secondary {
      background: var(--panel-2);
      color: var(--text);
      border: 1px solid var(--border);
      font-weight: 600;
    }
    button.secondary:hover { border-color: rgba(0, 240, 255, 0.45); box-shadow: none; }
    button.nav-btn.active {
      background: var(--accent-soft);
      color: var(--accent);
      border: 1px solid rgba(0, 240, 255, 0.65);
      box-shadow: inset 0 0 12px rgba(0, 240, 255, 0.12);
    }
    select {
      background: var(--panel-2);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 7px 11px;
      font-size: 13px;
      outline: none;
    }
    select:focus { border-color: var(--accent); }
    .live-pill {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 6px 11px;
      border-radius: 999px;
      background: rgba(0, 229, 160, 0.12);
      border: 1px solid rgba(0, 229, 160, 0.35);
      color: var(--ok);
      font-size: 12px;
      font-weight: 700;
    }
    .live-pill::before {
      content: "";
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: currentColor;
      box-shadow: 0 0 8px currentColor;
    }
    .live-pill.paused {
      background: rgba(255, 176, 32, 0.12);
      border-color: rgba(255, 176, 32, 0.38);
      color: var(--warn);
    }
    .alert-banner {
      display: none;
      margin-bottom: 16px;
      padding: 11px 15px;
      border-radius: 12px;
      border: 1px solid rgba(255, 176, 32, 0.45);
      background: rgba(255, 176, 32, 0.1);
      color: #ffe2a8;
      font-size: 13px;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
    }
    .alert-banner.show { display: flex; }
    .page { display: none; }
    .page.active { display: block; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin-bottom: 16px; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
      margin-bottom: 16px;
      position: relative;
      overflow: hidden;
    }
    .card::before {
      content: "";
      position: absolute;
      top: 0;
      inset-inline: 0;
      height: 2px;
      background: linear-gradient(90deg, transparent, rgba(0, 240, 255, 0.45), rgba(124, 92, 255, 0.35), transparent);
      opacity: 0.7;
    }
    .card h2 { margin: 0 0 12px 0; font-size: 15px; color: var(--accent); font-weight: 700; }
    .metric-big { font-size: 28px; font-weight: 800; margin: 4px 0; letter-spacing: -0.4px; }
    .kv {
      display: flex;
      justify-content: space-between;
      padding: 8px 0;
      border-bottom: 1px dashed rgba(30, 45, 66, 0.9);
      font-size: 13px;
      gap: 10px;
    }
    .kv:last-child { border-bottom: 0; }
    .badge { padding: 3px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.4px; }
    .b-normal { background: rgba(0, 229, 160, 0.14); color: var(--ok); border: 1px solid rgba(0, 229, 160, 0.3); }
    .b-warning { background: rgba(255, 176, 32, 0.14); color: var(--warn); border: 1px solid rgba(255, 176, 32, 0.3); }
    .b-critical { background: rgba(255, 77, 109, 0.16); color: var(--crit); border: 1px solid rgba(255, 77, 109, 0.35); }
    table { width: 100%; border-collapse: collapse; font-size: 13px; direction: ltr; text-align: left; }
    th, td { padding: 9px 10px; border-bottom: 1px solid #192536; }
    th { color: var(--muted); font-weight: 600; font-size: 12px; }
    tbody tr:hover { background: rgba(0, 240, 255, 0.03); }
    pre.cmd {
      direction: ltr;
      text-align: left;
      background: #05080e;
      border: 1px solid #22344c;
      padding: 12px 14px;
      border-radius: 10px;
      color: #67f5ff;
      overflow-x: auto;
      margin: 10px 0;
      font-size: 13px;
      box-shadow: inset 0 0 18px rgba(0, 240, 255, 0.04);
    }
    pre.logs-box {
      direction: ltr;
      text-align: left;
      background: #05080e;
      border: 1px solid #22344c;
      padding: 12px 14px;
      border-radius: 10px;
      max-height: 240px;
      overflow: auto;
      font-size: 12px;
      line-height: 1.55;
      margin: 0;
      white-space: pre-wrap;
      color: #c8d6e8;
    }
    .history-list { display: flex; flex-direction: column; gap: 9px; margin-top: 10px; }
    .history-item {
      padding: 11px 13px;
      border-radius: 10px;
      background: var(--panel-2);
      border: 1px solid var(--border);
      cursor: pointer;
      font-size: 13px;
      transition: border-color 0.15s ease, background 0.15s ease;
    }
    .history-item:hover { border-color: rgba(0, 240, 255, 0.45); }
    .history-item.active {
      border-color: var(--accent);
      background: rgba(0, 240, 255, 0.07);
      box-shadow: 0 0 0 1px rgba(0, 240, 255, 0.18);
    }
    .history-meta {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 8px;
      font-size: 12px;
      color: var(--muted);
      margin-bottom: 5px;
      direction: ltr;
    }
    .archive-layout { display: grid; grid-template-columns: 310px 1fr; gap: 16px; }
    @media (max-width: 820px) { .archive-layout { grid-template-columns: 1fr; } }
    .archive-list { direction: ltr; text-align: left; max-height: 450px; overflow-y: auto; padding-right: 4px; }
    .file-item {
      padding: 9px 11px;
      border-radius: 9px;
      border: 1px solid var(--border);
      cursor: pointer;
      margin-bottom: 7px;
      background: var(--panel-2);
      font-size: 13px;
      transition: border-color 0.15s ease;
    }
    .file-item:hover { border-color: rgba(0, 240, 255, 0.4); }
    .file-item.active { border-color: var(--accent); background: rgba(0, 240, 255, 0.08); }
    pre.report-view {
      direction: ltr;
      text-align: left;
      background: #05080e;
      border: 1px solid #22344c;
      padding: 13px;
      border-radius: 10px;
      max-height: 450px;
      overflow: auto;
      font-size: 12px;
      line-height: 1.55;
      margin: 0;
      white-space: pre-wrap;
      color: #d7e3f2;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>LinuxGuard AI — لوحة تحكم المشرف</h1>
      <div class="sub">متابعة حية للنظام، سجل تحليلات متتابعة، وتشغيل فوري عند الطلب</div>
    </div>
    <div class="controls">
      <span id="live-badge" class="live-pill">LIVE</span>
      <select id="interval-select" onchange="updateLiveTimer()">
        <option value="3000" selected>كل 3 ثواني</option>
        <option value="5000">كل 5 ثواني</option>
        <option value="10000">كل 10 ثواني</option>
      </select>
      <button id="toggle-live-btn" class="secondary" onclick="toggleLive()">إيقاف Live</button>
      <button id="run-step-btn" onclick="executeRunnerStep(false, true)">تحليل وتشغيل الآن</button>
    </div>
  </header>

  <div id="auto-alert-banner" class="alert-banner">
    <span id="auto-alert-text">تم تسجيل تقرير تلقائي جديد في الأرشيف بسبب تنبيه النظام.</span>
    <button class="secondary" onclick="showPage('ai')">فتح تشخيص الـ AI</button>
  </div>

  <nav class="nav-bar">
    <button id="nav-system" class="nav-btn secondary active" onclick="showPage('system')">1. متابعة النظام (System Live)</button>
    <button id="nav-ai" class="nav-btn secondary" onclick="showPage('ai')">2. تشخيص الـ AI والأوامر</button>
    <button id="nav-archive" class="nav-btn secondary" onclick="showPage('archive')">3. ملفات الأرشيف (Archive)</button>
  </nav>

  <section id="page-system" class="page active">
    <div class="grid">
      <div class="card">
        <h2>المعالج (CPU)</h2>
        <div id="m-cpu" class="metric-big">-</div>
        <div class="sub" id="m-host">Host: -</div>
      </div>
      <div class="card">
        <h2>الذاكرة العشوائية (RAM)</h2>
        <div id="m-ram" class="metric-big">-</div>
        <div class="sub" id="m-ram-detail">-</div>
      </div>
      <div class="card">
        <h2>التخزين (Disk)</h2>
        <div id="m-disk" class="metric-big">-</div>
        <div class="sub" id="m-disk-detail">-</div>
      </div>
      <div class="card">
        <h2>حالة المراقبة والإنذار</h2>
        <div class="kv"><span>حالة التنبيه</span><span id="obs-sev" class="badge b-normal">-</span></div>
        <div class="kv"><span>استدعاء تلقائي AI</span><span id="obs-should-ai">-</span></div>
        <div class="kv"><span>المصادر المفعلة</span><span id="obs-src">-</span></div>
        <div class="kv"><span>آخر تحديث</span><span id="obs-ts">-</span></div>
      </div>
    </div>

    <div class="card">
      <h2>أعلى العمليات الحالية (Top Processes)</h2>
      <table>
        <thead>
          <tr><th>PID</th><th>Name</th><th>CPU %</th><th>MEM %</th><th>MEM MB</th></tr>
        </thead>
        <tbody id="proc-table-body">
          <tr><td colspan="5">جاري التحميل...</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h2>أحدث السجلات المجمّعة (Recent Logs)</h2>
      <pre id="recent-logs-box" class="logs-box">جاري تحميل السجلات...</pre>
    </div>
  </section>

  <section id="page-ai" class="page">
    <div class="grid">
      <div class="card">
        <h2>بطاقة الموديل (Model Card)</h2>
        <div class="kv"><span>اسم الموديل</span><span id="mc-model">-</span></div>
        <div class="kv"><span>وضع التشغيل</span><span id="mc-mode">-</span></div>
        <div class="kv"><span>زمن الاستجابة</span><span id="mc-lat">-</span></div>
        <div class="kv"><span>آخر ملف أرشيف</span><span id="mc-report">-</span></div>
      </div>
      <div class="card">
        <h2>حالة الـ Runner</h2>
        <div class="kv"><span>متاح</span><span id="rn-avail">-</span></div>
        <div class="kv"><span>دورات Runner</span><span id="rn-cycles">-</span></div>
        <div class="kv"><span>استدعاءات AI</span><span id="rn-aicalls">-</span></div>
        <div class="kv"><span>حالة التنفيذ</span><span id="rn-busy">Idle</span></div>
      </div>
    </div>

    <div class="card">
      <h2>تشخيص الذكاء الاصطناعي وأوامر Linux المقترحة</h2>
      <div id="ai-summary">لا يوجد تحليل معروض حالياً. اضغط "تحليل وتشغيل الآن" لفحص الحالة الحالية الآن.</div>
      <div class="sub">الأوامر المقترحة للتنفيذ على Ubuntu:</div>
      <pre id="ai-action" class="cmd">-</pre>
      <button class="secondary" onclick="copyCmd()">نسخ الأمر</button>
    </div>

    <div class="card">
      <h2>سجل التحليلات المتتابعة في الجلسة (Recent AI Diagnoses)</h2>
      <div class="sub">عند حدوث مشكلتين متتاليتين، يظهر أحدث تحليل في الأعلى ويمكنك الضغط على أي عنصر لعرض تفاصيله وأوامره.</div>
      <div id="ai-history-list" class="history-list">
        <div class="sub">لا توجد تحليلات مسجلة في هذه الجلسة بعد.</div>
      </div>
    </div>
  </section>

  <section id="page-archive" class="page">
    <div class="card">
      <h2>سجل تقارير الحوادث المؤرشفة (Archive)</h2>
      <div class="archive-layout">
        <div id="archive-list" class="archive-list">جاري تحميل التقارير...</div>
        <pre id="report-content" class="report-view">اختر تقريراً من القائمة لعرض محتواه هنا.</pre>
      </div>
    </div>
  </section>

  <script>
    var archiveItems = [];
    var aiHistory = [];
    var activeHistoryIdx = 0;
    var liveEnabled = true;
    var timerId = null;
    var stepInFlight = false;
    var lastAutoSignature = "";
    var lastAutoTriggeredAt = 0;
    var AUTO_RECALL_COOLDOWN_MS = 300000;

    function showPage(name) {
      var pages = ["system", "ai", "archive"];
      for (var i = 0; i < pages.length; i++) {
        var p = pages[i];
        document.getElementById("page-" + p).classList.toggle("active", p === name);
        document.getElementById("nav-" + p).classList.toggle("active", p === name);
      }
      if (name === "archive") {
        loadArchive();
      } else if (name === "ai") {
        loadRunnerStatus();
      }
    }

    function sevClass(s) {
      if (s === "critical") return "b-critical";
      if (s === "warning") return "b-warning";
      return "b-normal";
    }

    function copyCmd() {
      var txt = document.getElementById("ai-action").innerText;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(txt);
      }
    }

    function selectReport(idx) {
      var items = document.querySelectorAll(".file-item");
      for (var i = 0; i < items.length; i++) {
        items[i].classList.toggle("active", i === idx);
      }
      var item = archiveItems[idx];
      document.getElementById("report-content").innerText = item ? item.content : "لا يوجد محتوى.";
    }

    async function loadArchive(preferredPath) {
      var listEl = document.getElementById("archive-list");
      try {
        var archRes = await fetch("/archive?limit=30");
        var arch = await archRes.json();
        archiveItems = arch.items || [];
        if (!archiveItems.length) {
          listEl.innerHTML = "<div class='sub'>لا توجد تقارير محفوظة بعد.</div>";
          document.getElementById("report-content").innerText = "لا توجد تقارير محفوظة بعد.";
        } else {
          listEl.innerHTML = archiveItems.map(function(it, i) {
            return "<div class='file-item' onclick='selectReport(" + i + ")'>" +
              "<div><strong>" + it.filename + "</strong></div>" +
              "<div class='sub'>" + it.date + " — " + it.size_bytes + " B</div>" +
              "</div>";
          }).join("");
          var idx = 0;
          if (preferredPath) {
            var found = archiveItems.findIndex(function(x) {
              return x.path === preferredPath || String(preferredPath).endsWith("/" + x.filename);
            });
            if (found >= 0) idx = found;
          }
          selectReport(idx);
        }
      } catch (err) {
        listEl.innerHTML = "<div class='sub'>تعذر تحميل الأرشيف: " + err + "</div>";
      }
    }

    async function loadRunnerStatus() {
      try {
        var res = await fetch("/runner/status");
        var r = await res.json();
        var st = r.status || {};
        document.getElementById("rn-avail").innerText = r.available ? "Yes" : "No";
        document.getElementById("rn-cycles").innerText = st.total_cycles != null ? st.total_cycles : "-";
        document.getElementById("rn-aicalls").innerText = st.total_ai_calls != null ? st.total_ai_calls : "-";
      } catch (err) {}
    }

    function applyDiagnosisToView(entry) {
      if (!entry || !entry.ai) return;
      var ai = entry.ai;
      document.getElementById("ai-summary").innerText = ai.summary || "-";
      document.getElementById("ai-action").innerText = ai.recommended_action || "-";
      document.getElementById("mc-model").innerText = ai.model_name || "-";
      document.getElementById("mc-mode").innerText = ai.mode || "-";
      document.getElementById("mc-lat").innerText = ai.latency_ms != null ? (ai.latency_ms + " ms") : "-";
      if (entry.reportName) {
        document.getElementById("mc-report").innerText = entry.reportName;
      }
    }

    function renderAiHistoryList() {
      var box = document.getElementById("ai-history-list");
      if (!aiHistory.length) {
        box.innerHTML = "<div class='sub'>لا توجد تحليلات مسجلة في هذه الجلسة بعد.</div>";
        return;
      }
      box.innerHTML = aiHistory.map(function(item, i) {
        var cls = i === activeHistoryIdx ? "history-item active" : "history-item";
        var srcs = (item.sources && item.sources.length) ? item.sources.join(", ") : "none";
        var lat = item.ai && item.ai.latency_ms != null ? (item.ai.latency_ms + " ms") : "-";
        return "<div class='" + cls + "' onclick='selectHistoryItem(" + i + ")'>" +
          "<div class='history-meta'>" +
          "<span><strong>#" + (aiHistory.length - i) + "</strong> • " + item.time + " • sev=" + item.severity + " [" + srcs + "]</span>" +
          "<span>" + (item.ai.model_name || "-") + " • " + lat + "</span>" +
          "</div>" +
          "<div>" + (item.ai.summary || "-") + "</div>" +
          "</div>";
      }).join("");
    }

    function selectHistoryItem(idx) {
      activeHistoryIdx = idx;
      renderAiHistoryList();
      applyDiagnosisToView(aiHistory[idx]);
    }

    function recordAiResult(ai, archivedPath, isAuto, payload) {
      if (!ai) return;
      var reportName = archivedPath ? (String(archivedPath).split("/").pop() || archivedPath) : "-";
      var entry = {
        time: new Date().toLocaleTimeString(),
        severity: (payload && payload.severity) || ai.severity || "normal",
        sources: (payload && payload.triggered_sources) || ai.triggered_sources || [],
        reportName: reportName,
        ai: ai
      };
      aiHistory.unshift(entry);
      if (aiHistory.length > 6) {
        aiHistory = aiHistory.slice(0, 6);
      }
      activeHistoryIdx = 0;
      applyDiagnosisToView(entry);
      renderAiHistoryList();

      var banner = document.getElementById("auto-alert-banner");
      var bannerText = document.getElementById("auto-alert-text");
      if (isAuto) {
        bannerText.innerText = "تحليل تلقائي جديد (" + entry.severity + ") على [" + (entry.sources.join(", ") || "none") + "] — التقرير: " + reportName;
        banner.classList.add("show");
      }
    }

    function renderSystem(obs) {
      if (!obs) return;
      var snap = obs.snapshot || {};
      var m = snap.metrics || {};
      var cpu = m.cpu_percent != null ? m.cpu_percent : m.cpu_usage;
      var ram = m.ram_percent != null ? m.ram_percent : m.ram_usage;
      var dsk = m.disk_percent != null ? m.disk_percent : m.disk_usage;

      document.getElementById("m-cpu").innerText = cpu != null ? (cpu + "%") : "-";
      document.getElementById("m-host").innerText = "Host: " + (m.hostname || "-");
      document.getElementById("m-ram").innerText = ram != null ? (ram + "%") : "-";
      document.getElementById("m-ram-detail").innerText =
        (m.ram_available != null && m.ram_total != null)
          ? ("Avail: " + m.ram_available + " / " + m.ram_total + " MB")
          : "-";
      document.getElementById("m-disk").innerText = dsk != null ? (dsk + "%") : "-";
      document.getElementById("m-disk-detail").innerText =
        (m.disk_free != null && m.disk_total != null)
          ? ("Free: " + m.disk_free + " / " + m.disk_total + " GB")
          : "-";

      var sevEl = document.getElementById("obs-sev");
      sevEl.innerText = obs.severity || "normal";
      sevEl.className = "badge " + sevClass(obs.severity);

      document.getElementById("obs-should-ai").innerText = obs.should_call_ai ? "Yes (Auto)" : "No";
      document.getElementById("obs-src").innerText = (obs.triggered_sources && obs.triggered_sources.length)
        ? obs.triggered_sources.join(", ")
        : "none";
      document.getElementById("obs-ts").innerText = new Date().toLocaleTimeString();

      var procs = snap.processes || [];
      var tbody = document.getElementById("proc-table-body");
      if (!procs.length) {
        tbody.innerHTML = "<tr><td colspan='5'>لا توجد عمليات معروضة حالياً.</td></tr>";
      } else {
        tbody.innerHTML = procs.map(function(p) {
          var memPct = p.memory_percent != null ? Number(p.memory_percent).toFixed(2) : "-";
          return "<tr>" +
            "<td>" + (p.pid != null ? p.pid : "-") + "</td>" +
            "<td>" + (p.name || "-") + "</td>" +
            "<td>" + (p.cpu_percent != null ? p.cpu_percent : "-") + "</td>" +
            "<td>" + memPct + "</td>" +
            "<td>" + (p.memory_mb != null ? p.memory_mb : "-") + "</td>" +
            "</tr>";
        }).join("");
      }

      var logs = snap.logs || [];
      document.getElementById("recent-logs-box").innerText =
        logs.length ? logs.join("\n") : "لا توجد سجلات حديثة.";
    }

    function buildAlertSignature(obs) {
      var srcs = (obs.triggered_sources || []).slice().sort().join(",");
      return (obs.severity || "normal") + "|" + srcs;
    }

    async function syncCooldownWindow() {
      try {
        var res = await fetch("/health");
        var h = await res.json();
        if (h.dedup_cooldown_sec) {
          AUTO_RECALL_COOLDOWN_MS = Number(h.dedup_cooldown_sec) * 1000;
        }
      } catch (err) {}
    }

    async function executeRunnerStep(isAuto, switchToAiTab) {
      if (stepInFlight) return;
      stepInFlight = true;
      document.getElementById("rn-busy").innerText = "Running AI...";
      var btn = document.getElementById("run-step-btn");
      if (!isAuto) {
        btn.disabled = true;
        btn.innerText = "جاري التشغيل...";
        document.getElementById("ai-summary").innerText = "جاري تشغيل GuardRunner (رصد -> تحليل AI -> أرشفة)...";
      }
      try {
        var res = await fetch("/runner/step", { method: "POST" });
        var data = await res.json();
        if (data.payload) renderSystem(data.payload);
        if (data.ai_report) {
          recordAiResult(data.ai_report, data.archived_path, isAuto, data.payload);
        } else if (data.ai_suppressed && !isAuto) {
          document.getElementById("ai-summary").innerText = "التحليل ما اتعادش: نفس التنبيه اتحلل قبل شوية ولسه في فترة التهدئة، فمفيش تحليل جديد دلوقتي.";
        }
        await loadArchive(data.archived_path);
        await loadRunnerStatus();
        if (switchToAiTab) {
          showPage("ai");
        }
      } catch (err) {
        if (!isAuto) {
          document.getElementById("ai-summary").innerText = "تعذر تشغيل الدورة: " + err;
        }
      } finally {
        stepInFlight = false;
        document.getElementById("rn-busy").innerText = "Idle";
        btn.disabled = false;
        btn.innerText = "تحليل وتشغيل الآن";
      }
    }

    async function pollLive() {
      try {
        var obsRes = await fetch("/observe");
        var obs = await obsRes.json();
        renderSystem(obs);

        if (obs && obs.should_call_ai && !stepInFlight) {
          var sig = buildAlertSignature(obs);
          var now = Date.now();
          if (sig !== lastAutoSignature || (now - lastAutoTriggeredAt) >= AUTO_RECALL_COOLDOWN_MS) {
            lastAutoSignature = sig;
            lastAutoTriggeredAt = now;
            await executeRunnerStep(true, false);
          }
        }
      } catch (err) {}
    }

    function updateLiveTimer() {
      if (timerId) clearInterval(timerId);
      var ms = Number(document.getElementById("interval-select").value || 3000);
      if (liveEnabled) {
        timerId = setInterval(pollLive, ms);
      }
    }

    function toggleLive() {
      liveEnabled = !liveEnabled;
      var badge = document.getElementById("live-badge");
      var btn = document.getElementById("toggle-live-btn");
      if (liveEnabled) {
        badge.innerText = "LIVE";
        badge.classList.remove("paused");
        btn.innerText = "إيقاف Live";
        updateLiveTimer();
      } else {
        badge.innerText = "PAUSED";
        badge.classList.add("paused");
        btn.innerText = "تشغيل Live";
        if (timerId) clearInterval(timerId);
      }
    }

    pollLive();
    loadArchive();
    loadRunnerStatus();
    syncCooldownWindow();
    updateLiveTimer();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML


@app.get("/health")
def health() -> dict:
    return get_health()


@app.get("/observe", response_model=ObserveResponse)
def observe() -> dict:
    return get_current_observation()


@app.post("/ai/analyze", response_model=AiAnalysisResponse)
def ai_analyze(req: AnalyzePayloadRequest | None = None) -> dict:
    obs = req.observation if (req and req.observation) else get_current_observation()
    return analyze_if_needed(obs)


@app.get("/archive", response_model=ArchiveResponse)
def archive(limit: int = Query(default=20, ge=1, le=200)) -> dict:
    return get_archive_records(limit=limit)


@app.get("/runner/status", response_model=RunnerStatusResponse)
def runner_status() -> dict:
    return get_runner_status()


@app.post("/runner/step")
def runner_step() -> dict:
    return run_single_step()
