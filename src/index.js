const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
};

const MACROS = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *'
};

const MONTH_NAMES = ['JAN', 'FEB', 'MAR', 'APR', 'MAY', 'JUN', 'JUL', 'AUG', 'SEP', 'OCT', 'NOV', 'DEC'];
const DOW_NAMES = ['SUN', 'MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT'];

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...SECURITY_HEADERS
    }
  });
}

function replaceAliases(token, names, offset) {
  let out = token.toUpperCase();
  for (let i = 0; i < names.length; i++) {
    out = out.replace(new RegExp('\\b' + names[i] + '\\b', 'g'), String(i + offset));
  }
  return out;
}

function parseField(raw, min, max, isDow, names, offset) {
  const cleaned = names ? replaceAliases(raw.trim(), names, offset) : raw.trim();
  if (!cleaned) throw new Error('Empty field');
  const values = new Set();
  const parts = cleaned.split(',');

  for (const part of parts) {
    const stepSplit = part.split('/');
    if (stepSplit.length > 2) throw new Error('Invalid step syntax: ' + raw);
    const rangePart = stepSplit[0];
    const step = stepSplit.length === 2 ? Number(stepSplit[1]) : 1;
    if (!Number.isInteger(step) || step < 1) throw new Error('Invalid step value in: ' + raw);

    let start, end;
    if (rangePart === '*') {
      start = min;
      end = max;
    } else if (rangePart.includes('-')) {
      const bounds = rangePart.split('-');
      if (bounds.length !== 2) throw new Error('Invalid range: ' + raw);
      start = Number(bounds[0]);
      end = Number(bounds[1]);
    } else {
      start = Number(rangePart);
      end = stepSplit.length === 2 ? max : start;
    }

    if (!Number.isInteger(start) || !Number.isInteger(end)) {
      throw new Error('Non-numeric value in: ' + raw);
    }
    if (isDow) {
      if (start === 7) start = 0;
      if (end === 7) end = 0;
    }
    if (start < min || start > max || end < min || end > max) {
      throw new Error('Value out of range (' + min + '-' + max + ') in: ' + raw);
    }
    if (start > end) {
      throw new Error('Range start exceeds end in: ' + raw);
    }
    for (let v = start; v <= end; v += step) {
      values.add(v);
    }
  }

  const sorted = Array.from(values).sort((a, b) => a - b);
  return {
    raw,
    isWildcard: raw.trim() === '*',
    values: sorted,
    set: values
  };
}

function describeField(field, label, names, offset) {
  if (field.isWildcard) return 'Every ' + label;
  if (field.raw.startsWith('*/')) return 'Every ' + field.raw.slice(2) + ' ' + label + 's';
  const fmt = (v) => (names ? names[v - offset] || String(v) : String(v));
  if (field.values.length <= 6) {
    return label + ' ' + field.values.map(fmt).join(', ');
  }
  return field.values.length + ' ' + label + ' values (' + fmt(field.values[0]) + '..' + fmt(field.values[field.values.length - 1]) + ')';
}

function pad2(n) {
  return n < 10 ? '0' + n : String(n);
}

function formatOffset(offsetMin) {
  const sign = offsetMin >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMin);
  return 'UTC' + sign + pad2(Math.floor(abs / 60)) + ':' + pad2(abs % 60);
}

function formatLocalIso(shiftedMs, offsetMin) {
  const d = new Date(shiftedMs);
  const sign = offsetMin >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMin);
  const tz = sign + pad2(Math.floor(abs / 60)) + ':' + pad2(abs % 60);
  return (
    d.getUTCFullYear() + '-' +
    pad2(d.getUTCMonth() + 1) + '-' +
    pad2(d.getUTCDate()) + ' ' +
    pad2(d.getUTCHours()) + ':' +
    pad2(d.getUTCMinutes()) + ' ' + tz
  );
}

function analyzeCron(expression, count, tzOffsetMinutes, fromIso) {
  const rawExpr = String(expression || '').trim();
  if (!rawExpr) return { valid: false, error: 'Cron expression is required.' };

  const macroTarget = MACROS[rawExpr.toLowerCase()];
  const normalized = macroTarget || rawExpr.replace(/\s+/g, ' ');
  const tokens = normalized.split(' ');
  if (tokens.length !== 5) {
    return { valid: false, error: 'Expected 5 fields (minute hour day-of-month month day-of-week) or a standard @macro.' };
  }

  let minute, hour, dom, month, dow;
  try {
    minute = parseField(tokens[0], 0, 59, false, null, 0);
    hour = parseField(tokens[1], 0, 23, false, null, 0);
    dom = parseField(tokens[2], 1, 31, false, null, 0);
    month = parseField(tokens[3], 1, 12, false, MONTH_NAMES, 1);
    dow = parseField(tokens[4], 0, 6, true, DOW_NAMES, 0);
  } catch (err) {
    return { valid: false, error: err.message };
  }

  const safeCount = Math.min(Math.max(Number(count) || 10, 1), 50);
  const safeOffset = Number.isFinite(Number(tzOffsetMinutes)) ? Math.max(-720, Math.min(840, Math.trunc(Number(tzOffsetMinutes)))) : 0;
  const baseDate = fromIso ? new Date(fromIso) : new Date();
  const baseMs = Number.isNaN(baseDate.getTime()) ? Date.now() : baseDate.getTime();

  let cursorMs = Math.floor((baseMs + safeOffset * 60000) / 60000) * 60000 + 60000;
  const runs = [];
  let iterations = 0;
  const maxIterations = 25000;

  while (runs.length < safeCount && iterations < maxIterations) {
    iterations++;
    const d = new Date(cursorMs);
    const yr = d.getUTCFullYear();
    const mo = d.getUTCMonth() + 1;
    const da = d.getUTCDate();
    const wd = d.getUTCDay();
    const hr = d.getUTCHours();
    const mn = d.getUTCMinutes();

    if (!month.set.has(mo)) {
      cursorMs = Date.UTC(yr, mo, 1, 0, 0);
      continue;
    }

    const domMatch = dom.set.has(da);
    const dowMatch = dow.set.has(wd);
    const dayMatch = (!dom.isWildcard && !dow.isWildcard) ? (domMatch || dowMatch) : (domMatch && dowMatch);
    if (!dayMatch) {
      cursorMs = Date.UTC(yr, mo - 1, da + 1, 0, 0);
      continue;
    }

    if (!hour.set.has(hr)) {
      cursorMs = Date.UTC(yr, mo - 1, da, hr + 1, 0);
      continue;
    }

    if (!minute.set.has(mn)) {
      cursorMs += 60000;
      continue;
    }

    const utcMs = cursorMs - safeOffset * 60000;
    const prevUtcMs = runs.length > 0 ? runs[runs.length - 1].utcMs : null;
    runs.push({
      index: runs.length + 1,
      utcMs,
      utcIso: new Date(utcMs).toISOString(),
      localFormatted: formatLocalIso(cursorMs, safeOffset),
      weekday: DOW_NAMES[wd],
      deltaMinutes: prevUtcMs !== null ? Math.round((utcMs - prevUtcMs) / 60000) : null
    });
    cursorMs += 60000;
  }

  const gaps = runs.slice(1).map((r) => r.deltaMinutes).filter((g) => g !== null);
  const minGapMinutes = gaps.length ? Math.min(...gaps) : null;
  const maxGapMinutes = gaps.length ? Math.max(...gaps) : null;

  const hourlyDensity = new Array(24).fill(0);
  for (const h of hour.values) {
    hourlyDensity[h] = minute.values.length;
  }

  const summaryParts = [
    describeField(minute, 'minute', null, 0),
    describeField(hour, 'hour', null, 0),
    dom.isWildcard ? null : 'on ' + describeField(dom, 'day', null, 0),
    month.isWildcard ? null : 'in ' + describeField(month, 'month', MONTH_NAMES, 1),
    dow.isWildcard ? null : 'on ' + describeField(dow, 'weekday', DOW_NAMES, 0)
  ].filter(Boolean);

  return {
    valid: true,
    input: rawExpr,
    normalized,
    timezone: formatOffset(safeOffset),
    summary: summaryParts.join(' · '),
    fields: [
      { name: 'Minute', raw: minute.raw, count: minute.values.length, detail: describeField(minute, 'minute', null, 0) },
      { name: 'Hour', raw: hour.raw, count: hour.values.length, detail: describeField(hour, 'hour', null, 0) },
      { name: 'Day of Month', raw: dom.raw, count: dom.values.length, detail: describeField(dom, 'day', null, 0) },
      { name: 'Month', raw: month.raw, count: month.values.length, detail: describeField(month, 'month', MONTH_NAMES, 1) },
      { name: 'Day of Week', raw: dow.raw, count: dow.values.length, detail: describeField(dow, 'weekday', DOW_NAMES, 0) }
    ],
    stats: {
      runsReturned: runs.length,
      minGapMinutes,
      maxGapMinutes,
      runsPerActiveDay: minute.values.length * hour.values.length,
      hourlyDensity
    },
    runs: runs.map(({ utcMs, ...rest }) => rest),
    warning: runs.length === 0 ? 'No matching execution found within search window (e.g. impossible calendar date).' : null
  };
}

const HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Cron Orbit — Cron Parser & Schedule Simulator</title>
  <style>
    :root {
      --bg: #0b1020;
      --surface: #121a2e;
      --surface-2: #18233d;
      --text: #e8eefc;
      --muted: #93a4c7;
      --border: #263559;
      --accent: #38bdf8;
      --accent-2: #818cf8;
      --ok: #34d399;
      --err: #fb7185;
    }
    [data-theme="light"] {
      --bg: #f4f7fb;
      --surface: #ffffff;
      --surface-2: #eef3fa;
      --text: #0f172a;
      --muted: #475569;
      --border: #cbd5e1;
      --accent: #0284c7;
      --accent-2: #4f46e5;
      --ok: #059669;
      --err: #e11d48;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0;
      padding: 0;
      max-width: 100%;
      overflow-x: hidden;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      line-height: 1.5;
    }
    .wrap {
      max-width: 980px;
      margin: 0 auto;
      padding: 18px 14px 48px;
    }
    header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 18px;
    }
    .brand h1 {
      margin: 0;
      font-size: 1.35rem;
      letter-spacing: -0.02em;
    }
    .brand p {
      margin: 2px 0 0;
      color: var(--muted);
      font-size: 0.88rem;
    }
    button, input, select {
      font: inherit;
      color: inherit;
    }
    .btn {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 8px 12px;
      cursor: pointer;
      font-weight: 600;
      font-size: 0.86rem;
    }
    .btn-primary {
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      color: #ffffff;
      border: none;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 16px;
      margin-bottom: 14px;
    }
    .controls {
      display: grid;
      grid-template-columns: 1fr;
      gap: 10px;
    }
    @media (min-width: 680px) {
      .controls {
        grid-template-columns: 2fr 1fr 1fr auto;
        align-items: end;
      }
    }
    label {
      display: block;
      font-size: 0.78rem;
      color: var(--muted);
      margin-bottom: 4px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    input[type="text"], select {
      width: 100%;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 9px 11px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.95rem;
    }
    .presets {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 12px;
    }
    .chip {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 999px;
      padding: 5px 10px;
      font-size: 0.78rem;
      cursor: pointer;
    }
    .summary-box {
      font-size: 1rem;
      font-weight: 600;
      padding: 12px 14px;
      border-radius: 10px;
      background: var(--surface-2);
      border-left: 4px solid var(--ok);
      word-break: break-word;
    }
    .summary-box.error {
      border-left-color: var(--err);
      color: var(--err);
    }
    .fields-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px;
      margin-top: 12px;
    }
    .field-card {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px;
    }
    .field-card .name {
      font-size: 0.74rem;
      color: var(--muted);
      text-transform: uppercase;
    }
    .field-card .raw {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 1.05rem;
      font-weight: 700;
      color: var(--accent);
      margin: 2px 0;
      word-break: break-all;
    }
    .field-card .detail {
      font-size: 0.8rem;
      color: var(--muted);
    }
    .chart-wrap {
      display: grid;
      grid-template-columns: repeat(24, 1fr);
      gap: 3px;
      align-items: end;
      height: 72px;
      margin-top: 10px;
      padding-top: 8px;
    }
    .bar {
      background: linear-gradient(180deg, var(--accent), var(--accent-2));
      border-radius: 3px 3px 0 0;
      min-height: 3px;
    }
    .bar-labels {
      display: flex;
      justify-content: space-between;
      font-size: 0.72rem;
      color: var(--muted);
      margin-top: 4px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    .stats-row {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 12px;
      font-size: 0.84rem;
      color: var(--muted);
    }
    .stat-pill {
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 5px 10px;
    }
    .table-wrap {
      width: 100%;
      overflow-x: auto;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.84rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }
    th, td {
      text-align: left;
      padding: 8px 6px;
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }
    th {
      color: var(--muted);
      font-family: ui-sans-serif, system-ui, sans-serif;
      font-size: 0.76rem;
      text-transform: uppercase;
    }
    .row-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    h2 {
      margin: 0;
      font-size: 0.98rem;
    }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <h1>Cron Orbit</h1>
        <p>Parse, explain &amp; simulate 5-field cron schedules across timezones</p>
      </div>
      <button id="themeBtn" class="btn" type="button">Toggle Theme</button>
    </header>

    <section class="card">
      <div class="controls">
        <div>
          <label for="exprInput">Cron Expression or @Macro</label>
          <input id="exprInput" type="text" value="*/15 9-17 * * MON-FRI" spellcheck="false" autocomplete="off">
        </div>
        <div>
          <label for="tzSelect">Timezone Offset</label>
          <select id="tzSelect">
            <option value="0" selected>UTC (00:00)</option>
            <option value="-480">UTC-08:00 (PST)</option>
            <option value="-300">UTC-05:00 (EST)</option>
            <option value="60">UTC+01:00 (CET)</option>
            <option value="330">UTC+05:30 (IST)</option>
            <option value="540">UTC+09:00 (JST)</option>
          </select>
        </div>
        <div>
          <label for="countSelect">Next Runs</label>
          <select id="countSelect">
            <option value="5">5 runs</option>
            <option value="10" selected>10 runs</option>
            <option value="20">20 runs</option>
            <option value="50">50 runs</option>
          </select>
        </div>
        <button id="runBtn" class="btn btn-primary" type="button">Analyze</button>
      </div>
      <div class="presets" id="presets">
        <button class="chip" type="button" data-expr="*/5 * * * *">Every 5m</button>
        <button class="chip" type="button" data-expr="*/15 9-17 * * MON-FRI">Workdays 15m</button>
        <button class="chip" type="button" data-expr="30 2 * * *">Nightly 02:30</button>
        <button class="chip" type="button" data-expr="0 0 1 * *">Monthly 1st</button>
        <button class="chip" type="button" data-expr="0 8 * * 1,3,5">Mon/Wed/Fri 8am</button>
        <button class="chip" type="button" data-expr="@hourly">@hourly</button>
      </div>
    </section>

    <section class="card" id="summaryCard">
      <div id="summaryBox" class="summary-box">Loading schedule...</div>
      <div id="fieldsGrid" class="fields-grid"></div>
      <div id="statsRow" class="stats-row"></div>
    </section>

    <section class="card">
      <div class="row-head">
        <h2>24-Hour Run Density (Runs per Hour)</h2>
      </div>
      <div id="chartWrap" class="chart-wrap"></div>
      <div class="bar-labels">
        <span>00h</span><span>06h</span><span>12h</span><span>18h</span><span>23h</span>
      </div>
    </section>

    <section class="card">
      <div class="row-head">
        <h2>Upcoming Executions</h2>
        <button id="copyJsonBtn" class="btn" type="button">Copy JSON</button>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Day</th>
              <th>Local Time</th>
              <th>UTC ISO</th>
              <th>Gap</th>
            </tr>
          </thead>
          <tbody id="runsBody"></tbody>
        </table>
      </div>
    </section>
  </div>

  <script>
    (function () {
      var lastPayload = null;
      var exprInput = document.getElementById('exprInput');
      var tzSelect = document.getElementById('tzSelect');
      var countSelect = document.getElementById('countSelect');
      var runBtn = document.getElementById('runBtn');
      var summaryBox = document.getElementById('summaryBox');
      var fieldsGrid = document.getElementById('fieldsGrid');
      var statsRow = document.getElementById('statsRow');
      var chartWrap = document.getElementById('chartWrap');
      var runsBody = document.getElementById('runsBody');
      var copyJsonBtn = document.getElementById('copyJsonBtn');
      var themeBtn = document.getElementById('themeBtn');

      var savedTheme = localStorage.getItem('cron-orbit-theme') || 'dark';
      if (savedTheme === 'light') document.documentElement.setAttribute('data-theme', 'light');
      themeBtn.addEventListener('click', function () {
        var isLight = document.documentElement.getAttribute('data-theme') === 'light';
        if (isLight) {
          document.documentElement.removeAttribute('data-theme');
          localStorage.setItem('cron-orbit-theme', 'dark');
        } else {
          document.documentElement.setAttribute('data-theme', 'light');
          localStorage.setItem('cron-orbit-theme', 'light');
        }
      });

      function fmtGap(mins) {
        if (mins === null || mins === undefined) return '—';
        if (mins < 60) return mins + 'm';
        if (mins < 1440) return (mins / 60).toFixed(mins % 60 === 0 ? 0 : 1) + 'h';
        return (mins / 1440).toFixed(mins % 1440 === 0 ? 0 : 1) + 'd';
      }

      function renderResult(data) {
        lastPayload = data;
        if (!data.valid) {
          summaryBox.className = 'summary-box error';
          summaryBox.textContent = 'Error: ' + data.error;
          fieldsGrid.innerHTML = '';
          statsRow.innerHTML = '';
          chartWrap.innerHTML = '';
          runsBody.innerHTML = '';
          return;
        }
        summaryBox.className = 'summary-box';
        summaryBox.textContent = data.summary + ' (' + data.timezone + ')';

        fieldsGrid.innerHTML = data.fields.map(function (f) {
          return '<div class="field-card"><div class="name">' + f.name + '</div><div class="raw">' + f.raw + '</div><div class="detail">' + f.detail + '</div></div>';
        }).join('');

        var s = data.stats;
        statsRow.innerHTML = '' +
          '<div class="stat-pill">Normalized: <strong>' + data.normalized + '</strong></div>' +
          '<div class="stat-pill">Runs/active day: <strong>' + s.runsPerActiveDay + '</strong></div>' +
          '<div class="stat-pill">Min gap: <strong>' + fmtGap(s.minGapMinutes) + '</strong></div>' +
          '<div class="stat-pill">Max gap: <strong>' + fmtGap(s.maxGapMinutes) + '</strong></div>';

        var maxH = Math.max.apply(null, s.hourlyDensity.concat([1]));
        chartWrap.innerHTML = s.hourlyDensity.map(function (val, hr) {
          var pct = Math.round((val / maxH) * 100);
          var h = val === 0 ? 3 : Math.max(8, pct);
          return '<div class="bar" style="height:' + h + '%;opacity:' + (val === 0 ? '0.18' : '1') + '" title="Hour ' + hr + ': ' + val + ' runs"></div>';
        }).join('');

        if (data.warning) {
          runsBody.innerHTML = '<tr><td colspan="5">' + data.warning + '</td></tr>';
          return;
        }
        runsBody.innerHTML = data.runs.map(function (r) {
          return '<tr><td>' + r.index + '</td><td>' + r.weekday + '</td><td>' + r.localFormatted + '</td><td>' + r.utcIso + '</td><td>' + fmtGap(r.deltaMinutes) + '</td></tr>';
        }).join('');
      }

      function analyze() {
        runBtn.disabled = true;
        runBtn.textContent = 'Analyzing...';
        fetch('/api/cron', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            expression: exprInput.value,
            count: Number(countSelect.value),
            tzOffsetMinutes: Number(tzSelect.value)
          })
        })
          .then(function (res) { return res.json(); })
          .then(function (data) { renderResult(data); })
          .catch(function (err) {
            summaryBox.className = 'summary-box error';
            summaryBox.textContent = 'Request failed: ' + err.message;
          })
          .finally(function () {
            runBtn.disabled = false;
            runBtn.textContent = 'Analyze';
          });
      }

      runBtn.addEventListener('click', analyze);
      exprInput.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') analyze();
      });
      tzSelect.addEventListener('change', analyze);
      countSelect.addEventListener('change', analyze);
      document.getElementById('presets').addEventListener('click', function (e) {
        if (e.target && e.target.dataset && e.target.dataset.expr) {
          exprInput.value = e.target.dataset.expr;
          analyze();
        }
      });
      copyJsonBtn.addEventListener('click', function () {
        if (!lastPayload) return;
        navigator.clipboard.writeText(JSON.stringify(lastPayload, null, 2)).then(function () {
          copyJsonBtn.textContent = 'Copied!';
          setTimeout(function () { copyJsonBtn.textContent = 'Copy JSON'; }, 1200);
        });
      });

      analyze();
    })();
  </script>
</body>
</html>`;

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'GET' && url.pathname === '/health') {
      return jsonResponse({ ok: true });
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(HTML, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...SECURITY_HEADERS
        }
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/cron') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ valid: false, error: 'Invalid JSON request body.' }, 400);
      }
      const result = analyzeCron(body.expression, body.count, body.tzOffsetMinutes, body.fromIso);
      return jsonResponse(result, result.valid ? 200 : 400);
    }

    return jsonResponse({ error: 'Not Found' }, 404);
  }
};