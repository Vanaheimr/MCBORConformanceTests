// Self-contained interactive HTML conformance report (zero external dependencies).

function escapeHtml(text) {
    return String(text ?? '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
}

function safeJsonForScript(value) {
    return JSON.stringify(value)
        .replaceAll('<', '\\u003c')
        .replaceAll('>', '\\u003e')
        .replaceAll('&', '\\u0026')
        .replaceAll('\u2028', '\\u2028')
        .replaceAll('\u2029', '\\u2029');
}

function buildVectorIndex(vectors) {
    const index = {};
    for (const [suite, cases] of Object.entries(vectors ?? {})) {
        if (!Array.isArray(cases)) continue;
        for (const item of cases) {
            index[suite + ':' + item.id] = {
                suite,
                id: item.id,
                class: item.class ?? 'normative',
                description: item.description ?? '',
                source: item.source ?? null,
                file: 'vectors/' + suite + '.json',
            };
        }
    }
    return index;
}

export function renderHtmlReport(context, report, coverage) {
    const { profiles = [], vectors = {}, csharp, ts, python, rust, go, arbiter } = context;
    const { verdicts = [], divergences = [], arbiterDisagreements = [], metadata = {} } = report;

    const perImpl = {};
    const suiteSet = new Set();
    const implSet = new Set();
    let passCount = 0;
    let failCount = 0;
    let infoCount = 0;

    for (const v of verdicts) {
        suiteSet.add(v.suite ?? 'unknown');
        implSet.add(v.impl);
        perImpl[v.impl] ??= { pass: 0, fail: 0, info: 0 };
        if (v.outcome === 'pass') { perImpl[v.impl].pass++; passCount++; }
        else if (v.outcome === 'fail') { perImpl[v.impl].fail++; failCount++; }
        else { perImpl[v.impl].info++; infoCount++; }
    }

    const implementations = [
        ['C#', csharp, '.NET'],
        ['TypeScript', ts, 'Node'],
        ['Python', python, 'Python'],
        ['Rust', rust, 'rustc'],
        ['Go', go, 'Go'],
        ['Arbiter (DER)', arbiter, '.NET'],
    ].filter(([, rec]) => Boolean(rec)).map(([label, rec, runtime]) => ({
        label,
        implementation: rec.implementation,
        version: rec.version,
        runtime: rec.runtime ? `${runtime} ${rec.runtime}` : runtime,
    }));

    const coverageRows = (coverage?.rows ?? []).filter(r => r.status !== 'context');
    const coveredTotal = coverage?.totals?.covered ?? coverageRows.filter(r => r.status === 'pass').length;
    const normativeTotal = coverage?.totals?.normative ?? coverageRows.length;

    const payload = {
        profile: metadata.profile ?? profiles.join(','),
        timestamp: metadata.timestamp ?? '',
        verdicts: verdicts.map(v => ({
            suite: v.suite ?? '',
            caseId: v.caseId,
            impl: v.impl,
            check: v.check,
            klass: v.klass,
            outcome: v.outcome,
            detail: v.detail ?? '',
        })),
        vectors: buildVectorIndex(vectors),
    };

    const implSummaryRows = Object.entries(perImpl).map(([impl, c]) => `
        <tr>
            <td><strong>${escapeHtml(impl)}</strong></td>
            <td class="num ok">${c.pass}</td>
            <td class="num ${c.fail ? 'err' : 'muted'}">${c.fail}</td>
            <td class="num info">${c.info}</td>
        </tr>`).join('');

    const sectionCount = (row, outcome) => row[outcome] ?? Object.values(row.cells ?? {})
        .reduce((n, cell) => n + (cell[outcome] ?? 0), 0);
    const coverageTableRows = coverageRows.map(r => `
        <tr>
            <td><code>${escapeHtml(r.document)} ${escapeHtml(r.number)}</code></td>
            <td>${escapeHtml(r.title)}</td>
            <td><span class="badge badge-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span></td>
            <td class="num">${sectionCount(r, 'pass')}</td>
            <td class="num ${(sectionCount(r, 'fail')) ? 'err' : 'muted'}">${sectionCount(r, 'fail')}</td>
            <td class="num info">${sectionCount(r, 'info')}</td>
        </tr>`).join('');

    const divergenceRows = divergences.map(d => `
        <tr>
            <td><code>${escapeHtml(d.key)}</code></td>
            <td>${escapeHtml(d.check)}</td>
            <td>${escapeHtml(d.csharp)}</td>
            <td>${escapeHtml(d.typescript)}</td>
            <td>${escapeHtml(d.python ?? '—')}</td>
            <td>${escapeHtml(d.rust ?? '—')}</td>
            <td>${escapeHtml(d.go ?? '—')}</td>
        </tr>`).join('');

    const suiteOptions = [...suiteSet].sort().map(s => `<option value="${escapeHtml(s)}">${escapeHtml(s)}</option>`).join('');
    const implOptions = [...implSet].sort().map(i => `<option value="${escapeHtml(i)}">${escapeHtml(i)}</option>`).join('');

    const statusBadge = failCount === 0
        ? '<span class="badge badge-pass">ALL NORMATIVE CHECKS PASSED</span>'
        : `<span class="badge badge-fail">${failCount} NORMATIVE FAILURE${failCount === 1 ? '' : 'S'}</span>`;

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Metrological CBOR Conformance Report (${escapeHtml(payload.profile)})</title>
<style>
:root {
  color-scheme: light dark;
  --bg: #0f1419; --surface: #171e26; --surface-2: #1f2833; --border: #2c3846;
  --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff;
  --ok: #3fb950; --ok-bg: rgba(63,185,80,.15);
  --err: #f85149; --err-bg: rgba(248,81,73,.16);
  --info: #d29922; --info-bg: rgba(210,153,34,.16);
}
@media (prefers-color-scheme: light) {
  :root {
    --bg: #f6f8fa; --surface: #ffffff; --surface-2: #f0f3f6; --border: #d0d7de;
    --text: #1f2328; --muted: #57606a; --accent: #0969da;
    --ok: #1a7f37; --ok-bg: rgba(26,127,55,.12);
    --err: #cf222e; --err-bg: rgba(207,34,46,.12);
    --info: #9a6700; --info-bg: rgba(154,103,0,.12);
  }
}
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
header { background: var(--surface); border-bottom: 1px solid var(--border); padding: 1.5rem 2rem; }
header h1 { margin: 0 0 .35rem; font-size: 1.5rem; display: flex; align-items: center; gap: .75rem; flex-wrap: wrap; }
header .meta { color: var(--muted); font-size: .9rem; display: flex; gap: 1.25rem; flex-wrap: wrap; }
main { max-width: 1360px; margin: 0 auto; padding: 1.5rem 2rem 3rem; display: grid; gap: 1.5rem; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: .85rem; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.15rem; }
.card .label { font-size: .78rem; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
.card .value { font-size: 1.65rem; font-weight: 700; margin-top: .2rem; }
section { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem 1.4rem; }
section h2 { margin: 0 0 .9rem; font-size: 1.15rem; }
.impl-list { display: flex; flex-wrap: wrap; gap: .6rem; margin-bottom: 1rem; }
.impl-chip { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: .4rem .7rem; font-size: .85rem; }
table { width: 100%; border-collapse: collapse; font-size: .88rem; }
th, td { text-align: left; padding: .5rem .65rem; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-weight: 600; color: var(--muted); background: var(--surface-2); position: sticky; top: 0; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.ok { color: var(--ok); }
.err { color: var(--err); font-weight: 600; }
.info { color: var(--info); }
.muted { color: var(--muted); }
.badge { display: inline-block; padding: .15rem .55rem; border-radius: 999px; font-size: .75rem; font-weight: 600; letter-spacing: .02em; }
.badge-pass { background: var(--ok-bg); color: var(--ok); }
.badge-fail, .badge-gap { background: var(--err-bg); color: var(--err); }
.badge-info, .badge-survey { background: var(--info-bg); color: var(--info); }
.controls { display: flex; flex-wrap: wrap; gap: .65rem; margin-bottom: .9rem; align-items: center; }
.controls select, .controls input { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: .45rem .65rem; font-size: .88rem; }
.controls input { flex: 1 1 240px; }
.controls .count { margin-left: auto; color: var(--muted); font-size: .85rem; }
.table-wrap { max-height: 560px; overflow: auto; border: 1px solid var(--border); border-radius: 8px; }
tr.clickable { cursor: pointer; }
tr.clickable:hover { background: var(--surface-2); }
.drawer { margin-top: .9rem; background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: .9rem 1rem; display: none; }
.drawer.open { display: block; }
.drawer h3 { margin: 0 0 .45rem; font-size: 1rem; }
.drawer p { margin: .25rem 0; font-size: .88rem; }
.drawer pre { margin: .6rem 0 0; padding: .65rem; background: var(--bg); border-radius: 6px; overflow-x: auto; font-size: .8rem; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .84em; }
</style>
</head>
<body>
<header>
  <h1>Metrological CBOR Conformance Report ${statusBadge}</h1>
  <div class="meta">
    <span><strong>Profile:</strong> <code>${escapeHtml(payload.profile)}</code></span>
    <span><strong>Timestamp:</strong> ${escapeHtml(payload.timestamp || 'n/a')}</span>
    <span><strong>Spec commit:</strong> <code>${escapeHtml(metadata.repositories?.specification?.commit ?? 'n/a')}</code></span>
    <span><strong>Suites:</strong> ${Object.keys(vectors).length}</span>
  </div>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="label">Normative Pass</div><div class="value ok">${passCount}</div></div>
    <div class="card"><div class="label">Normative Fail</div><div class="value ${failCount ? 'err' : 'ok'}">${failCount}</div></div>
    <div class="card"><div class="label">Survey Observations</div><div class="value info">${infoCount}</div></div>
    <div class="card"><div class="label">Divergences</div><div class="value ${divergences.length ? 'info' : 'ok'}">${divergences.length}</div></div>
    <div class="card"><div class="label">Spec Coverage</div><div class="value">${coveredTotal}/${normativeTotal}</div></div>
    <div class="card"><div class="label">Arbiter Disagreements</div><div class="value">${arbiterDisagreements.length}</div></div>
  </div>

  <section>
    <h2>Implementations &amp; Verdict Summary</h2>
    <div class="impl-list">
      ${implementations.map(i => `<div class="impl-chip"><strong>${escapeHtml(i.label)}:</strong> ${escapeHtml(i.implementation)} <code>${escapeHtml(i.version)}</code> <span class="muted">(${escapeHtml(i.runtime)})</span></div>`).join('')}
    </div>
    <table>
      <thead><tr><th>Participant / Exchange</th><th class="num">Normative Pass</th><th class="num">Normative Fail</th><th class="num">Surveys</th></tr></thead>
      <tbody>${implSummaryRows}</tbody>
    </table>
  </section>

  ${divergences.length ? `
  <section>
    <h2>Cross-Implementation Divergences (${divergences.length})</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Case</th><th>Check</th><th>C#</th><th>TypeScript</th><th>Python</th><th>Rust</th><th>Go</th></tr></thead>
        <tbody>${divergenceRows}</tbody>
      </table>
    </div>
  </section>` : ''}

  ${coverageRows.length ? `
  <section>
    <h2>Specification Coverage Matrix (${coveredTotal}/${normativeTotal})</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Section</th><th>Title</th><th>Status</th><th class="num">Pass</th><th class="num">Fail</th><th class="num">Survey</th></tr></thead>
        <tbody>${coverageTableRows}</tbody>
      </table>
    </div>
  </section>` : ''}

  <section>
    <h2>Interactive Verdicts Explorer</h2>
    <div class="controls">
      <select id="f-suite" aria-label="Filter by suite"><option value="">All suites (${suiteSet.size})</option>${suiteOptions}</select>
      <select id="f-impl" aria-label="Filter by implementation"><option value="">All implementations (${implSet.size})</option>${implOptions}</select>
      <select id="f-outcome" aria-label="Filter by outcome">
        <option value="">All outcomes</option>
        <option value="fail">Failures only (${failCount})</option>
        <option value="pass">Passes only (${passCount})</option>
        <option value="info">Surveys only (${infoCount})</option>
      </select>
      <input id="f-search" type="search" placeholder="Search case ID, check, detail...">
      <span class="count" id="f-count"></span>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Outcome</th><th>Suite</th><th>Case</th><th>Implementation</th><th>Check</th><th>Detail</th></tr></thead>
        <tbody id="v-body"></tbody>
      </table>
    </div>
    <div class="drawer" id="drawer">
      <h3 id="d-title"></h3>
      <p id="d-meta" class="muted"></p>
      <p id="d-desc"></p>
      <pre id="d-json"></pre>
    </div>
  </section>
</main>
<script id="report-data" type="application/json">${safeJsonForScript(payload)}</script>
<script>
(() => {
  const data = JSON.parse(document.getElementById('report-data').textContent);
  const fSuite = document.getElementById('f-suite');
  const fImpl = document.getElementById('f-impl');
  const fOutcome = document.getElementById('f-outcome');
  const fSearch = document.getElementById('f-search');
  const fCount = document.getElementById('f-count');
  const body = document.getElementById('v-body');
  const drawer = document.getElementById('drawer');
  const dTitle = document.getElementById('d-title');
  const dMeta = document.getElementById('d-meta');
  const dDesc = document.getElementById('d-desc');
  const dJson = document.getElementById('d-json');

  function showDetail(v) {
    const vec = data.vectors[v.suite + ':' + v.caseId];
    dTitle.textContent = v.suite + ':' + v.caseId + ' — ' + v.check + ' (' + v.impl + ')';
    dMeta.textContent = vec ? ('Source: ' + vec.file + (vec.source ? ' · Annex: ' + vec.source : '') + ' · Class: ' + vec.class) : ('Class: ' + v.klass);
    dDesc.textContent = vec && vec.description ? vec.description : 'No vector description recorded.';
    dJson.textContent = JSON.stringify(v, null, 2);
    drawer.classList.add('open');
  }

  function render() {
    const suite = fSuite.value;
    const impl = fImpl.value;
    const outcome = fOutcome.value;
    const q = fSearch.value.trim().toLowerCase();
    const filtered = data.verdicts.filter(v =>
      (!suite || v.suite === suite) &&
      (!impl || v.impl === impl) &&
      (!outcome || v.outcome === outcome) &&
      (!q || (v.caseId + ' ' + v.check + ' ' + v.detail + ' ' + v.suite + ' ' + v.impl).toLowerCase().includes(q))
    );
    const limit = 500;
    const slice = filtered.slice(0, limit);
    fCount.textContent = filtered.length > limit
      ? 'Showing ' + limit + ' of ' + filtered.length + ' matching verdicts (refine filter to narrow)'
      : 'Showing ' + filtered.length + ' of ' + data.verdicts.length + ' verdicts';
    body.textContent = '';
    const frag = document.createDocumentFragment();
    for (const v of slice) {
      const tr = document.createElement('tr');
      tr.className = 'clickable';
      tr.addEventListener('click', () => showDetail(v));
      const cells = [v.outcome, v.suite, v.caseId, v.impl, v.check, v.detail];
      cells.forEach((text, idx) => {
        const td = document.createElement('td');
        if (idx === 0) {
          const span = document.createElement('span');
          span.className = 'badge badge-' + v.outcome;
          span.textContent = text;
          td.appendChild(span);
        } else if (idx === 2) {
          const code = document.createElement('code');
          code.textContent = text;
          td.appendChild(code);
        } else {
          td.textContent = text;
        }
        tr.appendChild(td);
      });
      frag.appendChild(tr);
    }
    body.appendChild(frag);
  }

  [fSuite, fImpl, fOutcome].forEach(el => el.addEventListener('change', render));
  fSearch.addEventListener('input', render);
  const query = new URLSearchParams(location.search);
  fOutcome.value = query.get('outcome') || '';
  fSuite.value = query.get('suite') || '';
  fImpl.value = query.get('impl') || '';
  fSearch.value = query.get('case') || '';
  render();
  const selected = data.verdicts.find(v => v.suite === query.get('suite') &&
    v.caseId === query.get('case') && v.impl === query.get('impl') && v.check === query.get('check'));
  if (selected) {
    showDetail(selected);
    drawer.scrollIntoView();
  }
})();
</script>
</body>
</html>
`;
}
