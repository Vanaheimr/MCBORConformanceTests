import { readers, areas, labels, platforms, directions, compare } from './model.mjs';

const $ = id => document.getElementById(id);
const repo = 'https://github.com/Vanaheimr/MCBORConformanceTests';
const esc = value => String(value ?? '—').replaceAll('&', '&amp;').replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;').replaceAll('"', '&quot;');
const get = async file => {
    const response = await fetch(file);
    if (!response.ok) throw new Error('Missing ' + file);
    return response.json();
};
const num = n => n == null ? '—' : n.toLocaleString('en-US');
const short = sha => sha?.slice(0, 8) ?? '—';
const platformName = p => platforms[p] ?? 'Local';
const runName = r => ({ ci: 'Pinned CI', nightly: 'Upstream Nightly', local: 'Local' })[r.kind] +
    (r.number ? ' #' + r.number : '');
const workflow = r => repo + '/actions/runs/' + r.id + '/attempts/' + r.attempt;
const date = r => r.date.slice(0, 10);
const flag = status => '<span class="status ' + esc(status) + '">' + esc(status) + '</span>';
const link = (url, label) => '<a href="' + esc(url) + '">' + esc(label) + '</a>';
const option = (value, label, selected) => '<option value="' + esc(value) + '"' +
    (selected ? ' selected' : '') + '>' + esc(label) + '</option>';
const table = (heads, rows, cls = '') => '<div class="scroll"><table class="' + cls +
    '"><thead><tr>' + heads.map(h => '<th scope="col">' + esc(h) + '</th>').join('') +
    '</tr></thead><tbody>' + rows.map(row => '<tr>' + row.map(cell => '<td>' + cell + '</td>').join('') +
    '</tr>').join('') + '</tbody></table></div>';
const panel = content => '<section class="panel">' + content + '</section>';
const warning = text => '<p class="warning">' + esc(text) + '</p>';
const key = (r, p) => r.key + '-' + p;
const entry = (r, p) => get('history/' + key(r, p) + '.json');
const href = state => '?' + new URLSearchParams(state);
let runs;
let generation = 0;

function areaButtons(ids, active, metrics) {
    return '<div class="choices">' + ids.map(id => {
        const m = metrics[id];
        return '<button data-area="' + id + '" aria-pressed="' + (active === id) + '">' + labels[id] +
            '<span>' + (m.missing ? 'Incomplete' : num(m.pass) + '/' + num(m.total)) + '</span></button>';
    }).join('') + '</div>';
}

function exchange(id, metrics, base, pair) {
    const m = metrics[id];
    const names = Object.keys(readers);
    const i = directions.indexOf(pair);
    const matrix = table(['From ↓ To →', ...Object.values(readers)], names.map(from =>
        ['<strong>' + (from === 'typescript' ? '<span class="long">TypeScript</span><abbr title="TypeScript">TS</abbr>' :
            readers[from]) + '</strong>', ...names.map(to => {
            if (from === to) return '—';
            const direction = from + '→' + to;
            const j = directions.indexOf(direction);
            const passed = m.cases.filter(c => c.outcomes[j] === 'P').length;
            const title = readers[from] + ' to ' + readers[to] + ' · ' + m.states[j];
            return '<button data-pair="' + direction + '" class="' + m.states[j] + '" title="' + title +
                '" aria-label="' + title + '" aria-pressed="' + (i === j) + '">' +
                (m.states[j] === 'missing' ? 'Gap' : passed + '/' + m.cases.length) + '</button>';
        })]), 'matrix');
    const [from, to] = pair.split('→');
    $('view').innerHTML = panel('<div class="bar"><h2>Producer → consumer</h2>' +
        link('badges/' + id + '.json', 'CI badge JSON ↗') + '</div>' +
        '<p>Choose a direction to inspect its required checks. Rows produce messages and columns consume them.</p>' +
        '<div class="grid">' + areaButtons(Object.keys(areas), id, metrics) + matrix + '</div>') +
        panel('<div class="bar"><h2>' + labels[id] + ' · ' + readers[from] + ' → ' + readers[to] +
            '</h2><label>Filter cases<input id="filter" type="search" placeholder="Case ID or check"></label></div>' +
            '<div id="cases"></div>');
    const update = () => {
        const q = $('filter').value.toLowerCase();
        const rows = m.cases.filter(c => (c.suite + ' ' + c.id + ' ' + c.probe).toLowerCase().includes(q))
            .sort((a, b) => Number(a.outcomes[i] === 'P') - Number(b.outcomes[i] === 'P'));
        $('cases').innerHTML = rows.length ? table(['Result', 'Case', 'Check', 'Suite'], rows.map(c => {
            const status = { P: 'pass', F: 'fail', '?': 'missing' }[c.outcomes[i]];
            const check = c.probe.replace(/^\S+/, op => op + ' ' + pair);
            const url = base + 'report.html' + href({ suite: c.suite, case: c.id, impl: to, check });
            return [flag(status), status === 'missing' ? esc(c.id) : link(url, c.id), esc(c.probe), esc(c.suite)];
        })) : '<p>No matching checks.</p>';
    };
    $('filter').oninput = update;
    update();
}

function evidence(id, metrics, data) {
    const m = metrics[id];
    let detail;
    if (id === 'coverage') detail = table(['Section', 'Title', 'Result'], m.sections.map(r =>
        [/^https:\/\//.test(r.url) ? link(r.url, r.id) : esc(r.id), esc(r.title), flag(r.status)]));
    if (id === 'validator') detail = '<p>' + num(m.survey) + ' survey observations are excluded.</p>' +
        table(['Suite', 'Case', 'Result'], m.checks.map(c => [esc(c.suite), esc(c.id), flag(c.status)]));
    if (id === 'wycheproof') {
        const url = 'https://github.com/C2SP/wycheproof/blob/' + data.revisions.wycheproof + '/testvectors_v1/';
        detail = table(['Reader', 'Passed', 'Failed', 'Known'], m.rows.map(r =>
            [readers[r.name], num(r.pass), num(r.fail), num(r.known)])) +
            (m.failures.length ? table(['Reader', 'Failed case'], m.failures.map(f => [esc(f.reader), esc(f.id)])) : '') +
            table(['Vector file', 'Cases per reader'], m.files.map(f =>
                [link(url + encodeURIComponent(f.id) + '_test.json', f.id), num(f.cases)]));
    }
    $('view').innerHTML = panel('<div class="bar"><h2>' + labels[id] + '</h2>' +
        link('badges/' + id + '.json', 'CI badge JSON ↗') + '</div><div class="grid">' +
        areaButtons(['coverage', 'validator', 'wycheproof'], id, metrics) +
        '<div class="detail">' + detail + '</div></div>');
}

function revision(name, sha) {
    const project = name === 'conformance' ? 'Vanaheimr/MCBORConformanceTests' :
        name === 'specification' ? 'OpenChargingTechnology/Whitepapers' :
        name === 'wycheproof' ? 'C2SP/wycheproof' : 'Vanaheimr/' + name;
    return sha ? link('https://github.com/' + project + '/commit/' + sha, short(sha)) : '—';
}

function sources(data) {
    $('view').innerHTML = panel('<h2>Tested revisions</h2>' +
        table(['Repository', 'Commit'], Object.entries(data.revisions).map(([k, v]) => [esc(k), revision(k, v)]))) +
        panel('<h2>Vector inputs</h2>' + table(['File', 'SHA-256'], Object.entries(data.vectors).map(([k, v]) =>
            [esc(k), '<code>' + esc(v) + '</code>'])));
}

function historyView(run, p, data) {
    const choices = runs.flatMap(r => r.available.map(platform => ({ r, platform })));
    const candidates = choices.filter(c => key(c.r, c.platform) !== key(run, p));
    const selected = candidates.find(c => c.platform === p && c.r.kind !== run.kind) ??
        candidates.find(c => c.platform === p) ?? candidates[0];
    const label = (r, platform) => runName(r) + ' · ' + date(r) + ' · ' + platformName(platform);
    const select = (id, name, chosen) => '<label>' + name + '<select id="' + id + '">' +
        choices.map(({ r, platform }) => option(key(r, platform), label(r, platform),
            key(r, platform) === chosen)).join('') + '</select></label>';
    const observations = runs.toSorted((a, b) => b.date.localeCompare(a.date)).map(r => [
        r.id ? link(workflow(r), runName(r)) : 'Local', date(r), revision('conformance', r.sha), flag(r.status),
        r.platforms.map(platform => r.available.includes(platform) ? platformName(platform) :
            flag('gap') + ' ' + platformName(platform)).join(' · '),
    ]);
    $('view').innerHTML = panel('<h2>Compare observations</h2>' +
        (selected ? '<div class="items">' + select('before', 'From', key(selected.r, selected.platform)) +
            select('after', 'To', key(run, p)) + '</div><div id="delta"></div>' :
            '<p>Two recorded observations are required for comparison.</p>')) +
        panel('<h2>Run history</h2><p>A gap means the platform artifact is unavailable. The comparison never infers a pass.</p>' +
            table(['Run', 'Date (UTC)', 'Revision', 'Workflow', 'Platforms'], observations));
    if (!selected) return;
    let request = 0;
    async function update() {
        const ticket = ++request;
        const target = $('delta');
        target.textContent = 'Comparing…';
        try {
            const [a, b] = await Promise.all(['before', 'after'].map(id => {
                const { r, platform } = choices.find(c => key(c.r, c.platform) === $(id).value);
                return key(r, platform) === key(run, p) ? data : entry(r, platform);
            }));
            if (request !== ticket) return;
            const diff = compare(a, b);
            const group = (name, rows, format = esc) =>
                '<details' + (rows.length && rows.length < 8 ? ' open' : '') + '><summary>' +
                name + ' · ' + rows.length + '</summary>' + (rows.length ?
                    table(['Item', 'From', 'To'], rows.map(([k, old, now]) => [esc(k), format(old, k), format(now, k)]))
                    : '<p>No changes recorded.</p>') + '</details>';
            const change = n => (n > 0 ? '+' : '') + n.toFixed(2);
            target.innerHTML = (a.missing.length || b.missing.length ?
                warning('Incomplete observations. Missing data in the first run: ' + (a.missing.join(', ') || 'none') +
                '. Second run: ' + (b.missing.join(', ') || 'none') + '.') : '') +
                '<p>' + platformName(a.platform) + ' → ' + platformName(b.platform) + '</p>' +
                group('New failures', diff.failing) + group('Recovered cases', diff.recovered) +
                group('Lost evidence', diff.lost) + group('Repository revisions', diff.revisions, (v, k) => revision(k, v)) +
                group('Vector files', diff.vectors, short) + group('Coverage', diff.coverage) +
                group('COSE feature matrix', diff.features) +
                '<h3>Performance · advisory only</h3>' + (diff.performance.length ?
                    '<p>Median changes over ' + b.rounds + ' round(s) per implementation.</p>' +
                    table(['Reader', 'Runtime Δ (ms)', 'Peak memory Δ (MiB)'], diff.performance.map(r =>
                        [esc(readers[r.name]), change(r.ms), change(r.mib)])) :
                    '<p>Choose the same platform, vector inputs and benchmark rounds. CI uses one round and Nightly uses nine.</p>');
        } catch { target.textContent = 'Comparison unavailable. Check the selected observations.'; }
    }
    $('before').onchange = $('after').onchange = update;
    update();
}

async function render() {
    const ticket = ++generation;
    const q = new URLSearchParams(location.search);
    const run = runs.find(r => r.latest && r.kind === q.get('run')) ?? runs[0];
    const p = run.platforms.includes(q.get('platform')) ? q.get('platform') : run.focus[q.get('area') ?? 'signing'] ?? run.platforms[0];
    const base = run.kind + '/' + p + '/';
    const id = Object.hasOwn(labels, q.get('area')) ? q.get('area') : 'signing';
    const tab = ['sources', 'history'].includes(q.get('tab')) ? q.get('tab') :
        Object.hasOwn(areas, id) ? 'exchange' : 'evidence';
    $('run').innerHTML = runs.filter(r => r.latest).map(r => option(r.kind, runName(r), r === run)).join('');
    $('platform').innerHTML = run.platforms.map(k => option(k, platformName(k), p === k)).join('');
    $('origin').innerHTML = flag(run.status) + (run.id ? link(workflow(run), 'Actions ↗') : '') +
        '<span>' + date(run) + ' UTC</span>' + revision('conformance', run.sha);
    document.querySelectorAll('nav button').forEach(b => b.setAttribute('aria-current', b.dataset.tab === tab));
    $('view').replaceChildren();
    $('summary').replaceChildren();
    $('notice').textContent = 'Loading results…';
    if (!run.available.includes(p)) {
        $('notice').innerHTML = warning('No results for this platform. Inspect the workflow or choose another platform.');
        if (tab === 'history') historyView(run, p);
        return;
    }
    const [data, metrics] = await Promise.all([entry(run, p), get(base + 'metrics.json')]);
    if (ticket !== generation) return;
    $('notice').innerHTML = data.missing.length ? warning('Missing or incomplete: ' + data.missing.join(', ')) : '';
    if (data.passed != null) $('origin').innerHTML += link(base + 'report.html', 'Full HTML report ↗');
    if (!data.missing.includes('vectors')) $('origin').innerHTML += link(base + 'vectors.tar.gz', 'Verified vectors ↓');
    const card = (name, value, total, url, bad) => '<a href="' + esc(url) + '">' + name +
        '<b class="' + (bad ? 'bad' : '') + '">' + num(value) +
        (total == null ? '' : '<small> / ' + num(total) + '</small>') + '</b></a>';
    $('summary').innerHTML = card('Required checks', data.passed, data.passed == null ? null : data.passed + data.failed,
        data.passed == null ? workflow(run) : base + 'report.html', data.failed) +
        ['coverage', 'validator', 'wycheproof'].map(k => card(labels[k],
            metrics[k].missing ? null : metrics[k].pass, metrics[k].total,
            href({ run: run.kind, platform: p, area: k }), metrics[k].fail)).join('') +
        card('Survey observations', data.survey, null, data.passed == null ? workflow(run) : base + 'report.html?outcome=info');
    if (tab === 'history') return historyView(run, p, data);
    if (tab === 'sources') return sources(data);
    if (tab === 'evidence') return evidence(id, metrics, data);
    const index = metrics[id].states.findIndex(s => s !== 'pass');
    const pair = directions.includes(q.get('pair')) ? q.get('pair') : directions[Math.max(0, index)];
    exchange(id, metrics, base, pair);
}

function showError(error) {
    $('notice').textContent = 'Could not load results. ' + error.message;
}
function navigate(changes) {
    const url = new URL(location.href);
    for (const [k, value] of Object.entries(changes))
        if (value) url.searchParams.set(k, value);
        else url.searchParams.delete(k);
    history.pushState({}, '', url);
    render().catch(showError);
}
$('run').onchange = () => navigate({ run: $('run').value });
$('platform').onchange = () => navigate({ platform: $('platform').value });
document.addEventListener('click', event => {
    const button = event.target.closest('button');
    if (!button) return;
    const { tab, area, pair } = button.dataset;
    if (tab) navigate({ tab, area: tab === 'evidence' ? 'coverage' : null, pair: null });
    if (area) navigate({ area, pair: null });
    if (pair) navigate({ pair });
});
window.onpopstate = () => render().catch(showError);
get('index.json').then(data => { runs = data; return render(); }).catch(showError);
