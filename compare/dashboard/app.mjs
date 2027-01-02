import { sources as byteSources, inspection } from './inspection.mjs';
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
            const total = m.states[j] === 'missing' ? 'Gap' : passed + '/' + m.cases.length;
            const title = total + ' · ' + readers[from] + ' to ' + readers[to] + ' · ' + m.states[j];
            return '<button data-pair="' + direction + '" class="' + m.states[j] + '" title="' + title +
                '" aria-label="' + title + '" aria-pressed="' + (i === j) + '">' +
                total + '</button>';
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
        $('cases').innerHTML = rows.length ? table(['Result', 'Case', 'Check', 'Suite', 'Vector'], rows.map(c => {
            const status = { P: 'pass', F: 'fail', '?': 'missing' }[c.outcomes[i]];
            const check = c.probe.replace(/^\S+/, op => op + ' ' + pair);
            const url = base + 'report.html' + href({ suite: c.suite, case: c.id, impl: to, check });
            return [flag(status), status === 'missing' ? esc(c.id) : link(url, c.id), esc(c.probe), esc(c.suite),
                link(href({ tab: 'vectors', run: $('run').value, platform: $('platform').value,
                    suite: c.suite, case: c.id }), 'Inspect')];
        })) : '<p>No matching checks.</p>';
    };
    $('filter').oninput = update;
    update();
}

function requirementView(info, run, platform, base, hasVectors) {
    const { rows, totals, positive, negative, errors } = info;
    const context = { run: run.kind, platform };
    const source = r => r.document + ' §' + r.number;
    const names = Object.keys(readers);
    const results = ['pass', 'fail', 'gap', 'survey'];
    const status = s => s === 'na' ? '<span title="Not applicable">—</span>' : flag(s);
    const readerCell = (name, value) => '<span class="reader-label">' +
        (name === 'typescript' ? 'TS' : readers[name]) + '</span>' + value;
    const choices = values => values.map(v => option(v, v, false)).join('');
    const rate = t => num(t.pass) + ' / ' + num(t.total - t.na);
    const filters = '<div class="items filters"><label>Search requirements<input type="search" id="req-search" ' +
        'placeholder="Rule, section, suite or case ID"></label><label>Level<select id="req-level">' +
        option('', 'All levels') + choices([...new Set(rows.map(r => r.level))].sort()) + '</select></label>' +
        '<label>Evidence<select id="req-side"><option value="status">Both</option>' +
        '<option value="positive">Positive</option><option value="negative">Negative</option></select></label>' +
        '<label>Result<select id="req-result">' + option('', 'All results') + choices(results) +
        '</select></label><button id="req-clear">Reset</button></div>';
    $('view').innerHTML = panel('<div class="bar"><h2>Requirement coverage</h2>' +
        link(base + 'requirements.json', 'Evidence JSON ↗') + '</div>' +
        '<p>Mapped clauses and selected test topics. A pass requires evidence from all five readers.</p>' +
        '<div class="items req-counts">' + results.map(s => flag(s) + ' <b>' + num(totals[s]) + '</b>').join('') +
        '<span>Positive · ' + rate(positive) + '</span><span>Negative · ' + rate(negative) + '</span></div>' +
        errors.map(warning).join('') + filters +
        '<p>Choose “Both” to see positive evidence first and negative evidence second. A dash means no refusal applies. ' +
        'Select a rule for test cases and gaps.</p><p id="req-count" role="status"></p><div id="req-grid"></div>');
    function detail(r) {
        const ref = /^https:\/\//.test(r.url) ? link(r.url, source(r) + (r.line ? ' · line ' + r.line : '')) : esc(source(r));
        const sides = ['positive', 'negative'].map(side => {
            const probes = r.evidence.filter(e => e.side === side);
            const items = probes.map(e => {
                const label = e.suite + ' / ' + e.caseId;
                const vector = hasVectors ? link(href({ ...context, tab: 'vectors', suite: e.suite, case: e.caseId }), label) : esc(label);
                return [vector, '<code>' + esc(e.check.replace('{pair}', 'each peer → reader')) + '</code>',
                    ...names.map(name => readerCell(name, status(e.outcomes[name])))];
            });
            return '<h3>' + (side === 'positive' ? 'Positive' : 'Negative') + ' evidence · ' + status(r[side]) + '</h3>' +
                (items.length ? table(['Vector', 'Check', ...Object.values(readers)], items) :
                    r.gaps[side] ? warning(r.gaps[side]) : '<p>No refusal applies.</p>');
        });
        return '<div class="bar">' + ref + link(href({ ...context, tab: 'requirements', rule: r.id }), 'Rule link') +
            '</div>' + sides.join('');
    }
    const grid = $('req-grid');
    function expand(button) {
        const tr = button.closest('tr');
        const open = button.getAttribute('aria-expanded') === 'true';
        button.setAttribute('aria-expanded', String(!open));
        if (open) tr.nextElementSibling.remove();
        else {
            const r = rows.find(row => row.id === button.dataset.rule);
            tr.insertAdjacentHTML('afterend', '<tr class="req-detail"><td colspan="7">' + detail(r) + '</td></tr>');
        }
    }
    grid.onclick = event => {
        const button = event.target.closest('button[data-rule]');
        if (button) expand(button);
    };
    function update() {
        const q = $('req-search').value.trim().toLowerCase();
        const level = $('req-level').value, side = $('req-side').value, result = $('req-result').value;
        const matches = rows.filter(r => (!level || r.level === level) && r[side] !== 'na' &&
            (!result || r[side] === result) && [r.id, source(r), r.title, ...r.evidence.flatMap(e => [e.suite, e.caseId, e.check])]
                .join(' ').toLowerCase().includes(q));
        $('req-count').textContent = matches.length + ' of ' + rows.length + ' mapped rows';
        grid.innerHTML = matches.length ? table(['Requirement', 'Result', ...Object.values(readers)], matches.map(r => [
            '<button aria-expanded="false" data-rule="' + esc(r.id) + '"><strong>' + esc(r.level) + '</strong> ' +
            esc(r.title) + '<small>' + esc(source(r)) + ' · ' + esc(r.id) + '</small></button>', status(r[side]),
            ...names.map(name => readerCell(name, side === 'status' ?
                status(r.cells[name].positive) + '<span class="separator"> / </span>' + status(r.cells[name].negative) :
                status(r.cells[name][side]))),
        ]), 'requirements') : '<p>No matching requirements.</p>';
    }
    const params = new URLSearchParams(location.search);
    const rule = params.get('rule');
    if (rule) $('req-search').value = rule;
    update();
    if (rule) {
        const button = [...grid.querySelectorAll('button')].find(b => b.dataset.rule === rule);
        if (button) expand(button);
        else grid.innerHTML = warning('Requirement unavailable in this run.');
    }
    function filter() {
        if (params.has('rule')) {
            params.delete('rule');
            history.replaceState({}, '', '?' + params);
        }
        update();
    }
    for (const id of ['req-search', 'req-level', 'req-side', 'req-result']) $(id).oninput = filter;
    $('req-clear').onclick = () => {
        $('req-search').value = $('req-level').value = $('req-result').value = '';
        $('req-side').value = 'status';
        filter();
    };
}

function evidence(id, metrics, data) {
    const m = metrics[id];
    let detail;
    if (id === 'coverage') detail = (m.requirements ? link(href({ run: $('run').value, platform: $('platform').value,
        tab: 'requirements' }), 'Inspect ' + m.requirements.total + ' mapped requirements and topics ↗') : '') + table(['Section', 'Title', 'Result'], m.sections.map(r =>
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

function releases(data) {
    const changes = data.packages.flatMap(row => (row.changes ?? []).map(c =>
        [esc(row.title), esc(c.key.join(' / ')), c.required ? 'Required' : 'Survey', esc(c.git), esc(c.release)]));
    $('view').innerHTML = panel('<h2>Published packages</h2><p>Each run replaces one pinned library pair. ' +
        'The other four implementations stay on Git. Counts cover the full comparison, including all exchanges.</p>' +
        (data.platform ? '<p>Baseline · ' + platformName(data.platform) + ' · ' + revision('conformance', data.sha) +
            ' · ' + link('releases.json', 'Download results') + '</p>' : warning('No package comparison in this CI run.')) +
        table(['Registry', 'Metrological CBOR', 'COSE', 'Result', 'Required checks'], data.packages.map(row => [
            link('badges/release-' + row.id + '.json', row.title + ' badge'),
            ...row.packages.map((name, i) => '<strong>' + esc(row.versions?.[i]) + '</strong><br>' + esc(name)),
            flag(row.status), row.total ? num(row.pass) + ' / ' + num(row.total) : '—'])) +
        '<p>Unpublished means neither package has a stable release in this registry. ' +
        'Incomplete pairs and packages awaiting ownership review are not run.</p>') +
        (changes.length ? panel('<h2>Changed decisions</h2>' +
            table(['Registry', 'Check', 'Class', 'Git', 'Release'], changes)) : '');
}

function explorer(list, base, run, platform, query) {
    const selected = list.find(c => c.id === query.get('case') && c.suite === query.get('suite'));
    const filter = (id, label, values) => '<label>' + label + '<select id="' + id + '">' +
        option('', 'All', true) + values.map(v => option(v, v)).join('') + '</select></label>';
    $('view').innerHTML = panel('<h2>Vector explorer</h2><div class="items filters">' +
        '<label>Search<input type="search" id="search" placeholder="Case ID or description"></label>' +
        filter('suite', 'Suite', [...new Set(list.map(c => c.suite))].sort()) +
        filter('klass', 'Class', ['normative', 'survey']) + filter('result', 'Result', ['pass', 'fail', 'missing', 'survey']) +
        '</div><div class="items"><label class="picker"><span id="matches"></span><select id="vector"></select></label>' +
        '<button id="prev">Previous</button><button id="next">Next</button></div>') + '<div id="case"></div>';
    const target = $('case');
    const picker = $('vector');
    const pretty = obj => '<pre>' + esc(JSON.stringify(obj, null, 2)) + '</pre>';
    const details = (label, body) => '<details><summary>' + label + '</summary>' + body + '</details>';
    const results = rows => table(['Check', 'Class', 'Result', 'Observation'], rows.map(c =>
        [esc(c.check), esc(c.klass), flag(c.outcome), esc(c.detail)]));
    let ticket = 0;
    async function open(update) {
        const request = ++ticket;
        $('prev').disabled = picker.selectedIndex <= 0;
        $('next').disabled = picker.selectedIndex < 0 || picker.selectedIndex >= picker.length - 1;
        if (picker.selectedIndex < 0) {
            target.innerHTML = warning(update ? 'No matching cases.' : 'Case unavailable in this run.');
            return;
        }
        const item = list[Number(picker.value)];
        const url = href({ tab: 'vectors', run: run.kind, platform, suite: item.suite, case: item.id });
        if (update) history.replaceState({}, '', url);
        target.textContent = 'Loading vector…';
        const data = await get(base + 'cases/' + item.number + '.json');
        if (request !== ticket || !target.isConnected) return;
        const { vector, observations, examples, checks } = data;
        const choices = byteSources(examples);
        const selector = (id, name) => '<label>' + name + '<select id="' + id + '">' +
            choices.map((e, i) => option(i, e.label, false)).join('') + '</select></label>';
        if (vector.id !== item.id || data.suite !== item.suite) throw new Error('Vector index mismatch');
        const download = 'data:application/json;charset=utf-8,' + encodeURIComponent(JSON.stringify({
            suite: item.suite, cases: [vector],
        }, null, 2));
        const other = checks.filter(c => !Object.hasOwn(readers, c.impl));
        target.innerHTML = panel('<div class="bar"><h3>' + esc(item.id) + '</h3>' + flag(item.status) +
            link(url, 'Case link') + '<a download="vector-' + item.number + '.json" href="' + download +
            '">Download JSON ↓</a></div><p>' + esc(item.description ?? item.suite) + '</p>' +
            (examples.length ? '<div class="items">' + selector('bytes', 'CBOR source') +
                (choices.length > 1 ? selector('compare-bytes', 'Compare with') : '') +
                '<div id="validator-link"></div></div><dl id="formats"></dl><div id="inspection"></div>' :
                '<p>No CBOR bytes available for this case.</p>') +
            details('Input and expectations', pretty(vector))) +
            panel('<h3>Recorded results</h3>' + Object.entries(readers).map(([id, name]) => {
                const rows = checks.filter(c => c.impl === id);
                const required = rows.filter(c => c.klass === 'normative');
                const status = !observations[id] || !rows.length ? 'missing' : !required.length ? 'survey' :
                    required.every(c => c.pass) ? 'pass' : 'fail';
                return details(name + ' · ' + flag(status) + ' · ' + rows.length + ' checks',
                    results(rows) + pretty(observations[id]));
            }).join('') + (other.length ? details('Agreement and independent checks', results(other)) : ''));
        if (!examples.length) return;
        const compareWith = $('compare-bytes');
        if (compareWith) {
            const firstReader = choices.findIndex(c => !/^(Input|Expected)/.test(c.label));
            compareWith.selectedIndex = Math.max(1, firstReader);
        }
        let previous = 0;
        const show = () => {
            const index = $('bytes').selectedIndex;
            if (compareWith) {
                if (compareWith.selectedIndex === index) compareWith.selectedIndex = previous;
                compareWith.options[previous].disabled = false;
                compareWith.options[index].disabled = true;
            }
            previous = index;
            const left = choices[index], right = compareWith && choices[compareWith.selectedIndex];
            const { hex, base64, notation } = left.example;
            $('inspection').classList.toggle('paired', !!right);
            $('inspection').innerHTML = inspection(left, right, esc);
            const toggle = $('tree-toggle');
            if (toggle) {
                const branches = [...document.querySelectorAll('.wire-tree details')];
                const update = () => {
                    toggle.textContent = branches.every(d => d.open) ? 'Collapse all' : 'Expand all';
                };
                toggle.hidden = !branches.length;
                for (const branch of branches) branch.ontoggle = update;
                toggle.onclick = () => {
                    const open = !branches.every(d => d.open);
                    for (const branch of branches) branch.open = open;
                    update();
                };
                update();
            }
            $('formats').innerHTML = [['Base64', base64], ['CBOR diagnostic', notation ??
                'Unavailable for this input']].map(([label, value]) => '<dt>' + label +
                    '</dt><dd tabindex="0"><code>' + esc(value) + '</code></dd>').join('');
            $('validator-link').innerHTML = hex.length <= 65536 && /^(?:[0-9A-F]{2})+$/.test(hex)
                ? '<a target="_blank" rel="noopener noreferrer" href="https://vanaheimr.github.io/MetrologicalCBORValidator/#cbor=' +
                    hex + '">Open in validator ↗</a>' : 'Exceeds the 32 KiB link limit.';
        };
        $('bytes').onchange = show;
        if (compareWith) compareWith.onchange = show;
        show();
    }
    const refresh = (update = true) => {
        const q = $('search').value.toLowerCase();
        const matches = list.filter(c => (!$('suite').value || c.suite === $('suite').value) &&
            (!$('klass').value || c.classes.includes($('klass').value)) &&
            (!$('result').value || c.status === $('result').value) &&
            [c.suite, c.id, c.description].join(' ').toLowerCase().includes(q));
        $('matches').textContent = 'Case · ' + matches.length + ' of ' + list.length;
        picker.innerHTML = matches.map(c => option(c.number, c.suite + ' / ' + c.id, !update && c === selected)).join('');
        if (!update && query.has('case') && !selected) picker.selectedIndex = -1;
        open(update).catch(showError);
    };
    for (const id of ['search', 'suite', 'klass', 'result']) $(id).oninput = () => refresh();
    picker.onchange = () => open(true).catch(showError);
    $('prev').onclick = () => { picker.selectedIndex--; picker.onchange(); };
    $('next').onclick = () => { picker.selectedIndex++; picker.onchange(); };
    refresh(false);
}

async function render() {
    const ticket = ++generation;
    const q = new URLSearchParams(location.search);
    const packages = q.get('tab') === 'releases';
    const run = packages ? runs[0] : runs.find(r => r.latest && r.kind === q.get('run')) ?? runs[0];
    $('run').disabled = $('platform').disabled = packages;
    const p = packages ? run.platforms.at(-1) : run.platforms.includes(q.get('platform')) ? q.get('platform') : run.focus[q.get('area') ?? 'signing'] ?? run.platforms[0];
    const base = run.kind + '/' + p + '/';
    const id = Object.hasOwn(labels, q.get('area')) ? q.get('area') : 'signing';
    const tab = ['sources', 'history', 'vectors', 'releases', 'requirements'].includes(q.get('tab')) ? q.get('tab') :
        Object.hasOwn(areas, id) ? 'exchange' : 'evidence';
    $('run').innerHTML = runs.filter(r => r.latest).map(r => option(r.kind, runName(r), r === run)).join('');
    $('platform').innerHTML = run.platforms.map(k => option(k, platformName(k), p === k)).join('');
    $('origin').innerHTML = flag(run.status) + (run.id ? link(workflow(run), 'Actions ↗') : '') +
        '<span>' + date(run) + ' UTC</span>' + revision('conformance', run.sha);
    document.querySelectorAll('nav button').forEach(b => b.setAttribute('aria-current', b.dataset.tab === tab));
    $('view').replaceChildren();
    $('summary').replaceChildren();
    $('notice').textContent = 'Loading results…';
    if (tab === 'releases') {
        const info = await get('releases.json');
        if (ticket !== generation) return;
        $('notice').textContent = '';
        if (info.platform) $('platform').value = info.platform;
        return releases(info);
    }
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
    if (tab === 'requirements') {
        if (!metrics.coverage.requirements) {
            $('view').innerHTML = warning('No requirement evidence was recorded for this run and platform.');
            return;
        }
        const info = await get(base + 'requirements.json');
        if (ticket === generation) requirementView(info, run, p, base,
            !data.missing.some(v => ['vectors', 'verdicts'].includes(v)));
        return;
    }
    if (tab === 'vectors') {
        if (data.missing.some(v => ['vectors', 'verdicts'].includes(v))) return;
        const list = await get(base + 'vectors.json');
        if (ticket === generation) explorer(list, base, run, p, q);
        return;
    }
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
    if (tab) navigate({ tab, rule: null, area: tab === 'evidence' ? 'coverage' : null, pair: null });
    if (area) navigate({ area, pair: null });
    if (pair) navigate({ pair });
});
window.onpopstate = () => render().catch(showError);
get('index.json').then(data => { runs = data; return render(); }).catch(showError);
