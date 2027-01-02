import { requirements } from './requirements.mjs';
import { groups } from './profiles.mjs';

const sides = ['positive', 'negative'];
const priority = ['fail', 'gap', 'survey', 'pass'];
const worst = states => priority.find(status => states.includes(status)) ?? 'na';
const key = (...parts) => JSON.stringify(parts);
const words = /\b(?:MUST NOT|MUST|SHOULD NOT|SHOULD|MAY|SHALL NOT|SHALL|REQUIRED|OPTIONAL|RECOMMENDED|RECOMMENDS)\b/g;

// Bind references within their own section, independent of line-number drift.
// New uppercase obligations require review even under an already green heading.
export function locateRequirements(sources, sections, catalogue = requirements) {
    const locations = new Map(), pending = new Map(), errors = [];
    for (const [document, source] of Object.entries(sources)) {
        const lines = source.split(/\r?\n/);
        const headers = sections.filter(row => row.document === document);
        let fence;
        for (const [i, line] of lines.entries()) {
            const marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line)?.[1];
            if (marker && !fence) fence = marker;
            else if (fence && marker?.startsWith(fence)) fence = undefined;
            // The ABNF includes a normative comment on uncertainty.
            if (fence && !/^uncertainty\s+=.*; MUST NOT be negative/.test(line)) continue;
            // These passages discuss the force of the preceding recommendation.
            const reviewed = line.replace('why it is a SHOULD here and not a MUST:', t => ' '.repeat(t.length))
                .replace(/^This is RECOMMENDED rather than required,/, t => ' '.repeat(t.length));
            for (const m of reviewed.matchAll(words))
                pending.set(key(document, i, m.index), document + ' line ' + (i + 1) + ' ' + m[0]);
        }
        for (const r of catalogue.filter(r => r.document === document)) {
            const h = headers.findIndex(row => row.number === r.number);
            const matches = [];
            if (h >= 0) {
                for (let i = headers[h].line; i < (headers[h + 1]?.line - 1 || lines.length); i++)
                    if (lines[i].includes(r.anchor)) matches.push(i);
            }
            if (matches.length !== 1) {
                errors.push(r.id + ' missing or ambiguous source anchor ' + r.anchor);
                continue;
            }
            const i = matches[0];
            const marker = r.anchor.match(words)?.[0];
            if (r.level !== 'Rule') {
                if (!marker || (marker === 'RECOMMENDS' ? 'SHOULD' : marker) !== r.level)
                    errors.push(r.id + ' keyword mismatch');
                else {
                    const position = lines[i].indexOf(r.anchor) + r.anchor.indexOf(marker);
                    const actual = [...lines[i].matchAll(words)].find(m => m.index === position);
                    if (actual?.[0] !== marker) errors.push(r.id + ' changed keyword');
                    else pending.delete(key(document, i, position));
                }
            }
            locations.set(r.id, { line: i + 1, url: headers[h].url.replace(/#L\d+$/, '#L' + (i + 1)) });
        }
    }
    for (const location of pending.values()) errors.push('Unreviewed keyword at ' + location);
    return { locations, errors };
}

function totals(rows, status) {
    const result = { total: rows.length };
    for (const state of [...priority, 'na']) result[state] = rows.filter(row => status(row) === state).length;
    return result;
}

export function requirementCoverage({ sources, sections, readers, profile, vectors, verdicts, catalogue = requirements }) {
    const { locations, errors } = locateRequirements(sources, sections, catalogue);
    const index = new Map();
    for (const v of verdicts) {
        const id = key(v.suite, v.caseId, v.check, v.impl);
        index.set(id, index.has(id) ? null : v);
    }
    const ids = new Set();
    const rows = [];
    for (const r of catalogue) {
        const { id, title, level } = r;
        if (ids.has(id) || !groups[r.profile]) throw new Error('Invalid requirement ' + id);
        ids.add(id);
        if (profile !== 'all' && profile !== r.profile) continue;
        const topic = r.suite && sections.find(row => row.suite === r.suite);
        const ref = topic || r;
        const row = { id, title, level, document: ref.document, number: ref.number,
            ...locations.get(id), cells: {}, evidence: [], gaps: {} };
        if (r.suite) {
            if (!topic) errors.push(id + ' missing topic');
            else row.url = topic.url;
        }
        for (const name of readers) row.cells[name] = {};
        for (const side of sides) {
            const probes = r[side];
            if (probes === null && side === 'negative') {
                for (const name of readers) row.cells[name][side] = 'na';
                continue;
            }
            if (typeof probes === 'string' && probes.trim()) {
                row.gaps[side] = probes;
                for (const name of readers) row.cells[name][side] = 'gap';
                continue;
            }
            if (!Array.isArray(probes) || !probes.length) throw new Error(id + ' empty ' + side + ' mapping');
            for (const { suite, caseId, check, klass } of probes) {
                if (!groups[r.profile].includes(suite) || !vectors[suite]?.some(c => c.id === caseId))
                    errors.push(id + ' unknown vector ' + suite + ':' + caseId);
                const outcomes = {};
                for (const name of readers) {
                    const checks = check.includes('{pair}') ? readers.filter(peer => peer !== name)
                        .map(peer => check.replace('{pair}', peer + '→' + name)) : [check];
                    outcomes[name] = worst(checks.map(operation => {
                        const v = index.get(key(suite, caseId, operation, name));
                        if (!v || v.klass !== klass || !(klass === 'survey' ? v.outcome === 'info' :
                            v.outcome === 'pass' || v.outcome === 'fail')) {
                            errors.push([id, suite, caseId, operation, name, 'missing, duplicate or reclassified'].join(' / '));
                            return 'gap';
                        }
                        return v.outcome === 'info' ? 'survey' : v.outcome;
                    }));
                }
                row.evidence.push({ side, suite, caseId, check, klass, outcomes });
            }
            for (const name of readers)
                row.cells[name][side] = worst(row.evidence.filter(e => e.side === side).map(e => e.outcomes[name]));
        }
        for (const side of sides) row[side] = worst(readers.map(name => row.cells[name][side]));
        row.status = worst([row.positive, row.negative]);
        rows.push(row);
    }
    return { rows, errors, totals: totals(rows, r => r.status),
        positive: totals(rows, r => r.positive), negative: totals(rows, r => r.negative) };
}

export function renderRequirements(data, readers) {
    const { total, pass, fail, gap, survey } = data.totals;
    const summary = '### Requirement coverage\n\n' + pass + ' of ' + total + ' mapped rows pass. Failures ' +
        fail + ' · gaps ' + gap + ' · survey ' + survey + '. These are separate from section counts.\n\n' +
        sides.map(side => {
            const t = data[side];
            return '- ' + side + ' evidence · ' + t.pass + '/' + (t.total - t.na) + ' pass · ' +
                t.fail + ' fail · ' + t.gap + ' gap · ' + t.survey + ' survey · ' + t.na + ' inapplicable';
        }).join('\n') + '\n\n';
    const lines = ['## Requirement matrix', '', 'Each reader shows positive / negative evidence. ' +
        'A dash means no refusal is applicable. Survey evidence never counts as a pass.', '',
        '| Source | Rule | C# | TypeScript | Python | Rust | Go | Result |',
        '|---|---|---|---|---|---|---|---|'];
    for (const r of data.rows) {
        const cells = readers.map(name => sides.map(s => r.cells[name][s] === 'na' ? '—' : r.cells[name][s]).join(' / '));
        lines.push('| [' + r.id + '](' + r.url + ') | ' + r.level + ' · ' + r.title + ' | ' + cells.join(' | ') + ' | ' + r.status + ' |');
    }
    lines.push('', '## Requirement evidence', '');
    for (const r of data.rows) {
        lines.push('### ' + r.id + ' · ' + r.title, '');
        for (const side of sides) {
            if (r.gaps[side]) lines.push('- ' + side + ' gap · ' + r.gaps[side]);
            for (const e of r.evidence.filter(e => e.side === side))
                lines.push('- ' + side + ' · \x60' + e.suite + ':' + e.caseId + '\x60 · \x60' + e.check + '\x60 · ' + e.klass);
        }
        lines.push('');
    }
    return { summary, markdown: lines.join('\n') };
}
