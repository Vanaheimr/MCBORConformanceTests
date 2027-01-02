import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { requirementCoverage, renderRequirements } from './requirement-coverage.mjs';
import { groups } from './profiles.mjs';
import { cryptoTopics, sections } from './sections.mjs';

const documents = { tag: 'README.md', text: 'metrological-text.md' };
const readers = ['csharp', 'typescript', 'python', 'rust', 'go'];
const suites = [...groups.mcbor, ...groups.json];

export function coverageInputs(root) {
    return [
        ...Object.values(documents).map(file => join(root, 'libs', 'specification', 'MetrologicalCBOR', file)),
        join(root, 'compare', 'sections.mjs'),
        join(root, 'compare', 'requirements.mjs'),
        join(root, 'compare', 'requirement-coverage.mjs'),
    ];
}

export function headings(markdown) {
    const found = new Map();
    let fence;
    for (const [index, line] of markdown.split(/\r?\n/).entries()) {
        const marker = /^ {0,3}(\x60{3,}|~{3,})/.exec(line)?.[1];
        if (marker && !fence) fence = marker;
        else if (fence && marker?.startsWith(fence)) fence = undefined;
        else if (!fence) {
            const match = /^#{2,6}\s+(\d+[a-z]?(?:\.\d+)*)(?:\.)?\s+(.+)$/.exec(line);
            if (!match) continue;
            const [, number, title] = match;
            if (found.has(number)) throw new Error('Duplicate section ' + number);
            found.set(number, { number, title: title.replaceAll('\x60', ''), line: index + 1 });
        }
    }
    if (!found.size) throw new Error('No numbered specification sections');
    return found;
}

function matches(rule, verdict) {
    return verdict.suite === rule.suite &&
        (rule.ids === '*' || rule.ids.includes(verdict.caseId)) &&
        rule.checks.some(c => c.endsWith('*') ? verdict.check.startsWith(c.slice(0, -1)) : verdict.check === c);
}

function cell(evidence, impl, fallback, rules) {
    const outcomes = { pass: 0, fail: 0, info: 0 };
    const own = evidence.filter(v => v.impl === impl);
    for (const v of own) outcomes[v.outcome]++;
    const missing = [];
    for (const rule of rules) {
        const matchesRule = own.filter(v => matches(rule, v));
        if (rule.ids === '*') {
            if (!matchesRule.length) missing.push(rule.suite + ':*');
        } else {
            for (const id of rule.ids)
                if (!matchesRule.some(v => v.caseId === id)) missing.push(rule.suite + ':' + id);
        }
    }
    const status = outcomes.fail ? 'fail' : missing.length ? 'gap' :
        outcomes.pass ? 'pass' : outcomes.info ? 'survey' : fallback;
    return { status, ...outcomes, missing };
}

export function matrix({ vectors, verdicts, metadata, sources, mapping = sections }) {
    const rows = [];
    const selected = suites.filter(s => Object.hasOwn(vectors, s));
    const remaining = new Set(selected.flatMap(s => vectors[s].map(c => s + ':' + c.id)));
    const direct = verdicts.filter(v => readers.includes(v.impl) && selected.includes(v.suite));
    const revision = metadata.repositories.specification?.commit;
    for (const [document, file] of Object.entries(documents)) {
        const index = headings(sources[document]);
        for (const number of Object.keys(mapping[document])) {
            if (!index.has(number)) throw new Error('Missing specification section ' + document + ' ' + number);
        }
        for (const heading of index.values()) {
            const ref = document + ' ' + heading.number;
            const entry = mapping[document][heading.number];
            const rules = Array.isArray(entry) ? entry : [];
            const row = { document, file, ...heading };
            row.url = 'https://github.com/OpenChargingTechnology/Whitepapers/blob/' +
                (revision ?? 'master') + '/MetrologicalCBOR/' + file + '#L' + heading.line;
            if (typeof entry === 'string') {
                rows.push({ ...row, status: 'context', note: entry });
                continue;
            }
            for (const rule of rules) {
                if (!suites.includes(rule.suite)) throw new Error(ref + ': unknown suite ' + rule.suite);
                if (selected.includes(rule.suite) && rule.ids !== '*')
                    for (const id of rule.ids)
                        if (!vectors[rule.suite].some(item => item.id === id))
                            throw new Error(ref + ': unknown vector ' + rule.suite + ':' + id);
            }
            const active = rules.filter(rule => selected.includes(rule.suite));
            const fallback = !entry ? 'unmapped' : !rules.length || active.length ? 'gap' : 'outside';
            const evidence = direct.filter(v => rules.some(rule => matches(rule, v))).map(
                ({ suite, caseId, check, impl, outcome }) => ({ suite, caseId, check, impl, outcome }));
            for (const v of evidence) remaining.delete(v.suite + ':' + v.caseId);
            const cells = Object.fromEntries(readers.map(name => [name, cell(evidence, name, fallback, active)]));
            const states = readers.map(name => cells[name].status);
            const status = ['fail', 'gap', 'survey'].find(value => states.includes(value)) ?? states[0];
            rows.push({ ...row, status, cells, evidence });
        }
    }
    for (const suite of [...groups.cose, ...groups.x509]) {
        if (!Object.hasOwn(vectors, suite)) continue;
        const [rfc, number, title] = cryptoTopics[suite];
        const peers = ['csharp', 'typescript', 'python', 'rust', 'go'];
        if (suite === 'cose-x509-messages') peers.push('arbiter');
        const evidence = verdicts.filter(v => v.suite === suite && peers.includes(v.impl))
            .map(({ suite, caseId, check, impl, outcome }) => ({ suite, caseId, check, impl, outcome }));
        const rule = { suite, checks: ['*'], ids: vectors[suite].map(c => c.id) };
        const cells = Object.fromEntries(peers.map(name => [name, cell(evidence, name, 'gap', [rule])]));
        const status = ['fail', 'gap', 'survey'].find(s => peers.some(n => cells[n].status === s)) ?? 'pass';
        // Parser limits are a shared implementation policy, not RFC constants.
        const document = rfc === null ? 'Library policy' : 'RFC ' + rfc;
        const url = rfc === null ? 'https://github.com/Vanaheimr/MCBORConformanceTests/blob/master/vectors/' + suite + '.json'
            : 'https://www.rfc-editor.org/rfc/rfc' + rfc + '.html#section-' + number;
        rows.push({ suite, document, number, title, status, cells, evidence, url });
    }
    const active = rows.filter(r => ['pass', 'fail', 'survey', 'gap'].includes(r.status));
    const count = status => rows.filter(r => r.status === status).length;
    return {
        profile: metadata.profile, specification: metadata.repositories.specification,
        totals: { sections: rows.length, active: active.length, pass: count('pass'), fail: count('fail'),
                  survey: count('survey'), gap: count('gap'), unmapped: count('unmapped'),
                  outside: count('outside'), context: count('context') },
        unlinkedVectors: [...remaining].sort(), rows,
    };
}

export function buildCoverage(root, vectors, report) {
    const paths = coverageInputs(root);
    const sources = Object.fromEntries(Object.keys(documents).map((name, i) =>
        [name, readFileSync(paths[i], 'utf8')]));
    const coverage = matrix({ ...report, vectors, sources });
    coverage.requirements = requirementCoverage({ sources, sections: coverage.rows, readers,
        profile: coverage.profile, vectors, verdicts: report.verdicts });
    return coverage;
}

function label(cell) {
    if (!cell.pass && !cell.fail && !cell.info) return cell.status;
    return [cell.pass && cell.pass + ' pass', cell.fail && '**' + cell.fail + ' FAIL**', cell.missing.length && 'gap',
            cell.info && cell.info + ' obs.'].filter(Boolean).join(', ');
}

export function renderCoverage({ rows, totals: t, unlinkedVectors, profile, requirements }) {
    const lines = [
        '## Specification coverage', '',
        'Profile **' + profile + '**. ' + (t.active
            ? t.pass + ' of ' + t.active + ' active sections have passing normative checks in all applicable readers and no mapped failures.'
            : 'No active sections.'),
        'Failures ' + t.fail + ' · gaps ' + t.gap + ' · survey only ' + t.survey + ' · unmapped ' + t.unmapped +
        ' · outside this profile ' + t.outside + ' · context ' + t.context + '.', '',
        'Counts refer to individual reader checks. A check can support multiple sections. Observations do not establish conformance.',
        'A passing section may still contain untested requirements, for example private unit IDs or decoder resource limits.',
        'RFC rows cover selected COSE and X.509 topics. DER checks cover framing only. Generated trials are separate.', '',
        '| Document | Section | C# | TypeScript | Python | Rust | Go | DER |',
        '|---|---|---|---|---|---|---|---|',
    ];
    for (const row of rows) {
        if (!row.cells) continue;
        const link = '[' + row.number + ' ' + row.title.replaceAll('|', '\\|') + '](' + row.url + ')';
        lines.push('| ' + row.document + ' | ' + link + ' | ' + [...readers, 'arbiter'].map(n => row.cells[n] ? label(row.cells[n]) : '—').join(' | ') + ' |');
    }
    lines.push('', 'See coverage.json for individual checks and coverage.md for the vector index.', '');
    const detail = requirements && renderRequirements(requirements, readers);
    if (detail) lines.push(detail.summary);
    const summary = lines.join('\n');
    if (detail) lines.push(detail.markdown);
    lines.push('## Vector index', '');
    for (const row of rows) {
        lines.push('### ' + row.document + ' ' + row.number + ' ' + row.title, '');
        const ids = new Set(row.evidence?.map(v => v.suite + ':' + v.caseId));
        lines.push(ids.size ? [...ids].sort().map(id => '\x60' + id + '\x60').join(', ') : row.note ?? row.status, '');
    }
    lines.push('## Unlinked vector cases', '', unlinkedVectors.join(', ') || 'None', '');
    return { summary, markdown: lines.join('\n') };
}
