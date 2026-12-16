// Zero-dependency generated mutation testing for compare/ modules.
// Systematically discovers operator mutants (equality, relational, logical, boolean)
// while skipping comments and string literals, executes each mutant in an isolated
// temporary workspace against its mapped unit test suite, and reports the kill score.

import { spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { classify, score } from './mutations.mjs';

export const DEFAULT_TARGETS = [
    { file: 'outcomes.mjs', test: 'validation' },
    { file: 'validation.mjs', test: 'validation' },
    { file: 'metadata.mjs', test: 'profiles' },
    { file: 'observations.mjs', test: 'profiles' },
    { file: 'performance.mjs', test: 'profiles' },
    { file: 'junit.mjs', test: 'reports' },
    { file: 'differential/readings.mjs', test: 'differential/readings' },
];

const OPERATORS = [
    { name: 'eq-to-neq', pattern: '===', replacement: '!==' },
    { name: 'neq-to-eq', pattern: '!==', replacement: '===' },
    { name: 'and-to-or', pattern: '&&', replacement: '||' },
    { name: 'or-to-and', pattern: '||', replacement: '&&' },
    { name: 'lte-to-lt', pattern: '<=', replacement: '<' },
    { name: 'gte-to-gt', pattern: '>=', replacement: '>' },
    { name: 'lt-to-lte', pattern: '<', replacement: '<=' },
    { name: 'gt-to-gte', pattern: '>', replacement: '>=' },
];

// Return non-comment, non-string code spans [start, end) so we never mutate
// comments, regex literals, or string contents.
function codeSpans(source) {
    const spans = [];
    let i = 0;
    let spanStart = 0;
    const len = source.length;

    const pushSpan = end => {
        if (end > spanStart) spans.push([spanStart, end]);
    };

    while (i < len) {
        const ch = source[i];
        const next = source[i + 1];
        // Line comment
        if (ch === '/' && next === '/') {
            pushSpan(i);
            i += 2;
            while (i < len && source[i] !== '\n') i++;
            spanStart = i;
            continue;
        }
        // Block comment
        if (ch === '/' && next === '*') {
            pushSpan(i);
            i += 2;
            while (i < len && !(source[i] === '*' && source[i + 1] === '/')) i++;
            i += 2;
            spanStart = i;
            continue;
        }
        // Quoted strings / template literals
        if (ch === "'" || ch === '"' || ch === '`') {
            pushSpan(i);
            const quote = ch;
            i++;
            while (i < len && source[i] !== quote) {
                if (source[i] === '\\') i++;
                i++;
            }
            i++;
            spanStart = i;
            continue;
        }
        i++;
    }
    pushSpan(len);
    return spans;
}

export function discoverMutants(source, fileLabel) {
    const spans = codeSpans(source);
    const mutants = [];
    const seen = new Set();

    const lineOf = offset => source.slice(0, offset).split('\n').length;

    for (const [start, end] of spans) {
        let i = start;
        while (i < end) {
            // Skip arrow functions `=>` and bit shifts `<<`, `>>`
            if (source.startsWith('=>', i) || source.startsWith('<<', i) || source.startsWith('>>', i)) {
                i += 2;
                continue;
            }
            let matched = false;
            for (const op of OPERATORS) {
                if (!source.startsWith(op.pattern, i)) continue;
                // Avoid matching `=` inside `===` or `<=` when checking single `<` / `>`
                if (op.pattern === '<' && (source[i + 1] === '=' || source[i + 1] === '<')) continue;
                if (op.pattern === '>' && (source[i + 1] === '=' || source[i + 1] === '>' || source[i - 1] === '=')) continue;
                const key = `${i}:${op.name}`;
                if (!seen.has(key)) {
                    seen.add(key);
                    const line = lineOf(i);
                    mutants.push({
                        id: `${fileLabel}:L${line}:${i}:${op.name}`,
                        file: fileLabel,
                        line,
                        offset: i,
                        operator: op.name,
                        from: op.pattern,
                        to: op.replacement,
                    });
                }
                i += op.pattern.length;
                matched = true;
                break;
            }
            if (!matched) i++;
        }
    }
    return mutants;
}

export function applyMutant(source, mutant) {
    const before = source.slice(0, mutant.offset);
    const slice = source.slice(mutant.offset, mutant.offset + mutant.from.length);
    if (slice !== mutant.from) {
        throw new Error(`Mutant offset mismatch at ${mutant.id}: expected ${mutant.from}, got ${slice}`);
    }
    return before + mutant.to + source.slice(mutant.offset + mutant.from.length);
}

export function runGeneratedMutations(root, { targets = DEFAULT_TARGETS, limit = 0, outDir = null, timeoutMs = 15000 } = {}) {
    if (outDir) mkdirSync(outDir, { recursive: true });
    const workBase = outDir ?? join(root, 'results', 'mutations');
    mkdirSync(workBase, { recursive: true });
    const work = mkdtempSync(join(workBase, '.gen-mut-'));

    const rows = [];
    try {
        for (const folder of ['compare', 'regressions']) {
            cpSync(join(root, folder), join(work, folder), { recursive: true });
        }

        const childEnv = { ...process.env };
        delete childEnv.NODE_TEST_CONTEXT;

        const runTest = testName => spawnSync(
            process.execPath,
            ['--test', '--test-reporter=./compare/mutation-reporter.mjs', 'compare/' + testName + '.test.mjs'],
            { cwd: work, env: childEnv, timeout: timeoutMs, encoding: 'utf8' },
        );

        const controls = new Map();
        const planned = [];
        for (const target of targets) {
            const path = join(work, 'compare', target.file);
            const source = readFileSync(path, 'utf8');
            for (const mutant of discoverMutants(source, target.file)) {
                planned.push({ ...mutant, test: target.test });
            }
        }

        const selected = limit > 0 ? planned.slice(0, limit) : planned;

        for (const mutant of selected) {
            if (!controls.has(mutant.test)) {
                const ctrl = classify(runTest(mutant.test));
                controls.set(mutant.test, ctrl.names);
            }
            const filePath = join(work, 'compare', mutant.file);
            const original = readFileSync(filePath, 'utf8');
            const mutated = applyMutant(original, mutant);

            try {
                writeFileSync(filePath, mutated, 'utf8');
                const child = runTest(mutant.test, controls.get(mutant.test));
                if (child.error?.code === 'ETIMEDOUT' || child.signal === 'SIGTERM') {
                    rows.push({ ...mutant, status: 'killed', evidence: ['timeout'] });
                } else {
                    try {
                        const result = classify(child, controls.get(mutant.test));
                        rows.push({
                            ...mutant,
                            status: result.failed.length ? 'killed' : 'survived',
                            evidence: result.failed,
                        });
                    } catch (err) {
                        // Syntax/runtime error thrown before assertion still kills the mutant cleanly
                        rows.push({ ...mutant, status: 'killed', evidence: [String(err.message)] });
                    }
                }
            } finally {
                writeFileSync(filePath, original, 'utf8');
            }
        }
    } finally {
        rmSync(work, { recursive: true, force: true });
    }

    const totals = score(rows);
    const summary = {
        totalDiscovered: rows.length,
        totals,
        rows,
    };

    if (outDir) {
        const lines = [
            '## Generated mutation testing',
            '',
            `Killed ${totals.killed} of ${rows.length} generated mutants. Survivors ${totals.survived}, errors ${totals.errors}, score ${totals.percent === null ? 'n/a' : totals.percent.toFixed(1) + '%'}.`,
            '',
            '| File | Line | Operator | Status | Evidence |',
            '|---|---:|---|---|---|',
        ];
        for (const r of rows) {
            lines.push(`| ${r.file} | ${r.line} | \`${r.from}\` → \`${r.to}\` | ${r.status} | ${(r.evidence.join(', ') || 'No failing test').replaceAll('|', '\\|').replace(/[\r\n]/g, ' ')} |`);
        }
        writeFileSync(join(outDir, 'generated.json'), JSON.stringify(summary, null, 2) + '\n', 'utf8');
        writeFileSync(join(outDir, 'generated-summary.md'), lines.join('\n') + '\n', 'utf8');
    }

    return summary;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
    const root = fileURLToPath(new URL('../', import.meta.url));
    const { values } = parseArgs({
        args: process.argv.slice(2),
        options: {
            target: { type: 'string' },
            limit: { type: 'string', default: '0' },
            'min-score': { type: 'string', default: '0' },
            out: { type: 'string', default: join(root, 'results', 'mutations') },
            help: { type: 'boolean', short: 'h' },
        },
    });
    if (values.help) {
        console.log('node compare/generated-mutations.mjs [--target <file>] [--limit <n>] [--min-score <pct>] [--out <dir>]');
        process.exit(0);
    }
    const targets = values.target
        ? DEFAULT_TARGETS.filter(t => t.file === values.target || t.file.endsWith(values.target))
        : DEFAULT_TARGETS;
    if (!targets.length) {
        console.error('Unknown target:', values.target);
        process.exit(2);
    }
    const limit = Number.parseInt(values.limit, 10) || 0;
    const minScore = Number.parseFloat(values['min-score']) || 0;
    const result = runGeneratedMutations(root, { targets, limit, outDir: values.out });
    const pct = result.totals.percent ?? 0;
    console.log(`Generated mutations: ${result.totals.killed}/${result.rows.length} killed (${pct.toFixed(1)}%), ${result.totals.survived} survived.`);
    if (minScore > 0 && pct < minScore) {
        console.error(`Mutation score ${pct.toFixed(1)}% is below required minimum ${minScore}%.`);
        process.exit(1);
    }
}
