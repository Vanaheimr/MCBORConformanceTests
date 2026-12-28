import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const read = file => readFileSync(file, 'utf8');
const archive = readdirSync('docs/findings').filter(f => f.endsWith('.md')).map(f => 'docs/findings/' + f);

test('the findings index preserves every historical section exactly once', () => {
    const expected = Array.from({ length: 31 }, (_, i) => i + 1);
    const numbers = archive.flatMap(file =>
        [...read(file).matchAll(/^## (\d+)\. /gm)].map(m => Number(m[1])));
    assert.deepEqual(numbers.sort((a, b) => a - b), expected);
    const entries = [...read('FINDINGS.md').matchAll(/<a id="(\d+)-/g)];
    assert.deepEqual(entries.map(m => Number(m[1])), expected);
});

test('the repository map covers every top-level submodule', () => {
    const paths = [...read('.gitmodules').matchAll(/^\s*path\s*=\s*(\S+)/gm)].map(m => m[1]);
    assert.ok(paths.length > 0);
    for (const file of ['docs/architecture.md', 'docs/dependencies.md']) {
        const links = new Set([...read(file).matchAll(/\]\(\.\.\/(libs\/[^)]+)\)/g)].map(m => m[1]));
        assert.deepEqual(links, new Set(paths), file);
    }
});

test('local documentation links resolve to files and section anchors', () => {
    for (const file of ['README.md', 'AGENTS.md', 'FINDINGS.md', 'ROADMAP.md', 'docs/architecture.md', 'docs/dependencies.md', 'docs/interop.md', 'docs/wycheproof.md', ...archive]) {
        for (const [, href] of read(file).matchAll(/\]\(([^)\s]+)\)/g)) {
            if (/^https?:/.test(href)) continue;
            const [path, anchor] = href.split('#');
            const target = path ? resolve(dirname(file), path) : file;
            assert.ok(existsSync(target), file + ' → ' + href);
            if (!anchor) continue;
            const text = read(target);
            const ids = [...text.matchAll(/^#+ (.+)$/gm)].map(m =>
                m[1].toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, '').replaceAll(' ', '-'));
            assert.ok(ids.includes(anchor) || text.includes('<a id="' + anchor + '">'), file + ' → ' + href);
        }
    }
});
