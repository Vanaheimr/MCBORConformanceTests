import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import { labels } from '../compare/dashboard/model.mjs';
import { registries } from '../compare/releases/registries.mjs';

const live = process.env.DASHBOARD_URL;
async function audit(page) {
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa',
        'wcag22aa']).analyze();
    expect(violations.map(v => [v.id, v.nodes.slice(0, 3).map(n => [n.target, n.failureSummary])])).toEqual([]);
}

test('badges and the versioned download', async ({ request }) => {
    for (const id of [...Object.keys(labels), ...Object.keys(registries).map(k => 'release-' + k)]) {
        const response = await request.get('badges/' + id + '.json');
        expect(response.ok(), id).toBe(true);
        expect(await response.json()).toMatchObject({ schemaVersion: 1, label: expect.any(String),
            color: expect.any(String), message: expect.stringMatching(/\S/) });
    }
    const expected = process.env.DASHBOARD_INDEX_SHA;
    const index = await request.get('index.json' + (expected ? '?sha=' + expected : ''));
    if (expected)
        expect(createHash('sha256').update(await index.body()).digest('hex')).toBe(expected);
    for (const run of (await index.json()).filter(r => r.latest)) {
        for (const p of run.available) {
            const meta = await (await request.get('history/' + run.key + '-' + p + '.json')).json();
            if (meta.missing.includes('vectors')) continue;
            if (!meta.missing.includes('verdicts') && !live) {
                const base = 'results/pages/' + run.kind + '/' + p;
                const cases = JSON.parse(readFileSync(base + '/vectors.json'));
                expect(cases.length).toBeGreaterThan(0);
                const { coverage } = JSON.parse(readFileSync(base + '/metrics.json'));
                if (coverage.requirements) {
                    const info = JSON.parse(readFileSync(base + '/requirements.json'));
                    expect(info.totals).toEqual(coverage.requirements);
                    const ids = new Set(cases.map(c => c.suite + ':' + c.id));
                    const links = info.rows.flatMap(row => row.evidence.map(e => e.suite + ':' + e.caseId));
                    expect(links.filter(id => !ids.has(id))).toEqual([]);
                }
                for (const c of cases) {
                    const item = JSON.parse(readFileSync(base + '/cases/' + c.number + '.json'));
                    expect([item.suite, item.vector.id]).toEqual([c.suite, c.id]);
                }
            }
            const archive = await request.get(run.kind + '/' + p + '/vectors.tar.gz');
            expect(archive.ok()).toBe(true);
            expect([...(await archive.body()).subarray(0, 2)]).toEqual([31, 139]);
        }
    }
});

test('matrices, case links, evidence and run history', async ({ page }) => {
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    await page.goto('./');
    await expect(page.locator('nav')).toBeVisible();
    await expect(page.locator('#notice')).not.toContainText('Loading');
    if (!await page.locator('#origin a[href$="report.html"]').count()) {
        await expect(page.locator('#notice .warning')).toBeVisible();
        return;
    }
    await expect(page.locator('.matrix button')).toHaveCount(20);
    await audit(page);
    await page.click('[data-area=macs]');
    await expect(page.locator('#view h2').last()).toContainText('MACs');
    await page.click('[data-pair="go→rust"]');
    await expect(page.locator('#view h2').last()).toContainText('Go → Rust');
    await page.fill('#filter', 'mac0-short-key');
    const report = page.locator('#cases a[href*="report.html"]').first();
    if (!await page.locator('#notice').innerText()) {
        await expect(report).toBeVisible();
        const inspect = page.locator('#cases a').filter({ hasText: 'Inspect' }).first();
        await expect(inspect).toHaveAttribute('href', /tab=vectors.*case=mac0-short-key/);
    }
    if (await report.count()) {
        await report.click();
        await expect(page.locator('#drawer.open #d-title')).toContainText('go→rust');
    }
    await page.goto('?area=coverage');
    await expect(page.locator('.detail')).toBeVisible();
    await audit(page);
    for (const tab of ['sources', 'history', 'releases']) {
        await page.click('[data-tab=' + tab + ']');
        await expect(page.locator('#view table').first()).toBeVisible();
        if (tab === 'releases') await expect(page.locator('#view tbody').first().locator('tr')).toHaveCount(5);
        await audit(page);
    }
    expect(errors).toEqual([]);
});

test('requirements distinguish controls, gaps, surveys and individual reader evidence', async ({ page, request }, info) => {
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    await page.goto('?tab=requirements');
    const unavailable = page.locator('#view .warning, #notice .warning').filter({ hasText: /No requirement evidence|No results/ });
    await expect(page.locator('#req-count').or(unavailable)).toBeVisible();
    if (!await page.locator('#req-count').count()) {
        await expect(unavailable).toBeVisible();
        return;
    }
    const grid = page.locator('#req-grid');
    const url = await page.getByText('Evidence JSON', { exact: false }).getAttribute('href');
    const report = await (await request.get(url)).json();
    await expect(grid.locator('[data-rule]')).toHaveCount(report.totals.total);
    await page.selectOption('#req-side', 'negative');
    await page.selectOption('#req-result', 'gap');
    await expect(grid.locator('[data-rule]')).toHaveCount(report.negative.gap);
    await page.click('#req-clear');
    await page.selectOption('#req-level', 'SHOULD');
    await page.selectOption('#req-result', 'survey');
    await expect(grid.locator('[data-rule="json.escape"]')).toBeVisible();
    await page.click('#req-clear');
    await page.fill('#req-search', 'value.float');
    await page.click('[data-rule="value.float"]');
    await expect(grid.locator('.req-detail')).toContainText('Positive evidence');
    await expect(grid.locator('.req-detail')).toContainText('Negative evidence');
    await expect(grid.locator('.req-detail')).toContainText('values-invalid / value-float');
    await expect(grid.getByText('Rule link')).toHaveAttribute('href', /rule=value.float/);
    await audit(page);
    if (process.env.MCBOR_SCREEN_DIR) await page.screenshot({
        path: join(process.env.MCBOR_SCREEN_DIR, 'requirements-' + info.project.name + '.png'), fullPage: true,
    });
    const vector = grid.getByText('values-invalid / value-float');
    if (await vector.getAttribute('href')) {
        await vector.click();
        await expect(page.locator('#case h3').first()).toHaveText('value-float');
    }
    await page.goto('?tab=requirements&rule=security.limits');
    await expect(grid.locator('.req-detail')).toContainText('numeric reconstruction bound');
    await expect(grid.locator('.req-detail .warning')).toBeVisible();
    await page.click('#req-clear');
    await expect(page).not.toHaveURL(/rule=/);
    await expect(grid.locator('[data-rule]')).toHaveCount(report.totals.total);
    expect(errors).toEqual([]);
});

test('vector search, five observations, deep link, JSON and validator', async ({ page }, info) => {
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    await page.goto('?tab=vectors');
    await expect(page.locator('#view h2, #notice .warning').first()).toBeVisible();
    if (!await page.locator('#search').count()) {
        await expect(page.locator('#notice .warning')).toContainText(/vectors|verdicts|No results/);
        return;
    }
    await page.selectOption('#suite', 'values');
    await page.selectOption('#klass', 'normative');
    await page.fill('#search', 'spec5-01-int-ampere');
    await expect(page.locator('#vector option')).toHaveCount(1);
    await expect(page.locator('#case h3').first()).toHaveText('spec5-01-int-ampere');
    await expect(page.locator('#formats')).toContainText('44252([5, 4])');
    await expect(page.locator('#formats')).toContainText(Buffer.from('D9ACDC820504', 'hex').toString('base64'));
    for (const name of ['C#', 'TypeScript', 'Python', 'Rust', 'Go'])
        await expect(page.locator('#case summary').filter({ hasText: name }).first()).toBeVisible();
    await audit(page);
    if (process.env.MCBOR_SCREEN_DIR) await page.screenshot({
        path: join(process.env.MCBOR_SCREEN_DIR, 'vectors-' + info.project.name + '.png'), fullPage: true,
    });
    const download = page.waitForEvent('download');
    await page.getByText('Download JSON', { exact: false }).click();
    expect(JSON.parse(readFileSync(await (await download).path())).cases[0].hex.toUpperCase()).toBe('D9ACDC820504');
    await page.reload();
    await expect(page.locator('#validator-link a')).toHaveAttribute('href',
        'https://vanaheimr.github.io/MetrologicalCBORValidator/#cbor=D9ACDC820504');
    if (live || process.env.CHECK_VALIDATOR) {
        const opened = page.context().waitForEvent('page');
        await page.click('#validator-link a');
        const validator = await opened;
        await expect(validator.locator('#input')).toHaveValue(/D9ACDC\s*82\s*05\s*04/i, { timeout: 25000 });
        await expect(validator).toHaveURL(/MetrologicalCBORValidator\/$/);
    }
    await page.fill('#search', 'spec5-07-symbolic-unit');
    await expect(page.locator('#inspection [role=status]')).toHaveText('First difference at byte 9 · 12 bytes vs 11 bytes');
    await expect(page.locator('.wire-hex mark')).toHaveText(['61 41', '04']);
    await expect(page.locator('.wire-tree')).toContainText('@9 · 2 B');
    await expect(page.locator('.wire-tree')).toContainText('@9 · 1 B');
    await audit(page);
    if (process.env.MCBOR_SCREEN_DIR) await page.locator('#case .panel').first().screenshot({
        path: join(process.env.MCBOR_SCREEN_DIR, 'structure-' + info.project.name + '.png'),
    });
    await page.selectOption('#bytes', { label: 'Expected · reencode' });
    for (const name of ['C#', 'TypeScript', 'Python', 'Rust', 'Go']) {
        await page.selectOption('#compare-bytes', { label: name + ' · reencode' });
        await expect(page.locator('#inspection [role=status]')).toHaveText('Identical bytes · 11 bytes');
        await expect(page.locator('.wire-hex mark')).toHaveCount(0);
    }
    await page.fill('#search', 'sign1-non-canonical-payload');
    await expect(page.locator('.wire-tree')).toContainText('COSE_Sign1');
    await page.getByRole('button', { name: 'Expand all' }).click();
    await expect(page.locator('.wire-tree')).toContainText('Protected map');
    await expect(page.locator('.wire-tree')).toContainText('Algorithm');
    await expect(page.locator('.wire-tree')).toContainText('Unprotected');
    await expect(page.locator('.wire-tree')).toContainText('Embedded CBOR');
    await expect(page.locator('.wire-tree')).toContainText('Signature');
    await audit(page);
    await page.getByRole('button', { name: 'Collapse all' }).click();
    await expect(page.locator('.wire-tree details[open]')).toHaveCount(0);
    await page.fill('#search', 'utf8-lone-continuation');
    await expect(page.locator('.wire-hex .warning')).toContainText('INVALID_UTF8');
    await expect(page.locator('.wire-hex code')).toHaveText('61 80');
    await expect(page.locator('#compare-bytes')).toHaveCount(0);
    await expect(page.locator('.wire-tree')).toHaveCount(0);
    await page.fill('#search', 'a-chain-of-seventeen-certificates');
    await expect(page.locator('.wire-tree')).toContainText('Certificate chain');
    await audit(page);
    await page.fill('#search', 'no-such-vector');
    await expect(page.locator('#case')).toContainText('No matching cases');
    expect(errors).toEqual([]);
});
