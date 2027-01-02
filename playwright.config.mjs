import { defineConfig } from '@playwright/test';

const live = process.env.DASHBOARD_URL;
const baseURL = live || 'http://127.0.0.1:4179/';
export default defineConfig({
    testDir: './tests',
    outputDir: 'results/dashboard-tests',
    timeout: 90000,
    retries: live ? 2 : 0,
    reporter: 'list',
    use: { baseURL, screenshot: 'only-on-failure' },
    projects: [
        { name: 'desktop', use: { viewport: { width: 1440, height: 1000 } } },
        { name: 'mobile', use: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true } },
    ],
    webServer: live ? undefined : { command: 'node compare/dashboard/serve.mjs', url: baseURL },
});
