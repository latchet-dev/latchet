// Browser checks for the built site. Usage:
//   PLAYWRIGHT_CORE=/path/to/playwright-core/index.mjs [AXE_CORE=/path/to/axe.min.js] [BROWSER_CHANNEL=msedge] \
//     node site/tests/browser-checks.mjs [BASE_URL]
// Serve a build first: scripts/check-site-urls.py --serve 4412
// Not part of `make check` (it needs a browser); run it after changing the site shell.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const core = process.env.PLAYWRIGHT_CORE || 'playwright-core';
const { chromium } = await import(core);
async function loadAxeSource() {
  if (process.env.AXE_CORE) return readFileSync(process.env.AXE_CORE, 'utf8');
  const mod = await import('axe-core');
  return mod.default?.source ?? mod.source;
}
const axeSource = await loadAxeSource();
const base = process.argv[2] || 'http://127.0.0.1:4412';
const host = new URL(base).hostname;
const browser = await chromium.launch(process.env.BROWSER_CHANNEL ? { channel: process.env.BROWSER_CHANNEL } : {});
const external = new Set();
const failures = [];
async function context(options = {}) {
  const c = await browser.newContext({ viewport: { width: 1440, height: 900 }, locale: 'en-US', ...options });
  c.on('request', (r) => {
    const u = new URL(r.url());
    if (u.protocol.startsWith('http') && u.hostname !== host) external.add(r.url());
  });
  return c;
}
async function check(name, fn) {
  try {
    await fn();
    console.log('ok   ' + name);
  } catch (e) {
    failures.push(name);
    console.log('FAIL ' + name + ': ' + e.message);
  }
}
async function search(page, query) {
  await page.locator('button[data-open-modal]').first().click();
  await page.locator('dialog[open] input').first().fill(query);
  await page.waitForSelector('dialog[open] .pagefind-ui__result-link', { timeout: 8000 });
  return page.evaluate(() => [...document.querySelectorAll('dialog[open] a.pagefind-ui__result-link')].map((a) => new URL(a.href).pathname));
}

await check('search UI is not loaded until the box is opened', async () => {
  const c = await context();
  const page = await c.newPage();
  const loaded = [];
  page.on('response', (r) => loaded.push(new URL(r.url()).pathname));
  await page.goto(base + '/spec/relay', { waitUntil: 'networkidle' });
  assert.ok(!loaded.some((p) => p.includes('ui-core') || p.includes('pagefind')), 'search code loaded early: ' + loaded.filter((p) => /ui-core|pagefind/.test(p)));
  await page.locator('button[data-open-modal]').first().click();
  await page.waitForTimeout(800);
  assert.ok(loaded.some((p) => p.includes('ui-core')), 'search code never loaded');
  await c.close();
});

await check('zh browser, English page, English query: English results', async () => {
  const c = await context({ locale: 'zh-CN' });
  await c.addInitScript(() => localStorage.setItem('latchet-docs-lang', 'en'));
  const page = await c.newPage();
  await page.goto(base + '/spec/relay', { waitUntil: 'networkidle' });
  assert.equal(await page.getAttribute('html', 'lang'), 'en');
  const results = await search(page, 'cookie');
  assert.ok(results.length > 0 && results.every((p) => p !== '/zh' && !p.startsWith('/zh/')), JSON.stringify(results));
  await c.close();
});

await check('zh page, Chinese query: Chinese results; no English copies in the index', async () => {
  const c = await context({ locale: 'zh-CN' });
  const page = await c.newPage();
  await page.goto(base + '/zh/quickstart', { waitUntil: 'networkidle' });
  const results = await search(page, '\u4e2d\u7ee7');
  assert.ok(results.length > 0 && results.every((p) => p === '/zh' || p.startsWith('/zh/')), JSON.stringify(results));
  const fallback = ['/zh/spec/relay', '/zh/troubleshooting'];
  assert.ok(!results.some((p) => fallback.includes(p)), 'an untranslated page is in the zh index: ' + JSON.stringify(results));
  await c.close();
});

await check('search dialog strings follow the page language', async () => {
  const c = await context({ locale: 'en-US' });
  const page = await c.newPage();
  await page.goto(base + '/zh/quickstart', { waitUntil: 'networkidle' });
  const label = await page.locator('button[data-open-modal]').first().getAttribute('aria-label');
  assert.match(label, /\u641c\u7d22/);
  await c.close();
});

await check('search button passes label-content-name-mismatch on desktop routes', async () => {
  for (const p of ['/', '/quickstart', '/spec/relay', '/reference/api-rust', '/troubleshooting', '/zh/quickstart']) {
    const c = await context({ locale: 'en-US' });
    const page = await c.newPage();
    await page.goto(base + p, { waitUntil: 'networkidle' });
    assert.equal(await page.locator('site-search .search-trigger > kbd').first().getAttribute('aria-hidden'), 'true', p);
    await page.addScriptTag({ content: axeSource });
    const results = await page.evaluate(() => window.axe.run(document, { runOnly: ['label-content-name-mismatch'] }));
    assert.equal(
      results.violations.length,
      0,
      p + ': ' + results.violations.map((v) => v.id + ': ' + v.nodes.map((n) => n.html).join(', ')).join('; ')
    );
    await c.close();
  }
});

const redirects = [
  ['zh browser, first visit', { locale: 'zh-CN' }, '/spec/relay', null, '/zh/spec/relay'],
  ['en browser stays', { locale: 'en-US' }, '/spec/relay', null, '/spec/relay'],
  ['crawler stays', { locale: 'zh-CN', userAgent: 'Mozilla/5.0 Googlebot/2.1' }, '/spec/relay', null, '/spec/relay'],
  ['remembered English choice stays', { locale: 'zh-CN' }, '/spec/relay', 'en', '/spec/relay'],
  ['zh page is not redirected', { locale: 'zh-CN' }, '/zh/quickstart', null, '/zh/quickstart'],
];
for (const [name, options, url, remembered, expected] of redirects) {
  await check('language redirect: ' + name, async () => {
    const c = await context(options);
    if (remembered) await c.addInitScript((v) => localStorage.setItem('latchet-docs-lang', v), remembered);
    const page = await c.newPage();
    await page.goto(base + url, { waitUntil: 'networkidle' });
    assert.equal(new URL(page.url()).pathname, expected);
    await c.close();
  });
}

await check('choosing English in the language selector is remembered', async () => {
  const c = await context({ locale: 'zh-CN' });
  const page = await c.newPage();
  await page.goto(base + '/spec/relay');
  await page.waitForURL(/\/zh\//);
  await page.locator('starlight-lang-select select').first().selectOption({ label: 'English' });
  await page.waitForURL((u) => u.pathname === '/spec/relay');
  assert.equal(await page.evaluate(() => localStorage.getItem('latchet-docs-lang')), 'en');
  await page.goto(base + '/quickstart');
  await page.waitForTimeout(400);
  assert.equal(new URL(page.url()).pathname, '/quickstart');
  await c.close();
});

for (const scheme of ['light', 'dark']) {
  await check('theme follows the system by default (' + scheme + ')', async () => {
    const c = await context({ colorScheme: scheme });
    const page = await c.newPage();
    await page.goto(base + '/spec/relay');
    assert.equal(await page.evaluate(() => document.querySelector('starlight-theme-select select').value), 'auto');
    assert.equal(await page.getAttribute('html', 'data-theme'), scheme);
    await c.close();
  });
}

await check('copy and view actions are present', async () => {
  const c = await context();
  const page = await c.newPage();
  await page.goto(base + '/spec/relay');
  assert.equal(await page.locator('.doc-actions a').getAttribute('href'), '/spec/relay.md');
  assert.equal(await page.locator('.doc-actions button[data-copy-md]').getAttribute('data-copy-md'), '/spec/relay.md');
  await page.goto(base + '/');
  assert.equal(await page.locator('.doc-actions a').getAttribute('href'), '/llms.txt');
  await c.close();
});

await check('copy action announces status and restores button label', async () => {
  const c = await context({ permissions: ['clipboard-read', 'clipboard-write'] });
  const page = await c.newPage();
  await page.goto(base + '/spec/relay', { waitUntil: 'networkidle' });
  const button = page.locator('.doc-actions button[data-copy-md]');
  const status = page.locator('.doc-actions [role="status"]');
  assert.equal(await button.isVisible(), true);
  const initialLabel = await button.textContent();
  assert.equal(initialLabel, 'Copy as Markdown');
  assert.equal(await status.getAttribute('aria-live'), 'polite');
  assert.equal(await status.textContent(), '');
  await button.click();
  await page.waitForFunction(
    () => document.querySelector('.doc-actions [role="status"]')?.textContent === 'Copied',
    undefined,
    { timeout: 2000 }
  );
  assert.equal(await button.textContent(), 'Copied');
  await page.waitForFunction(
    (label) => document.querySelector('.doc-actions button[data-copy-md]')?.textContent === label,
    initialLabel,
    { timeout: 4000 }
  );
  assert.equal(await status.textContent(), '');
  await c.close();
});

await check('no request leaves the site on a sample of pages', async () => {
  for (const p of ['/', '/spec/relay', '/reference/api-rust', '/quickstart', '/troubleshooting', '/cloud/ingress', '/zh', '/zh/quickstart', '/zh/reference/api-rust']) {
    const c = await context({ locale: 'en-US' });
    const page = await c.newPage();
    await page.goto(base + p, { waitUntil: 'networkidle' });
    await c.close();
  }
  assert.equal(external.size, 0, [...external].join(' '));
});

await browser.close();
console.log(failures.length ? failures.length + ' failed' : 'all browser checks passed');
process.exit(failures.length ? 1 : 0);
