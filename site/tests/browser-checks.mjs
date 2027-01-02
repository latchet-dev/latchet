// Browser checks for the built site. Usage:
//   PLAYWRIGHT_CORE=/path/to/playwright-core/index.mjs [AXE_CORE=/path/to/axe.min.js] [BROWSER_CHANNEL=msedge] \
//     make site-browser
// Or serve a build directly with `scripts/check-site-urls.py --serve 4412` and run
// `node site/tests/browser-checks.mjs [BASE_URL]`. Not part of `make check` (it needs a browser);
// CI runs it in the `site-browser` job.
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

await check('wide tables are wrapped in a keyboard-focusable scroll region on mobile and desktop', async () => {
  const routes = [
    ['/reference/firewall-ports', 'Scrollable table'],
    ['/zh/reference/firewall-ports', '\u53ef\u6eda\u52a8\u8868\u683c'],
  ];
  for (const viewport of [
    { width: 390, height: 844 },
    { width: 1440, height: 900 },
  ]) {
    for (const [path, expectedLabel] of routes) {
      const c = await context({ viewport, locale: 'en-US' });
      const page = await c.newPage();
      await page.goto(base + path, { waitUntil: 'networkidle' });
      await page.addScriptTag({ content: axeSource });
      const results = await page.evaluate(() =>
        window.axe.run(document, { runOnly: ['scrollable-region-focusable'] })
      );
      assert.equal(
        results.violations.length,
        0,
        `${path} (${viewport.width}x${viewport.height}): ` +
          results.violations.map((v) => v.id + ': ' + v.nodes.map((n) => n.html).join(', ')).join('; ')
      );
      const tableMeta = await page.evaluate(() =>
        [...document.querySelectorAll('.sl-markdown-content table')].map((table) => {
          const wrapper = table.parentElement;
          const tableStyle = getComputedStyle(table);
          return {
            wrapped: Boolean(wrapper && wrapper.matches('div.table-scroll')),
            tabindex: wrapper?.getAttribute('tabindex'),
            role: wrapper?.getAttribute('role'),
            ariaLabel: wrapper?.getAttribute('aria-label'),
            display: tableStyle.display,
            overflowX: tableStyle.overflowX,
            overflowY: tableStyle.overflowY,
          };
        })
      );
      assert.ok(tableMeta.length >= 2, `${path}: expected at least 2 tables`);
      for (const meta of tableMeta) {
        assert.equal(meta.wrapped, true, path);
        assert.equal(meta.tabindex, '0', path);
        assert.equal(meta.role, 'group', path);
        assert.equal(meta.ariaLabel, expectedLabel, path);
        assert.equal(meta.display, 'table', path);
        assert.equal(meta.overflowX, 'visible', path);
        assert.equal(meta.overflowY, 'visible', path);
      }
      if (viewport.width === 390) {
        // Tab from the heading link directly preceding the first table so :focus-visible activates naturally.
        const precedingLink = page.locator('.sl-markdown-content .sl-heading-wrapper a').first();
        await precedingLink.focus();
        await page.keyboard.press('Tab');
        const wrapper = page.locator('.sl-markdown-content .table-scroll').first();
        await page.keyboard.press('ArrowRight');
        await page.waitForFunction(
          () => (document.querySelector('.sl-markdown-content .table-scroll')?.scrollLeft ?? 0) > 0,
          undefined,
          { timeout: 2000 }
        );
        const state = await wrapper.evaluate((el) => {
          const style = getComputedStyle(el);
          const rect = el.getBoundingClientRect();
          const header = document.querySelector('header.header');
          const headerBottom = header ? header.getBoundingClientRect().bottom : 0;
          return {
            active: document.activeElement === el,
            scrollWidth: el.scrollWidth,
            clientWidth: el.clientWidth,
            scrollLeft: el.scrollLeft,
            outlineWidth: style.outlineWidth,
            outlineStyle: style.outlineStyle,
            top: rect.top,
            headerBottom,
          };
        });
        assert.equal(state.active, true, `${path}: Tab should focus the table scroll wrapper`);
        assert.ok(state.scrollWidth > state.clientWidth, `${path}: table should overflow at 390px`);
        assert.ok(
          state.scrollLeft > 0,
          `${path}: ArrowRight should scroll table horizontally (scrollLeft=${state.scrollLeft})`
        );
        assert.equal(state.outlineWidth, '2px', `${path}: focus outline should be 2px`);
        assert.equal(state.outlineStyle, 'solid', `${path}: focus outline should be solid`);
        assert.ok(
          state.top >= state.headerBottom,
          `${path}: focused table top (${state.top}) should not be obscured by sticky header (${state.headerBottom})`
        );
      }
      await c.close();
    }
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

await check('clicking a[data-lang="en"] in a stale zh banner persists English and stops redirect loop', async () => {
  const c = await context({ locale: 'zh-CN' });
  const page = await c.newPage();
  await page.route('**/zh/quickstart', async (route) => {
    const response = await route.fetch();
    const html = await response.text();
    const banner =
      '<div class="sl-banner" data-pagefind-ignore><span data-stale-translation="true">' +
      '\u6b64\u9875\u9762\u57fa\u4e8e\u8f83\u65e9\u7684\u82f1\u6587\u7248\u672c\u3002' +
      '<a href="/quickstart" data-lang="en">\u67e5\u770b\u82f1\u6587\u6700\u65b0\u7248</a>\u3002</span></div>';
    await route.fulfill({ response, body: html.replace('<main', banner + '<main') });
  });
  await page.goto(base + '/zh/quickstart', { waitUntil: 'networkidle' });
  assert.equal(await page.evaluate(() => localStorage.getItem('latchet-docs-lang')), null);
  // Clicking an element with an unrecognized or empty data-lang value must be ignored
  await page.evaluate(() => {
    const ignored = document.createElement('button');
    ignored.type = 'button';
    ignored.setAttribute('data-lang', 'fr');
    ignored.id = 'test-ignored-lang';
    document.body.appendChild(ignored);
    ignored.click();
    ignored.remove();
  });
  assert.equal(await page.evaluate(() => localStorage.getItem('latchet-docs-lang')), null);
  await page.locator('a[data-lang="en"]').click();
  await page.waitForURL((u) => u.pathname === '/quickstart');
  await page.waitForLoadState('networkidle');
  assert.equal(new URL(page.url()).pathname, '/quickstart');
  assert.equal(await page.evaluate(() => localStorage.getItem('latchet-docs-lang')), 'en');
  // Subsequent English navigation stays on English
  await page.goto(base + '/spec/relay', { waitUntil: 'networkidle' });
  assert.equal(new URL(page.url()).pathname, '/spec/relay');
  // Switching back to Chinese in the selector persists zh again
  await page.locator('starlight-lang-select select').first().selectOption({ label: '\u7b80\u4f53\u4e2d\u6587' });
  await page.waitForURL((u) => u.pathname === '/zh/spec/relay');
  assert.equal(await page.evaluate(() => localStorage.getItem('latchet-docs-lang')), 'zh');
  await c.close();

  // Storage disabled: clicking a[data-lang="en"] must not throw an uncaught error or block navigation
  const cNoStorage = await context({ locale: 'en-US' });
  const pNoStorage = await cNoStorage.newPage();
  const pageErrors = [];
  await pNoStorage.goto(base + '/zh/quickstart', { waitUntil: 'networkidle' });
  pNoStorage.on('pageerror', (err) => pageErrors.push(err));
  await pNoStorage.evaluate(() => {
    Storage.prototype.setItem = () => {
      throw new DOMException('storage disabled', 'SecurityError');
    };
    const a = document.createElement('a');
    a.href = '/quickstart';
    a.setAttribute('data-lang', 'en');
    a.textContent = 'English';
    document.querySelector('main').prepend(a);
  });
  await pNoStorage.locator('a[data-lang="en"]').click();
  await pNoStorage.waitForURL((u) => u.pathname === '/quickstart');
  assert.equal(new URL(pNoStorage.url()).pathname, '/quickstart');
  assert.deepEqual(pageErrors, []);
  await cNoStorage.close();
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
  assert.equal(await page.locator('.doc-actions a').getAttribute('href'), '/index.md');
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

await check('search shows localized loading state before Pagefind renders and focuses input', async () => {
  const cases = [
    ['/', 'Loading search...'],
    ['/zh/quickstart', '\u6b63\u5728\u52a0\u8f7d\u641c\u7d22\u2026'],
  ];
  for (const [path, loadingText] of cases) {
    const c = await context({ locale: 'en-US' });
    const page = await c.newPage();
    let releaseChunk;
    const chunkPaused = new Promise((resolve) => {
      releaseChunk = resolve;
    });
    await page.route('**/*ui-core*.js', async (route) => {
      await chunkPaused;
      await route.continue();
    });
    await page.goto(base + path, { waitUntil: 'networkidle' });
    await page.locator('button[data-open-modal]').first().click();
    const container = page.locator('dialog[open] .search-container');
    const status = page.locator('dialog[open] [data-search-status]');
    assert.equal(await container.getAttribute('data-search-state'), 'loading', path);
    assert.equal(await container.getAttribute('aria-busy'), null, path);
    assert.equal(await status.getAttribute('aria-busy'), null, path);
    assert.equal(await status.getAttribute('role'), 'status', path);
    assert.equal(await status.isVisible(), true, path);
    assert.equal(await page.locator('dialog[open] [data-search-message]').textContent(), loadingText, path);
    releaseChunk();
    await page.waitForSelector('dialog[open] #starlight__search input', { timeout: 8000 });
    assert.equal(await container.getAttribute('data-search-state'), 'ready', path);
    assert.equal(await container.getAttribute('aria-busy'), null, path);
    assert.equal(await status.isVisible(), false, path);
    assert.equal(
      await page.evaluate(() => document.activeElement?.matches('#starlight__search input') ?? false),
      true,
      path + ': search input should be focused after load'
    );
    await c.close();
  }
});

await check('search recovers from chunk load failure via Retry button and modal reopen', async () => {
  const cases = [
    ['/', 'Search failed to load. Check your connection and try again.', 'Retry'],
    ['/zh/quickstart', '\u641c\u7d22\u52a0\u8f7d\u5931\u8d25\uff0c\u8bf7\u68c0\u67e5\u7f51\u7edc\u540e\u91cd\u8bd5\u3002', '\u91cd\u8bd5'],
  ];
  for (const [path, errorText, retryText] of cases) {
    // Recovery via Retry button
    const c1 = await context({ locale: 'en-US' });
    const p1 = await c1.newPage();
    let failChunk = true;
    await p1.route('**/*ui-core*.js', async (route) => {
      if (failChunk) return route.abort('failed');
      return route.continue();
    });
    await p1.goto(base + path, { waitUntil: 'networkidle' });
    await p1.locator('button[data-open-modal]').first().click();
    const retryBtn = p1.locator('dialog[open] [data-search-retry]');
    await retryBtn.waitFor({ state: 'visible', timeout: 5000 });
    assert.equal(await p1.locator('dialog[open] .search-container').getAttribute('data-search-state'), 'error', path);
    assert.equal(await p1.locator('dialog[open] [data-search-message]').textContent(), errorText, path);
    assert.equal((await retryBtn.textContent())?.trim(), retryText, path);
    assert.equal(
      await p1.evaluate(() => document.activeElement?.matches('[data-search-retry]') ?? false),
      true,
      path + ': retry button should be focused on error'
    );
    failChunk = false;
    await retryBtn.click();
    await p1.waitForSelector('dialog[open] #starlight__search input', { timeout: 8000 });
    assert.equal(await p1.locator('dialog[open] .search-container').getAttribute('data-search-state'), 'ready', path);
    assert.equal(
      await p1.evaluate(() => document.activeElement?.matches('#starlight__search input') ?? false),
      true,
      path + ': search input should be focused after retry'
    );
    await c1.close();

    // Recovery via closing and reopening the modal
    const c2 = await context({ locale: 'en-US' });
    const p2 = await c2.newPage();
    failChunk = true;
    await p2.route('**/*ui-core*.js', async (route) => {
      if (failChunk) return route.abort('failed');
      return route.continue();
    });
    await p2.goto(base + path, { waitUntil: 'networkidle' });
    await p2.locator('button[data-open-modal]').first().click();
    await p2.locator('dialog[open] [data-search-retry]').waitFor({ state: 'visible', timeout: 5000 });
    await p2.keyboard.press('Escape');
    await p2.waitForFunction(() => !document.querySelector('site-search dialog')?.open);
    failChunk = false;
    await p2.locator('button[data-open-modal]').first().click();
    await p2.waitForSelector('dialog[open] #starlight__search input', { timeout: 8000 });
    assert.equal(await p2.locator('dialog[open] .search-container').getAttribute('data-search-state'), 'ready', path);
    await c2.close();
  }

  // On narrow screens, Cancel button must sit above the error box without overlapping it
  const cNarrow = await context({ viewport: { width: 375, height: 812 }, locale: 'en-US' });
  const pNarrow = await cNarrow.newPage();
  await pNarrow.route('**/*ui-core*.js', (route) => route.abort('failed'));
  await pNarrow.goto(base + '/', { waitUntil: 'networkidle' });
  await pNarrow.locator('button[data-open-modal]').first().click();
  const narrowStatus = pNarrow.locator('dialog[open] [data-search-status]');
  const narrowCancel = pNarrow.locator('dialog[open] button[data-close-modal]');
  await narrowStatus.waitFor({ state: 'visible', timeout: 5000 });
  const cancelBox = await narrowCancel.boundingBox();
  const statusBox = await narrowStatus.boundingBox();
  assert.ok(cancelBox && statusBox, 'narrow-screen cancel and error boxes should be visible');
  assert.ok(
    cancelBox.y + cancelBox.height <= statusBox.y,
    `Cancel button overlaps error box on narrow screen: cancel bottom ${cancelBox.y + cancelBox.height} > status top ${statusBox.y}`
  );
  await cNarrow.close();
});

await check('copy action prevents concurrent fetches and surfaces HTTP and clipboard errors', async () => {
  // Busy state + deduplication + HTTP 500 error in English
  const c1 = await context({ permissions: ['clipboard-read', 'clipboard-write'] });
  const p1 = await c1.newPage();
  let fetchCount = 0;
  let releaseFetch;
  const fetchPaused = new Promise((resolve) => {
    releaseFetch = resolve;
  });
  await p1.route('**/spec/relay.md', async (route) => {
    fetchCount += 1;
    await fetchPaused;
    await route.fulfill({ status: 500, body: 'server error' });
  });
  await p1.goto(base + '/spec/relay', { waitUntil: 'networkidle' });
  const btn1 = p1.locator('.doc-actions button[data-copy-md]');
  const status1 = p1.locator('.doc-actions [role="status"]');
  await btn1.focus();
  await p1.keyboard.press('Enter');
  await p1.waitForFunction(
    () => document.querySelector('.doc-actions button[data-copy-md]')?.getAttribute('aria-busy') === 'true',
    undefined,
    { timeout: 2000 }
  );
  assert.equal(await btn1.isDisabled(), false);
  assert.equal(await btn1.getAttribute('aria-busy'), 'true');
  assert.equal(await btn1.textContent(), 'Copy as Markdown');
  assert.equal(
    await p1.evaluate(() => document.activeElement?.matches('.doc-actions button[data-copy-md]') ?? false),
    true,
    'copy button should keep keyboard focus while busy'
  );
  // Second click while busy must be ignored
  await btn1.click();
  assert.equal(fetchCount, 1);
  releaseFetch();
  await p1.waitForFunction(
    () => document.querySelector('.doc-actions [role="status"]')?.textContent === 'Copy failed',
    undefined,
    { timeout: 2000 }
  );
  assert.equal(await btn1.textContent(), 'Copy failed');
  assert.equal(await btn1.getAttribute('data-state'), 'error');
  assert.equal(await btn1.getAttribute('aria-busy'), null);
  assert.equal(await btn1.isDisabled(), false);
  await p1.waitForFunction(
    () => document.querySelector('.doc-actions button[data-copy-md]')?.textContent === 'Copy as Markdown',
    undefined,
    { timeout: 4000 }
  );
  assert.equal(await btn1.getAttribute('data-state'), null);
  assert.equal(await status1.textContent(), '');
  await c1.close();

  // Clipboard writeText rejection in Chinese
  const c2 = await context({ locale: 'en-US' });
  await c2.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: () => Promise.reject(new Error('blocked')) },
    });
  });
  const p2 = await c2.newPage();
  await p2.goto(base + '/zh/quickstart', { waitUntil: 'networkidle' });
  const btn2 = p2.locator('.doc-actions button[data-copy-md]');
  await btn2.click();
  await p2.waitForFunction(
    () => document.querySelector('.doc-actions [role="status"]')?.textContent === '\u590d\u5236\u5931\u8d25',
    undefined,
    { timeout: 2000 }
  );
  assert.equal(await btn2.textContent(), '\u590d\u5236\u5931\u8d25');
  assert.equal(await btn2.getAttribute('data-state'), 'error');
  await c2.close();
});

await check('changelog routes render in English and Chinese', async () => {
  const cases = [
    ['/changelog', 'en-US', 'en', 'Changelog', '/changelog.md'],
    ['/zh/changelog', 'zh-CN', 'zh-CN', '\u66f4\u65b0\u8bb0\u5f55', '/zh/changelog.md'],
  ];
  for (const [path, locale, htmlLang, heading, mdHref] of cases) {
    const c = await context({ locale });
    const page = await c.newPage();
    const response = await page.goto(base + path, { waitUntil: 'networkidle' });
    assert.equal(response?.status(), 200, path);
    assert.equal(new URL(page.url()).pathname, path, path);
    assert.equal(await page.getAttribute('html', 'lang'), htmlLang, path);
    assert.equal((await page.locator('h1').first().textContent())?.trim(), heading, path);
    assert.equal(await page.locator('.doc-actions a').getAttribute('href'), mdHref, path);
    assert.equal(await page.locator('[data-stale-translation="true"]').count(), 0, path);
    assert.equal(await page.locator('meta[name="robots"][content="noindex"]').count(), 0, path);
    await c.close();
  }
});

await check('no request leaves the site on a sample of pages', async () => {
  for (const p of ['/', '/changelog', '/spec/relay', '/reference/api-rust', '/quickstart', '/troubleshooting', '/cloud/ingress', '/zh', '/zh/changelog', '/zh/quickstart', '/zh/reference/api-rust']) {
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
