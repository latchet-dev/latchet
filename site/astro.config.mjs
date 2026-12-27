import { defineConfig, passthroughImageService } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightOpenAPI, { createOpenAPISidebarGroup } from 'starlight-openapi';
import { readFileSync } from 'node:fs';
import { openapiFlattenPlugin } from './src/openapi-flatten-plugin';

// scripts/site-sync.py writes this file from the documentation sources.
const site = JSON.parse(readFileSync(new URL('./src/generated/site.json', import.meta.url), 'utf8'));

// First visit: send visitors whose browser prefers Chinese to that
// language, unless they chose a language before. Crawlers are never redirected.
// Choosing a language in the language selector or a [data-lang] link is remembered.
const KEY = 'latchet-docs-lang';
const languageScript = `(function(){try{
document.addEventListener('change',function(e){var t=e.target;if(t&&t.closest&&t.closest('starlight-lang-select')){var m=String(t.value).match(/^\\/(zh)(\\/|$)/);try{localStorage.setItem('${KEY}',m?m[1]:'en')}catch(_){}}});
document.addEventListener('click',function(e){var t=e.target,a=t&&t.closest&&t.closest('[data-lang]'),v=a&&a.getAttribute('data-lang');if(v==='en'||v==='zh'){try{localStorage.setItem('${KEY}',v)}catch(_){}}});
if(/bot|crawl|spider|slurp|baidu|yandex|duckduckbot|bingpreview/i.test(navigator.userAgent||''))return;
var p=location.pathname;if(/^\\/(zh)(\\/|$)/.test(p))return;
var s=localStorage.getItem('${KEY}');if(s==='en')return;
var l=s==='zh'?s:'';
if(!l){var ls=navigator.languages&&navigator.languages.length?navigator.languages:[navigator.language||''];
for(var i=0;i<ls.length;i++){var c=(ls[i]||'').toLowerCase();if(c.indexOf('zh')===0){l='zh';break;}}}
if(l)location.replace('/'+l+(p==='/'?'':p)+location.hash);
}catch(e){}
})();`;

const hasOpenApi = Boolean(site.hasOpenApi);
const openApiBase = site.openApiBase || 'cloud/api-reference';
const openApiEnGroup = createOpenAPISidebarGroup();
const openApiZhGroup = createOpenAPISidebarGroup();

const sidebar = [...site.sidebar];
if (hasOpenApi) {
  const cloudIdx = sidebar.findIndex((group) => group.label === 'Hosted cloud');
  const insertAt = cloudIdx === -1 ? sidebar.length : cloudIdx + 1;
  sidebar.splice(insertAt, 0, openApiEnGroup, openApiZhGroup);
}

const openApiLocalePlugin = {
  name: 'latchet-openapi-locale',
  hooks: {
    'config:setup'({ addRouteMiddleware }) {
      addRouteMiddleware({ entrypoint: './src/openapiRouteData.ts', order: 'post' });
    },
  },
};

const plugins = hasOpenApi
  ? [
      starlightOpenAPI([
        {
          base: openApiBase,
          schema: './src/generated/openapi.yaml',
          sidebar: {
            label: 'API Reference',
            collapsed: true,
            group: openApiEnGroup,
            operations: {
              badges: true,
              labels: 'summary',
            },
          },
        },
        {
          base: `zh/${openApiBase}`,
          schema: './src/generated/openapi.yaml',
          sidebar: {
            label: 'API \u53c2\u8003',
            collapsed: true,
            group: openApiZhGroup,
            operations: {
              badges: true,
              labels: 'summary',
            },
          },
        },
      ]),
      openApiLocalePlugin,
    ]
  : [];

export default defineConfig({
  site: site.siteUrl,
  outDir: '../target/site',
  // Pages are published without an extension; scripts/site-postbuild.py turns
  // X/index.html into the file X.
  build: { format: 'directory' },
  trailingSlash: 'never',
  image: { service: passthroughImageService() },
  // Hidden source maps let scripts/check-site-licenses.py trace every shipped script to its
  // package; scripts/site-postbuild.py deletes them.
  vite: {
    build: { sourcemap: 'hidden' },
    plugins: hasOpenApi ? [openapiFlattenPlugin()] : [],
  },
  integrations: [
    starlight({
      title: 'Latchet',
      logo: { src: './src/assets/logo.svg' },
      favicon: '/favicon.svg',
      defaultLocale: 'root',
      locales: {
        root: { label: 'English', lang: 'en' },
        zh: { label: '\u7b80\u4f53\u4e2d\u6587', lang: 'zh-CN' },
      },
      head: [{ tag: 'script', content: languageScript }],
      sidebar,
      plugins,
      customCss: ['./src/styles/fonts.css', './src/styles/brand.css'],
      components: {
        PageTitle: './src/components/PageTitle.astro',
        Search: './src/components/Search.astro',
      },
      routeMiddleware: './src/routeData.ts',
    }),
  ],
});
