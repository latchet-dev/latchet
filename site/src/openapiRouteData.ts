import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
import site from './generated/site.json';

const OPENAPI_EN_PREFIX = '/' + (site.openApiBase ?? 'cloud/api-reference');
const OPENAPI_ZH_PREFIX = '/zh' + OPENAPI_EN_PREFIX;

type SidebarEntry = {
  type: 'link' | 'group';
  href?: string;
  entries?: SidebarEntry[];
};

function groupTargetsPrefix(entry: SidebarEntry, prefix: string): boolean {
  if (entry.type === 'link') {
    return typeof entry.href === 'string' && (entry.href === prefix || entry.href.startsWith(prefix + '/'));
  }
  if (entry.type === 'group' && Array.isArray(entry.entries)) {
    return entry.entries.some((child) => groupTargetsPrefix(child, prefix));
  }
  return false;
}

function stripTrailingSlash(path: string): string {
  return path.length > 1 && path.endsWith('/') ? path.slice(0, -1) : path;
}

export const onRequest = defineRouteMiddleware((context) => {
  const route = context.locals.starlightRoute;
  const pathname = stripTrailingSlash(context.url.pathname);
  const isZh = route.locale === 'zh' || pathname === '/zh' || pathname.startsWith('/zh/');
  const unwantedPrefix = isZh ? OPENAPI_EN_PREFIX : OPENAPI_ZH_PREFIX;

  // Keep only the current locale's OpenAPI sidebar group.
  route.sidebar = route.sidebar.filter((entry) => !groupTargetsPrefix(entry as SidebarEntry, unwantedPrefix));

  // Keep pagination links within the current locale.
  if (route.pagination.prev && groupTargetsPrefix(route.pagination.prev as SidebarEntry, unwantedPrefix)) {
    route.pagination.prev = undefined;
  }
  if (route.pagination.next && groupTargetsPrefix(route.pagination.next as SidebarEntry, unwantedPrefix)) {
    route.pagination.next = undefined;
  }

  // Untranslated /zh/cloud/api-reference/* pages mirror site-sync.py's English fallback policy.
  if (pathname === OPENAPI_ZH_PREFIX || pathname.startsWith(OPENAPI_ZH_PREFIX + '/')) {
    const enPath = pathname.slice('/zh'.length);
    const ui = (site.ui as Record<string, Record<string, string>>).zh ?? site.ui.en;
    route.entry.data.pagefind = false;
    route.entry.data.banner = {
      content: `<span data-fallback-notice="true">${ui.fallback}</span>`,
    };
    route.head = route.head.filter(
      (entry) =>
        !(entry.tag === 'link' && (entry.attrs?.rel === 'canonical' || entry.attrs?.rel === 'alternate')) &&
        !(entry.tag === 'meta' && entry.attrs?.name === 'robots'),
    );
    route.head.push(
      { tag: 'link', attrs: { rel: 'canonical', href: site.siteUrl + enPath } },
      { tag: 'meta', attrs: { name: 'robots', content: 'noindex' } },
    );
  }
});
