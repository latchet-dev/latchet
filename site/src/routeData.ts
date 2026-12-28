import { defineRouteMiddleware } from '@astrojs/starlight/route-data';

// Pages shown in English under /zh are duplicates: they name the English
// page as canonical and are not indexed, so no search engine sees them as
// alternates of the English page either.
// 404 pages skip the locale redirect script so missing URLs do not bounce
// to a second 404 under /zh.
export const onRequest = defineRouteMiddleware((context) => {
  const route = context.locals.starlightRoute;
  if (route.id === '404') {
    route.head = route.head.filter((e) => !(e.tag === 'script' && e.attrs?.['data-lang-redirect'] === 'true'));
  }
  const robots = route.head.some((e) => e.tag === 'meta' && e.attrs?.name === 'robots');
  if (!robots) return;
  route.head = route.head.filter((e) => !(e.tag === 'link' && e.attrs?.rel === 'alternate'));
});
