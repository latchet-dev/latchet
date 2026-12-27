import type { Plugin } from 'vite';

/**
 * Relocates starlight-openapi's schema overview page from `<base>/index.html` to
 * `<base>/overview/index.html` so parent directories with child `operations/`
 * routes never emit a colliding `index.html` during extensionless flattening
 * (scripts/site-postbuild.py).
 */
export function openapiFlattenPlugin(): Plugin {
  return {
    name: 'latchet-openapi-flatten-overview',
    enforce: 'pre',
    transform(code, id) {
      const cleanId = id.split('?', 1)[0];
      if (!cleanId.includes('starlight-openapi')) return null;

      if (cleanId.endsWith('/libs/route.ts') || cleanId.endsWith('\\libs\\route.ts')) {
        const target = 'openAPISlug: stripLeadingAndTrailingSlashes(getSchemaBasePath(schema.config)),';
        const replacement =
          "openAPISlug: `${stripLeadingAndTrailingSlashes(getSchemaBasePath(schema.config))}/overview`,";
        if (!code.includes(target)) {
          throw new Error('latchet-openapi-flatten-overview: could not patch starlight-openapi/libs/route.ts');
        }
        return { code: code.replace(target, replacement), map: null };
      }

      if (cleanId.endsWith('/libs/schemas/schema.ts') || cleanId.endsWith('\\libs\\schemas\\schema.ts')) {
        const target = "makeSidebarLink(pathname, 'Overview', getSchemaBaseLink(config, context)),";
        const replacement =
          "makeSidebarLink(pathname, 'Overview', `${getSchemaBaseLink(config, context)}/overview`),";
        if (!code.includes(target)) {
          throw new Error('latchet-openapi-flatten-overview: could not patch starlight-openapi/libs/schemas/schema.ts');
        }
        return { code: code.replace(target, replacement), map: null };
      }

      if (
        (cleanId.endsWith('/components/security/Security.astro') ||
          cleanId.endsWith('\\components\\security\\Security.astro')) &&
        !id.includes('?astro')
      ) {
        const target = '`${getSchemaBaseLink(schema.config, context)}#${slug(scheme)}`';
        const replacement = '`${getSchemaBaseLink(schema.config, context)}/overview#${slug(scheme)}`';
        if (!code.includes(target)) {
          throw new Error(
            'latchet-openapi-flatten-overview: could not patch starlight-openapi/components/security/Security.astro',
          );
        }
        return { code: code.replace(target, replacement), map: null };
      }

      return null;
    },
  };
}
