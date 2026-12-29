// SPDX-License-Identifier: Apache-2.0
// Wrap every Markdown <table> in a keyboard-focusable scroll region so narrow
// or zoomed viewports can scroll wide tables without client-side JavaScript.

function hasClass(node, name) {
  const cls = node?.properties?.className;
  if (Array.isArray(cls)) return cls.includes(name);
  if (typeof cls === 'string') return cls.split(/\s+/).includes(name);
  return false;
}

function detectLocale(ctx, locales) {
  const slug = ctx?.data?.astro?.frontmatter?.slug;
  if (typeof slug === 'string') {
    for (const locale of locales) {
      if (slug === locale || slug.startsWith(locale + '/')) return locale;
    }
  }
  const href = ctx?.fileURL ? String(ctx.fileURL) : '';
  for (const locale of locales) {
    if (href.includes('/src/content/docs/' + locale + '/')) return locale;
  }
  return 'en';
}

export default function tableScrollPlugin(options = {}) {
  const ui = options.ui || {};
  const locales = Object.keys(ui).filter((code) => code !== 'en');
  return {
    name: 'table-scroll',
    element: {
      filter: ['table'],
      visit(node, ctx) {
        const parent = ctx.parent(node);
        if (parent?.type === 'element' && parent.tagName === 'div' && hasClass(parent, 'table-scroll')) {
          return;
        }
        const locale = detectLocale(ctx, locales);
        const label = ui[locale]?.table_scroll || ui.en?.table_scroll || 'Scrollable table';
        ctx.wrapNode(node, {
          type: 'element',
          tagName: 'div',
          properties: {
            className: ['table-scroll'],
            tabIndex: 0,
            // Not "region": every one would become a landmark, and pages have dozens of tables.
            role: 'group',
            ariaLabel: label,
          },
          children: [],
        });
      },
    },
  };
}
