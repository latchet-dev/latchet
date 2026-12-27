#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Turn the documentation sources into the content of the Starlight project in site/.

Usage: scripts/site-sync.py [--docs DIR] [--cloud DIR] [--site DIR] [--staging]

The Markdown under docs/ (with docs/zh/) is the only source and
is never changed. This script writes, below site/ (all of it ignored by git):

  src/content/docs/        one page per source page and language, with a title,
                           a description, rewritten links and, where needed, a
                           stale-translation or not-translated notice
  src/generated/site.json  the sidebar (built from the page table in
                           docs/llms.txt), UI strings, the site URL
  .generated/raw/          the files the site serves byte for byte: every page's
                           Markdown source, llms.txt, llms-full-*.txt and the
                           cloud assets
  .generated/manifest.json every page and its URL, for the post-build checks

--cloud DIR mounts another content directory under /cloud/ (and its zh/
subdirectory under /zh/cloud/). Its English pages are
appended to llms.txt; nothing from it is read unless the option is given.

The run fails on a dead internal link or anchor, a page missing from llms.txt,
a full-text file over the token cap, a link to a page that does not exist, a
production domain left in a staging build, or a staging marker in a formal
build. Each translated page records the SHA-256 of its English source in a
`<!-- source-sha256: ... -->` comment; when the English source has moved
ahead the page gets a visible notice linking to the English version.
Untranslated pages are published under /zh with the English text, so
no internal link ever 404s.

Standard library only.
"""

from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re
import shutil
import sys
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, "docs")
SITE = os.path.join(ROOT, "site")
FULL_TOKEN_CAP = 30000
_PREVIEW_LABEL = "st" + "aging"
PROD_DOCS_BASE = "https://docs.latchet.dev"
STAGING_DOCS_BASE = f"https://docs.{_PREVIEW_LABEL}.latchet.dev"
STAGING_REWRITES = (
    (PROD_DOCS_BASE, STAGING_DOCS_BASE),
    ("https://get.latchet.dev", f"https://get.{_PREVIEW_LABEL}.latchet.dev"),
)
PROD_DOMAIN_RE = re.compile(r"https?://(?:get|docs)\.latchet\.dev\b")
STAGING_MARKER_RE = re.compile(r"(?i)\b" + _PREVIEW_LABEL + r"[.]")
SOURCE_SHA_RE = re.compile(r"<!--\s*source-sha256:\s*([0-9a-f]{64})\s*-->")
LOCALES = ("zh",)
CLOUD_ASSETS = ("llms.txt", "commands.json")
# Unicode escapes keep this source file pure ASCII for the repository CJK lint.
LANG_TAGS = {"en": "en", "zh": "zh-CN"}
UI = {
    "en": {
        "home_title": "Documentation",
        "copy_md": "Copy as Markdown",
        "copied": "Copied",
        "copy_failed": "Copy failed",
        "search_loading": "Loading search...",
        "search_error": "Search failed to load. Check your connection and try again.",
        "search_retry": "Retry",
        "view_md": "View as Markdown",
        "view_txt": "View as plain text",
        "stale_prefix": "This translation may be behind the English page. ",
        "stale_link": "View the English version",
        "fallback": "This page is not translated yet. The English text is shown.",
        "stop": ".",
    },
    "zh": {
        "home_title": "\u6587\u6863",
        "copy_md": "\u590d\u5236 Markdown",
        "copied": "\u5df2\u590d\u5236",
        "copy_failed": "\u590d\u5236\u5931\u8d25",
        "search_loading": "\u6b63\u5728\u52a0\u8f7d\u641c\u7d22\u2026",
        "search_error": "\u641c\u7d22\u52a0\u8f7d\u5931\u8d25\uff0c\u8bf7\u68c0\u67e5\u7f51\u7edc\u540e\u91cd\u8bd5\u3002",
        "search_retry": "\u91cd\u8bd5",
        "view_md": "\u67e5\u770b Markdown",
        "view_txt": "\u67e5\u770b\u7eaf\u6587\u672c",
        "stale_prefix": "\u6b64\u8bd1\u6587\u843d\u540e\u4e8e\u82f1\u6587\u539f\u7248\uff0c\u90e8\u5206\u547d\u4ee4\u6216\u7ec6\u8282\u53ef\u80fd\u5df2\u66f4\u65b0\u3002",
        "stale_link": "\u67e5\u770b\u82f1\u6587\u539f\u7248",
        "fallback": "\u6b64\u9875\u6682\u65e0\u4e2d\u6587\u7248\uff0c\u4ee5\u4e0b\u4e3a\u82f1\u6587\u539f\u6587\u3002",
        "stop": "\u3002",
    },
}
SECTION_LABELS = {
    "zh": {
        "Start here": "\u5f00\u59cb\u4f7f\u7528",
        "Reference": "\u53c2\u8003",
        "Operate": "\u8fd0\u7ef4",
        "Protocol specification": "\u534f\u8bae\u89c4\u8303",
        "Background": "\u80cc\u666f",
        "Hosted cloud": "\u6258\u7ba1\u4e91",
        "API Reference": "API \u53c2\u8003",
        "Full text": "\u5168\u6587\uff08LLM\uff09",
        "SDK": "SDK",
        "CLI": "CLI",
        "Recipes": "\u793a\u4f8b",
        "Guides": "\u6307\u5357",
    },
}
# Starlight UI strings we override, by language tag: the search box, which
# Starlight does not translate, and the theme menu, whose "auto" entry uses the
# same words as the panel.
SEARCH_STRINGS = {
    "en": {"themeSelect.auto": "Match system"},
    "zh-CN": {
        "themeSelect.auto": "\u8ddf\u968f\u7cfb\u7edf",
        "pagefind.clear_search": "\u6e05\u9664",
        "pagefind.load_more": "\u52a0\u8f7d\u66f4\u591a\u7ed3\u679c",
        "pagefind.search_label": "\u641c\u7d22\u672c\u7ad9",
        "pagefind.filters_label": "\u7b5b\u9009",
        "pagefind.zero_results": "\u6ca1\u6709\u627e\u5230\u4e0e\u201c[SEARCH_TERM]\u201d\u76f8\u5173\u7684\u7ed3\u679c",
        "pagefind.many_results": "\u627e\u5230 [COUNT] \u6761\u4e0e\u201c[SEARCH_TERM]\u201d\u76f8\u5173\u7684\u7ed3\u679c",
        "pagefind.one_result": "\u627e\u5230 [COUNT] \u6761\u4e0e\u201c[SEARCH_TERM]\u201d\u76f8\u5173\u7684\u7ed3\u679c",
        "pagefind.alt_search": "\u6ca1\u6709\u627e\u5230\u201c[SEARCH_TERM]\u201d\uff0c\u6539\u4e3a\u663e\u793a\u201c[DIFFERENT_TERM]\u201d\u7684\u7ed3\u679c",
        "pagefind.search_suggestion": "\u6ca1\u6709\u627e\u5230\u201c[SEARCH_TERM]\u201d\u3002\u53ef\u4ee5\u8bd5\u8bd5\uff1a",
        "pagefind.searching": "\u6b63\u5728\u641c\u7d22\u201c[SEARCH_TERM]\u201d\u2026",
    },
}
# Code block languages the highlighter does not know are shown as plain text.
FENCE_LANGUAGE_ALIASES = {"haproxy": "text"}
# The four groups the long Reference section is split into, in display order.
REFERENCE_GROUPS = ("SDK", "CLI", "Recipes", "Guides")
OPENAPI_BASE = "cloud/api-reference"
OPENAPI_METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
OPENAPI_TAG_DESCRIPTIONS = {
    "session": "Current user session, CSRF token, and account export or deletion.",
    "organizations": "Create, inspect, and manage organizations and usage.",
    "members": "Invite, list, and manage organization members and roles.",
    "networks": "Create, configure, rename, and delete networks, custom DNS names, and public ingresses.",
    "join-keys": "Create, list, reclassify, and revoke join keys for enrolling nodes.",
    "nodes": "List, inspect, update, and remove enrolled nodes.",
    "sharing": "Share nodes across networks and manage incoming or outgoing shares.",
    "tokens": "Create, list, and revoke organization API tokens.",
    "audit": "Query and export organization audit logs.",
    "health": "Liveness and readiness probes.",
}


def openapi_slug(text):
    """Match github-slugger for ASCII OpenAPI operationIds and tag names."""
    return re.sub(r"[^\w\s-]", "", text.lower()).replace(" ", "-")


def _parse_yaml_inline_list(value):
    value = value.strip()
    if not (value.startswith("[") and value.endswith("]")):
        return []
    inner = value[1:-1].strip()
    if not inner:
        return []
    return [item.strip().strip("'\"") for item in inner.split(",") if item.strip()]


def _extract_yaml_list(lines, key):
    prefix = "      " + key + ":"
    for idx, line in enumerate(lines):
        if line.startswith(prefix):
            rest = line[len(prefix):].strip()
            if rest.startswith("["):
                return _parse_yaml_inline_list(rest)
            items = []
            j = idx + 1
            while j < len(lines) and (lines[j].startswith("        ") or lines[j].strip() == ""):
                stripped = lines[j].strip()
                if stripped.startswith("- "):
                    items.append(stripped[2:].strip().strip("'\""))
                j += 1
            return items
    return []


def _extract_yaml_scalar(lines, key):
    prefix = "      " + key + ":"
    for line in lines:
        if line.startswith(prefix):
            return line[len(prefix):].strip().strip("'\"")
    return None


def _extract_security_modes(lines):
    for idx, line in enumerate(lines):
        if line.startswith("      security:"):
            rest = line[len("      security:"):].strip()
            if rest == "[]":
                return set()
            if rest:
                modes = set()
                if "bearerAuth" in rest:
                    modes.add("bearerAuth")
                if "cookieAuth" in rest:
                    modes.add("cookieAuth")
                return modes
            modes = set()
            j = idx + 1
            while j < len(lines) and (lines[j].startswith("        ") or lines[j].strip() == ""):
                stripped = lines[j].strip()
                if "bearerAuth" in stripped:
                    modes.add("bearerAuth")
                if "cookieAuth" in stripped:
                    modes.add("cookieAuth")
                j += 1
            return modes
    return None


def _extract_and_replace_description(op_lines, callout):
    """Prepend a Markdown callout to an operation's description (always as a clean | block)."""
    prefix = "      description:"
    found = None
    for idx, line in enumerate(op_lines):
        if line.startswith(prefix):
            found = idx
            break

    if found is None:
        # Insert after summary or operationId (or at the start of the operation).
        insert_at = 1
        for idx, line in enumerate(op_lines):
            if line.startswith(("      summary:", "      operationId:")):
                insert_at = idx + 1
        block = ["      description: |", "        " + callout]
        return op_lines[:insert_at] + block + op_lines[insert_at:]

    rest = op_lines[found][len(prefix):].strip()
    end = found + 1
    existing_lines = []
    if rest in ("|", "|-", ">", ">-"):
        while end < len(op_lines) and (op_lines[end].startswith("        ") or op_lines[end].strip() == ""):
            existing_lines.append(op_lines[end][8:] if op_lines[end].startswith("        ") else "")
            end += 1
        while existing_lines and existing_lines[-1] == "":
            existing_lines.pop()
        if rest in (">", ">-"):
            # Fold single newlines into spaces while preserving paragraph breaks.
            paragraphs = []
            current = []
            for eline in existing_lines:
                if eline.strip() == "":
                    if current:
                        paragraphs.append(" ".join(current))
                        current = []
                else:
                    current.append(eline.strip())
            if current:
                paragraphs.append(" ".join(current))
            existing_lines = []
            for p_idx, para in enumerate(paragraphs):
                if p_idx > 0:
                    existing_lines.append("")
                existing_lines.append(para)
    else:
        if (rest.startswith('"') and rest.endswith('"')) or (rest.startswith("'") and rest.endswith("'")):
            try:
                text = json.loads(rest) if rest.startswith('"') else rest[1:-1].replace("''", "'")
            except ValueError:
                text = rest[1:-1]
        else:
            text = rest
        if text:
            existing_lines = [text]

    new_block = ["      description: |", "        " + callout]
    if existing_lines:
        new_block.append("")
        for eline in existing_lines:
            new_block.append(("        " + eline) if eline else "")
    return op_lines[:found] + new_block + op_lines[end:]


def _inject_bearer_scopes(op_lines, scopes):
    """Populate bearerAuth: [scope, ...] so starlight-openapi renders scope badges."""
    if not scopes:
        return op_lines
    scope_list = "[" + ", ".join(scopes) + "]"
    out = []
    in_security = False
    for line in op_lines:
        if line.startswith("      security:"):
            if "bearerAuth: []" in line:
                line = line.replace("bearerAuth: []", "bearerAuth: " + scope_list)
                in_security = False
            else:
                in_security = line.strip() == "security:"
            out.append(line)
            continue
        if in_security:
            if line.startswith("        ") or line.strip() == "":
                if "bearerAuth: []" in line:
                    line = line.replace("bearerAuth: []", "bearerAuth: " + scope_list)
                out.append(line)
                continue
            in_security = False
        out.append(line)
    return out


def filter_openapi_yaml(text):
    """Filter operator-only routes out of openapi.yaml and enrich public operations.

    Returns (filtered_yaml, public_routes) where public_routes is a set of site
    routes without leading slashes (e.g. 'cloud/api-reference/overview').
    """
    lines = text.splitlines()
    out = []
    public_routes = {OPENAPI_BASE + "/overview"}
    described_tags = set()
    used_tags = set()

    i = 0
    while i < len(lines):
        line = lines[i]
        if line == "tags:":
            out.append(line)
            i += 1
            # Collect top-level tag items (indent 2 "- name: ...").
            while i < len(lines) and (lines[i].startswith("  ") or lines[i].strip() == ""):
                if lines[i].startswith("  - name:"):
                    tag_start = i
                    tag_name = lines[i].split(":", 1)[1].strip().strip("'\"")
                    i += 1
                    while i < len(lines) and (lines[i].startswith("    ") or lines[i].strip() == ""):
                        i += 1
                    tag_block = lines[tag_start:i]
                    if tag_name == "operator":
                        continue
                    has_desc = any(tl.startswith("    description:") for tl in tag_block)
                    if not has_desc and tag_name in OPENAPI_TAG_DESCRIPTIONS:
                        tag_block.append("    description: " + json.dumps(OPENAPI_TAG_DESCRIPTIONS[tag_name]))
                        has_desc = True
                    if has_desc:
                        described_tags.add(tag_name)
                    out.extend(tag_block)
                else:
                    out.append(lines[i])
                    i += 1
            continue

        if line == "paths:":
            out.append(line)
            i += 1
            while i < len(lines) and (lines[i].startswith("  ") or lines[i].strip() == ""):
                if lines[i].startswith("  ") and not lines[i].startswith("   ") and lines[i].strip():
                    path_line = lines[i]
                    path_key = path_line.strip().rstrip(":").strip("'\"")
                    i += 1
                    path_start = i
                    while i < len(lines) and (lines[i].startswith("    ") or lines[i].strip() == ""):
                        i += 1
                    body_lines = lines[path_start:i]

                    # Split path item into shared lines and HTTP method operation blocks.
                    shared = []
                    ops = []
                    j = 0
                    while j < len(body_lines):
                        bline = body_lines[j]
                        m_match = re.match(r"^    ([a-z]+):\s*$", bline)
                        if m_match and m_match.group(1) in OPENAPI_METHODS:
                            method = m_match.group(1)
                            op_start = j
                            j += 1
                            while j < len(body_lines) and (body_lines[j].startswith("      ") or body_lines[j].strip() == ""):
                                j += 1
                            ops.append((method, body_lines[op_start:j]))
                        else:
                            shared.append(bline)
                            j += 1

                    # Track duplicate operationIds within the same path item (matching starlight-openapi).
                    op_ids = [(_extract_yaml_scalar(ol, "operationId") or path_key) for _m, ol in ops]
                    kept_ops = []
                    for (method, op_lines), op_id in zip(ops, op_ids):
                        tags = _extract_yaml_list(op_lines, "tags")
                        if "operator" in tags:
                            continue
                        for tag in tags:
                            used_tags.add(tag)
                        scopes = _extract_yaml_list(op_lines, "x-latchet-scopes")
                        sec_modes = _extract_security_modes(op_lines)
                        parts = []
                        if scopes:
                            label = "Required scope" if len(scopes) == 1 else "Required scopes"
                            parts.append("**" + label + ":** " + ", ".join("`" + s + "`" for s in scopes))
                        if sec_modes is not None:
                            if "bearerAuth" in sec_modes and "cookieAuth" in sec_modes:
                                parts.append("**Auth:** Bearer token or browser session")
                            elif "bearerAuth" in sec_modes:
                                parts.append("**Auth:** Bearer token")
                            elif "cookieAuth" in sec_modes:
                                parts.append("**Auth:** Browser session only")
                            elif len(sec_modes) == 0:
                                parts.append("**Auth:** Public (no authentication required)")
                        raw_op_id = _extract_yaml_scalar(op_lines, "operationId")
                        if raw_op_id:
                            parts.append("**Operation ID:** `" + raw_op_id + "`")
                        if parts:
                            callout = "> " + " \u00b7 ".join(parts)
                            op_lines = _extract_and_replace_description(op_lines, callout)
                        op_lines = _inject_bearer_scopes(op_lines, scopes)
                        kept_ops.append(op_lines)

                        is_dup = op_ids.count(op_id) > 1
                        op_slug = openapi_slug(op_id) + ("/" + method if is_dup else "")
                        public_routes.add(OPENAPI_BASE + "/operations/" + op_slug)

                    if kept_ops:
                        out.append(path_line)
                        out.extend(shared)
                        for op_lines in kept_ops:
                            out.extend(op_lines)
                else:
                    out.append(lines[i])
                    i += 1
            continue

        out.append(line)
        i += 1

    for tag in sorted(used_tags & described_tags):
        public_routes.add(OPENAPI_BASE + "/operations/tags/" + openapi_slug(tag))

    return "\n".join(out) + "\n", public_routes


def find_openapi_source(cloud_dir):
    """Locate openapi.yaml for a --cloud directory, or return None."""
    if not cloud_dir:
        return None
    for candidate in (
        os.path.join(cloud_dir, "openapi.yaml"),
        os.path.join(os.path.dirname(cloud_dir), "api", "openapi.yaml"),
    ):
        if os.path.isfile(candidate):
            return candidate
    return None


def reference_group(target):
    """Which Reference subgroup a page of the llms.txt Reference section belongs to."""
    name = posixpath.basename(target)[:-3]
    if name in ("install-sdk", "resource-usage", "c-abi") or name.startswith("api-"):
        return "SDK"
    if name in ("cli", "error-codes", "troubleshooting"):
        return "CLI"
    if name.startswith("recipe-"):
        return "Recipes"
    return "Guides"


def apply_staging_urls(text):
    for src, dst in STAGING_REWRITES:
        text = text.replace(src, dst)
    return text


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def extract_source_sha256(text):
    match = SOURCE_SHA_RE.search(text[:512])
    return match.group(1) if match else None


class SiteError(Exception):
    pass


# ---------------------------------------------------------------- Markdown

FENCE = re.compile(r"^(\s*)(`{3,}|~{3,})\s*([\w+-]*)")
CODE_SPAN = re.compile(r"(`+)(.+?)\1")
LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
SCHEME = re.compile(r"^([a-z][a-z0-9+.-]*):", re.I)


def slug(text):
    """The anchor GitHub and the site give a heading."""
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text).replace("`", "")
    return re.sub(r"[^\w\s-]", "", text.lower()).strip().replace(" ", "-")


def strip_comments(text):
    return re.sub(r"<!--.*?-->\n?", "", text, flags=re.S)


def headings(markdown):
    """The anchors a page defines, numbered the way repeated headings are."""
    seen = {}
    result = set()
    fence = None
    for line in strip_comments(markdown).splitlines():
        marker = FENCE.match(line)
        if marker:
            fence = None if fence == marker[2][0] else (fence or marker[2][0])
            continue
        match = None if fence else re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if match:
            base = slug(match[1])
            count = seen.get(base, 0)
            seen[base] = count + 1
            result.add(base if not count else base + "-" + str(count))
    return result


def links_in(markdown):
    """Link targets outside code, in document order."""
    fence = None
    for line in strip_comments(markdown).splitlines():
        marker = FENCE.match(line)
        if marker:
            fence = None if fence == marker[2][0] else (fence or marker[2][0])
            continue
        if fence:
            continue
        for match in LINK.finditer(CODE_SPAN.sub("", line)):
            yield match[2]


def title_of(markdown, fallback):
    fence = None
    for line in strip_comments(markdown).splitlines():
        marker = FENCE.match(line)
        if marker:
            fence = None if fence == marker[2][0] else (fence or marker[2][0])
            continue
        if not fence and line.startswith("# "):
            return line[2:].strip()
    return fallback


def describe(markdown):
    """The first prose paragraph, shortened for an index line."""
    for block in re.split(r"\n\s*\n", strip_comments(markdown)):
        block = block.strip()
        if block and not block.startswith(("#", "|", "`", "-", "*", "<")):
            text = " ".join(block.split())
            return text if len(text) <= 160 else text[:157].rsplit(" ", 1)[0] + "..."
    return ""


def parse_index(text):
    """The sections and links of llms.txt: [(section, [(title, target, description)])]."""
    sections = []
    for line in text.splitlines():
        if line.startswith("## "):
            sections.append((line[3:].strip(), []))
        else:
            match = re.match(r"^- \[([^\]]+)\]\(([^)]+)\)(?::\s*(.*))?", line)
            if match and sections:
                sections[-1][1].append((match[1], match[2], (match[3] or "").strip()))
    return sections


def collect(directory, prefix, exclude_dirs=("zh", "_unpublished")):
    """The Markdown pages under a directory: {site path: text}."""
    pages = {}
    if not directory or not os.path.isdir(directory):
        return pages
    for base, dirs, names in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        for name in sorted(names):
            if name.endswith(".md"):
                path = os.path.join(base, name)
                relative = os.path.relpath(path, directory).replace(os.sep, "/")
                with open(path, "r", encoding="utf-8", newline="") as handle:
                    pages[prefix + relative] = handle.read()
    return pages


def read_text(path):
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def cloud_index(cloud_pages, heading="Hosted cloud"):
    lines = ["\n## " + heading + "\n\n"]
    for path in sorted(cloud_pages):
        lines.append("- [" + title_of(cloud_pages[path], path) + "](" + path + "): " + describe(cloud_pages[path]) + "\n")
    return "".join(lines)


# ------------------------------------------------------------------ checks


def resolve_target(target, current):
    """(file path on the site, anchor) a link target points to, or None for links the site does not own."""
    if SCHEME.match(target) or target.startswith("//") or target.startswith("/api/"):
        return None
    file, _, anchor = target.partition("#")
    if file.startswith("/"):
        resolved = posixpath.normpath(file.lstrip("/"))
    elif file:
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(current), file))
    else:
        resolved = current
    return resolved, anchor


def check_links_in_pages(pages, known, anchors, staging=False, label_prefix=""):
    """Validate URLs, schemes, and internal links for a mapping of pages."""
    problems = []
    for path, text in sorted(pages.items()):
        shown = label_prefix + path
        if staging and PROD_DOMAIN_RE.search(text):
            problems.append(shown + ": production domain left in staging site")
        if not staging and STAGING_MARKER_RE.search(text):
            problems.append(shown + ": non-production preview marker in formal site")
        for target in links_in(text):
            scheme = SCHEME.match(target)
            if scheme:
                # Pages may come from another repository (--cloud); only
                # schemes that cannot run code in the reader's browser pass.
                if scheme[1].lower() not in ("http", "https", "mailto"):
                    problems.append(shown + ": link scheme not allowed " + target)
                continue
            resolved = resolve_target(target, path)
            if resolved is None:
                continue
            file, anchor = resolved
            if file not in known:
                problems.append(shown + ": dead link " + target)
            elif anchor and file in anchors and urllib.parse.unquote(anchor) not in anchors[file]:
                problems.append(shown + ": dead anchor " + target)
    return problems


def check_site(pages, extra_files, index_text, staging=False):
    """Returns the list of problems with a set of pages."""
    problems = []
    known = set(pages) | set(extra_files)
    anchors = {path: headings(text) for path, text in pages.items()}
    listed = {target for _section, links in parse_index(index_text) for _title, target, _d in links}
    for path in sorted(pages):
        if path not in listed:
            problems.append(path + ": not listed in llms.txt")
    for target in sorted(listed):
        if target not in known:
            problems.append("llms.txt: dead link " + target)
    problems.extend(check_links_in_pages(pages, known, anchors, staging=staging))
    for name, text in sorted(extra_files.items()):
        if staging and PROD_DOMAIN_RE.search(text):
            problems.append(name + ": production domain left in staging site")
        if not staging and STAGING_MARKER_RE.search(text):
            problems.append(name + ": non-production preview marker in formal site")
        if name.startswith("llms-full") and len(text.encode("utf-8")) // 4 > FULL_TOKEN_CAP:
            problems.append(name + ": over " + str(FULL_TOKEN_CAP) + " tokens")
    if staging and PROD_DOMAIN_RE.search(index_text):
        problems.append("llms.txt: production domain left in staging site")
    if not staging and STAGING_MARKER_RE.search(index_text):
        problems.append("llms.txt: non-production preview marker in formal site")
    return problems


def check_translation_freshness(docs_dir=DOCS):
    """Return list of stale or unpinned translations under docs/{zh,ja}/."""
    stale = []
    en_pages = collect(docs_dir, "")
    llms_path = os.path.join(docs_dir, "llms.txt")
    en_index = en_pages.get("index.md") or (read_text(llms_path) if os.path.isfile(llms_path) else "")
    for locale in LOCALES:
        for path, text in sorted(collect(os.path.join(docs_dir, locale), "", exclude_dirs=()).items()):
            if path == "llms.md":
                en_text = read_text(llms_path) if os.path.isfile(llms_path) else None
            else:
                en_text = en_index if path == "index.md" else en_pages.get(path)
            if en_text is None:
                continue
            if extract_source_sha256(text) != sha256_text(en_text):
                stale.append(locale + "/" + path)
    return stale


# --------------------------------------------------------------- conversion


def route_of(path, locale):
    """The URL path of a page: spec/relay.md -> /spec/relay, in a language."""
    base = "/" + (path[:-3] if path.endswith(".md") else path)
    if path == "index.md":
        base = ""
    prefix = "" if locale == "en" else "/" + locale
    return (prefix + base) or "/"


def rewrite_links(text, current, locale, published, english_body=False, loc_anchors=None):
    """Point Markdown links at site routes.

    A link to a page becomes the route of that page in the reader's language;
    a link to any other file (llms.txt, a JSON file) becomes the site-root URL
    of that file. Code spans and code blocks are left alone. An English body
    shown under /zh or /ja links to the English page when the translated page
    has no heading with the anchor the English text means.
    """

    def fix(match):
        label, target = match[1], match[2]
        resolved = resolve_target(target, current)
        if resolved is None:
            return match[0]
        file, anchor = resolved
        if not file:
            return match[0]
        if file.endswith(".md"):
            language = locale
            if english_body and anchor and loc_anchors is not None and anchor not in loc_anchors.get(file, {anchor}):
                language = "en"
            new = route_of(file, language)
        elif file == OPENAPI_BASE or file.startswith(OPENAPI_BASE + "/"):
            new = ("/" + locale + "/" + file) if locale != "en" else ("/" + file)
        elif file in published:
            new = "/" + file
        else:
            return match[0]
        return "[" + label + "](" + new + ("#" + anchor if anchor else "") + ")"

    out = []
    fence = None
    for line in text.split("\n"):
        marker = FENCE.match(line)
        if marker:
            opening = fence is None
            fence = None if fence == marker[2][0] else (fence or marker[2][0])
            if opening and marker[3] in FENCE_LANGUAGE_ALIASES:
                line = line.replace(marker[3], FENCE_LANGUAGE_ALIASES[marker[3]], 1)
            out.append(line)
            continue
        if fence:
            out.append(line)
            continue
        pieces = []
        last = 0
        for span in CODE_SPAN.finditer(line):
            pieces.append(LINK.sub(fix, line[last:span.start()]))
            pieces.append(span[0])
            last = span.end()
        pieces.append(LINK.sub(fix, line[last:]))
        out.append("".join(pieces))
    return "\n".join(out)


def split_title(markdown, fallback):
    """(title, body): the first level-one heading becomes the page title."""
    lines = strip_comments(markdown).split("\n")
    fence = None
    for i, line in enumerate(lines):
        marker = FENCE.match(line)
        if marker:
            fence = None if fence == marker[2][0] else (fence or marker[2][0])
            continue
        if not fence and line.startswith("# "):
            rest = lines[:i] + lines[i + 1:]
            body = "\n".join(rest).strip("\n")
            return line[2:].strip(), body
    return fallback, "\n".join(lines).strip("\n")


def js(value):
    """A JSON scalar is also a valid YAML scalar."""
    return json.dumps(value, ensure_ascii=False)


def frontmatter(fields):
    return "---\n" + "".join(key + ": " + js(value) + "\n" for key, value in fields.items()) + "---\n\n"


def stale_banner(locale, en_route):
    ui = UI[locale]
    return (
        '<span data-stale-translation="true">' + ui["stale_prefix"]
        + '<a href="' + en_route + '" data-lang="en">' + ui["stale_link"] + "</a>" + ui["stop"] + "</span>"
    )


def fallback_banner(locale):
    return '<span data-fallback-notice="true">' + UI[locale]["fallback"] + "</span>"


# -------------------------------------------------------------------- sync


def write_file(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(data)


def sync(docs_dir=DOCS, site_dir=SITE, cloud=None, staging=False):
    """Write the content and return a summary. Raises SiteError listing every problem."""
    raw_pages = collect(docs_dir, "")
    extra = {}
    for name in sorted(os.listdir(docs_dir)):
        path = os.path.join(docs_dir, name)
        if os.path.isfile(path) and name.endswith(".txt"):
            extra[name] = read_text(path)
    if "llms.txt" not in extra:
        raise SiteError("docs/llms.txt is missing; run scripts/gen-docs.py")
    raw_llms = extra["llms.txt"]
    # The home page is written for people in docs/index.md; llms.txt stays the
    # index for agents. Without docs/index.md the home page shows llms.txt.
    raw_home = raw_pages.pop("index.md", None)
    raw_cloud_pages = collect(cloud, "cloud/") if cloud else {}
    if cloud:
        for asset in CLOUD_ASSETS:
            asset_path = os.path.join(cloud, asset)
            if os.path.isfile(asset_path):
                extra["cloud/" + asset] = read_text(asset_path)
    openapi_path = find_openapi_source(cloud)
    openapi_yaml = None
    openapi_routes = set()
    if openapi_path:
        raw_openapi = read_text(openapi_path)
        if staging:
            raw_openapi = apply_staging_urls(raw_openapi)
        openapi_yaml, openapi_routes = filter_openapi_yaml(raw_openapi)

    # Freshness is judged on the committed English bytes, before any staging rewrite.
    en_hashes = {path: sha256_text(text) for path, text in {**raw_pages, **raw_cloud_pages}.items()}
    en_index_hash = sha256_text(raw_home if raw_home is not None else raw_llms)

    pages = dict(raw_pages)
    cloud_pages = dict(raw_cloud_pages)
    if cloud_pages:
        extra["llms.txt"] = extra["llms.txt"].rstrip("\n") + "\n" + cloud_index(cloud_pages)
    if staging:
        pages = {k: apply_staging_urls(v) for k, v in pages.items()}
        cloud_pages = {k: apply_staging_urls(v) for k, v in cloud_pages.items()}
        extra = {k: apply_staging_urls(v) for k, v in extra.items()}
    index_text = extra["llms.txt"]
    home_text = index_text
    if raw_home is not None:
        home_text = apply_staging_urls(raw_home) if staging else raw_home
    all_en = {**pages, **cloud_pages}
    problems = check_site(all_en, {**extra, **{r: "" for r in openapi_routes}}, index_text, staging=staging)
    if raw_home is not None:
        problems.extend(check_links_in_pages(
            {"index.md": home_text}, set(all_en) | set(extra) | openapi_routes, {p: headings(t) for p, t in all_en.items()}, staging=staging,
        ))

    bundles = {}
    for locale in LOCALES:
        loc_docs = collect(os.path.join(docs_dir, locale), "", exclude_dirs=())
        loc_home_raw = loc_docs.pop("index.md", None)
        # llms.md translates llms.txt; it only supplies the sidebar labels.
        loc_llms = loc_docs.pop("llms.md", None)
        loc_cloud = collect(os.path.join(cloud, locale), "cloud/", exclude_dirs=()) if cloud else {}
        # Cloud translations sit one level below cloud/ in their source tree, so
        # ../commands.json and ../llms.txt point at cloud/<asset>.
        for asset in CLOUD_ASSETS:
            if "cloud/" + asset in extra:
                loc_cloud = {k: v.replace("(../" + asset + ")", "(" + asset + ")") for k, v in loc_cloud.items()}
        stale = set()
        for path, text in loc_docs.items():
            expected = en_hashes.get(path)
            if expected is not None and extract_source_sha256(text) != expected:
                stale.add(path)
        for path, text in loc_cloud.items():
            recorded = extract_source_sha256(text)
            expected = en_hashes.get(path)
            if recorded is not None and expected is not None and recorded != expected:
                stale.add(path)
        home_stale = loc_home_raw is not None and extract_source_sha256(loc_home_raw) != en_index_hash
        home = loc_home_raw
        if home is not None and cloud_pages and raw_home is None:
            merged = {**cloud_pages, **loc_cloud}
            home = home.rstrip("\n") + "\n" + cloud_index(merged, heading=SECTION_LABELS[locale]["Hosted cloud"])
        if staging:
            loc_docs = {k: apply_staging_urls(v) for k, v in loc_docs.items()}
            loc_cloud = {k: apply_staging_urls(v) for k, v in loc_cloud.items()}
            if home is not None:
                home = apply_staging_urls(home)
        merged_pages = {**all_en, **loc_docs, **loc_cloud}
        loc_anchors = {path: headings(text) for path, text in merged_pages.items()}
        to_check = {**loc_docs, **loc_cloud}
        if home is not None:
            to_check["index.md"] = home
        problems.extend(
            check_links_in_pages(to_check, set(merged_pages) | set(extra) | openapi_routes, loc_anchors, staging=staging, label_prefix=locale + "/")
        )
        bundles[locale] = {
            "pages": merged_pages,
            "translated": set(loc_docs) | set(loc_cloud),
            "stale": stale,
            "home": home,
            "home_stale": home_stale,
            "llms": loc_llms,
            "anchors": loc_anchors,
        }
    if problems:
        raise SiteError("\n".join(problems))

    base_url = STAGING_DOCS_BASE if staging else PROD_DOCS_BASE
    content_dir = os.path.join(site_dir, "src", "content", "docs")
    raw_dir = os.path.join(site_dir, ".generated", "raw")
    for directory in (content_dir, raw_dir):
        shutil.rmtree(directory, ignore_errors=True)
    published = set(extra) | openapi_routes
    openapi_out = os.path.join(site_dir, "src", "generated", "openapi.yaml")
    if openapi_yaml is not None:
        write_file(openapi_out, openapi_yaml)
    elif os.path.exists(openapi_out):
        os.remove(openapi_out)

    manifest = []

    def raw(rel, text):
        write_file(os.path.join(raw_dir, rel), text)

    def emit(rel, fields, body):
        write_file(os.path.join(content_dir, rel), frontmatter(fields) + body.rstrip("\n") + "\n")

    for name, text in extra.items():
        raw(name, text)
        if cloud and name.startswith("cloud/"):
            for locale in LOCALES:
                raw(locale + "/" + name, text)

    # Sidebar entries are by page path; labels are per language.
    index_sections = parse_index(index_text)
    labels = {"en": {}}
    descriptions = {}
    for _section, links in index_sections:
        for title, target, description in links:
            labels["en"][target] = title
            descriptions[target] = description
    for locale in LOCALES:
        labels[locale] = {}
        # The translated llms.txt names every page; a home page written for
        # people does not, so it is only used when there is no docs/index.md.
        source = bundles[locale]["llms"] if raw_home is not None else bundles[locale]["home"]
        if source is not None:
            for _section, links in parse_index(source):
                for title, target, _d in links:
                    labels[locale][target] = title

    def page_fields(path, locale, text, translated, stale):
        title, body = split_title(text, path)
        route = route_of(path, locale)
        en_route = route_of(path, "en")
        description = (descriptions.get(path) if locale == "en" or not translated else None) or describe(text)
        label = labels[locale].get(path) or (title if translated else labels["en"].get(path)) or title
        fields = {"title": title}
        if description:
            fields["description"] = description
        fields["slug"] = route.lstrip("/")
        fields["sidebar"] = {"label": label}
        fields["mdSource"] = ("" if locale == "en" else locale + "/") + path
        if translated:
            if stale:
                fields["banner"] = {"content": stale_banner(locale, en_route)}
        else:
            fields["banner"] = {"content": fallback_banner(locale)}
            fields["pagefind"] = False
            fields["head"] = [
                {"tag": "link", "attrs": {"rel": "canonical", "href": base_url + (en_route if en_route != "/" else "/")}},
                {"tag": "meta", "attrs": {"name": "robots", "content": "noindex"}},
            ]
        anchors = bundles[locale]["anchors"] if locale != "en" else None
        return fields, rewrite_links(body, path, locale, published, english_body=not translated, loc_anchors=anchors)

    def content_rel(path, locale):
        rel = path[:-3] + ".md"
        return rel if locale == "en" else locale + "/" + rel

    for path, text in all_en.items():
        fields, body = page_fields(path, "en", text, True, False)
        emit(content_rel(path, "en"), fields, body)
        raw(path, text)
        manifest.append({"route": route_of(path, "en"), "locale": "en", "path": path, "fallback": False, "stale": False})
    # The home page: docs/index.md, or llms.txt when there is none.
    title, body = split_title(home_text, "Latchet")
    if raw_home is not None:
        raw("index.md", home_text)
    home_source = "index.md" if raw_home is not None else "llms.txt"
    home_fields = {
        "title": title if raw_home is not None else UI["en"]["home_title"],
        "slug": "index",
        "mdSource": home_source,
        "sidebar": {"label": UI["en"]["home_title"]},
    }
    emit("index.md", home_fields, rewrite_links(body, "index.md", "en", published))
    manifest.append({"route": "/", "locale": "en", "path": "index.md", "fallback": False, "stale": False})

    for locale in LOCALES:
        bundle = bundles[locale]
        for path, text in bundle["pages"].items():
            translated = path in bundle["translated"]
            fields, body = page_fields(path, locale, text, translated, path in bundle["stale"])
            emit(content_rel(path, locale), fields, body)
            raw(locale + "/" + path, text)
            manifest.append({
                "route": route_of(path, locale), "locale": locale, "path": path,
                "fallback": not translated, "stale": path in bundle["stale"],
            })
        home = bundle["home"]
        source = home if home is not None else home_text
        if raw_home is not None and home is not None:
            raw(locale + "/index.md", home)
        title, body = split_title(source, "Latchet")
        fields = {
            "title": title if raw_home is not None else UI[locale]["home_title"],
            "slug": locale,
            "mdSource": (locale + "/index.md") if (raw_home is not None and home is not None) else home_source,
            "sidebar": {"label": UI[locale]["home_title"]},
        }
        if home is None:
            fields["banner"] = {"content": fallback_banner(locale)}
            fields["pagefind"] = False
            fields["head"] = [
                {"tag": "link", "attrs": {"rel": "canonical", "href": base_url + "/"}},
                {"tag": "meta", "attrs": {"name": "robots", "content": "noindex"}},
            ]
        elif bundle["home_stale"]:
            fields["banner"] = {"content": stale_banner(locale, "/")}
        emit(
            locale + "/index.md", fields,
            rewrite_links(body, "index.md", locale, published, english_body=home is None, loc_anchors=bundle["anchors"]),
        )
        manifest.append({
            "route": "/" + locale, "locale": locale, "path": "index.md",
            "fallback": home is None, "stale": bool(bundle["home_stale"]),
        })

    # Sidebar: the sections of llms.txt, Reference split into four groups.
    def item(target):
        return {"slug": route_of(target, "en").lstrip("/")}

    sidebar = []
    for section, links in index_sections:
        group = {"label": section, "translations": {LANG_TAGS[l]: SECTION_LABELS[l].get(section, section) for l in LOCALES}}
        if section == "Full text":
            # A full URL keeps the language prefix off these English-only files.
            group["items"] = [{"label": t, "link": base_url + "/" + target} for t, target, _d in links]
            group["collapsed"] = True
        elif section == "Reference":
            subgroups = []
            for name in REFERENCE_GROUPS:
                members = [target for _t, target, _d in links if reference_group(target) == name]
                if members:
                    subgroups.append({
                        "label": name,
                        "translations": {LANG_TAGS[l]: SECTION_LABELS[l][name] for l in LOCALES},
                        "collapsed": True,
                        "items": [item(t) for t in members],
                    })
            group["items"] = subgroups
        else:
            group["items"] = [item(target) for _t, target, _d in links if target.endswith(".md")]
        sidebar.append(group)

    for route in sorted(openapi_routes):
        manifest.append({"route": "/" + route, "locale": "en", "path": route, "fallback": False, "stale": False})
        for locale in LOCALES:
            manifest.append({"route": "/" + locale + "/" + route, "locale": locale, "path": route, "fallback": True, "stale": False})

    config = {
        "siteUrl": base_url,
        "staging": bool(staging),
        "hasOpenApi": openapi_yaml is not None,
        "openApiBase": OPENAPI_BASE,
        "sidebar": sidebar,
        "ui": UI,
        "langTags": LANG_TAGS,
    }
    i18n_dir = os.path.join(site_dir, "src", "content", "i18n")
    for tag, strings in SEARCH_STRINGS.items():
        write_file(os.path.join(i18n_dir, tag + ".json"), json.dumps(strings, ensure_ascii=False, indent=1) + "\n")
    write_file(os.path.join(site_dir, "src", "generated", "site.json"), json.dumps(config, ensure_ascii=False, indent=1) + "\n")
    write_file(
        os.path.join(site_dir, ".generated", "manifest.json"),
        json.dumps({"siteUrl": base_url, "staging": bool(staging), "pages": manifest}, ensure_ascii=False, indent=1) + "\n",
    )

    # No production or preview marker may survive into any generated text.
    for base, _dirs, names in os.walk(os.path.join(site_dir, ".generated")):
        for name in names:
            text = read_text(os.path.join(base, name))
            shown = os.path.relpath(os.path.join(base, name), site_dir)
            if staging and PROD_DOMAIN_RE.search(text) and name != "manifest.json":
                raise SiteError(shown + ": production domain left in staging output")
            if not staging and STAGING_MARKER_RE.search(text):
                raise SiteError(shown + ": non-production preview marker in formal output")
    return {"pages": len(all_en), "files": len(manifest)}


def main(argv):
    docs_dir, site_dir, cloud = DOCS, SITE, None
    staging = os.environ.get("LATCHET_STAGING_SITE") == "1"
    args = argv[1:]
    while args:
        arg = args.pop(0)
        if arg in ("-h", "--help"):
            print(__doc__.strip())
            return 0
        if arg == "--docs" and args:
            docs_dir = os.path.abspath(args.pop(0))
        elif arg == "--site" and args:
            site_dir = os.path.abspath(args.pop(0))
        elif arg == "--cloud" and args:
            cloud = os.path.abspath(args.pop(0))
        elif arg == "--staging":
            staging = True
        else:
            print("unknown argument: " + arg, file=sys.stderr)
            return 2
    try:
        summary = sync(docs_dir, site_dir, cloud, staging=staging)
    except SiteError as error:
        print(error, file=sys.stderr)
        return 1
    print("site-sync: " + str(summary["pages"]) + " pages, " + str(summary["files"]) + " page files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
