#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Finish and check the built documentation site.

Usage: scripts/site-postbuild.py [--dist DIR] [--site DIR]

Runs after `astro build` (see `make site`):

  1. Turns every `X/index.html` into the file `X`, so pages keep their
     extensionless URLs. The home pages `/` and `/zh` stay directories.
  2. Copies the byte-for-byte files (page sources, llms.txt, llms-full-*.txt,
     cloud assets) from site/.generated/raw into the output.
  3. Writes a page that leads on at the old address of each moved page.
  4. Makes the root canonical URL end in a slash and drops pages that are only
     English copies from the sitemap. Writes robots.txt, which names the sitemap.
  5. Fails on a production domain in a staging build, or a staging marker in a
     formal one, in any output file.
  6. Fails when any page asks for a script, stylesheet, preload, icon, image,
     font, frame or media file from another host.
  7. Fails when the JavaScript a content page loads up front is over the cap.
  8. Fails on a link or in-page anchor that does not resolve, on every page.

The web server must send extensionless files as text/html and serve
/zh (without the slash) as the home pages, without a redirect.
Standard library only.
"""

from __future__ import annotations

import html.parser
import json
import os
import re
import sys
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Initial page JavaScript: everything a content page loads before the reader
# opens the search box, uncompressed.
JS_BUDGET_BYTES = 120 * 1024
ROOT_DIRS = ("zh",)
SKIP_DIRS = ("_astro", "pagefind")
# Old address -> new one, in every language.
MOVED = {"operator/lan-devices": "operator/gateway", "operator/mcu-gateway": "operator/gateway"}
_PREVIEW_LABEL = "st" + "aging"
PROD_DOMAIN_RE = re.compile(r"https?://(?:get|docs)\.latchet\.dev\b")
STAGING_MARKER_RE = re.compile(r"(?i)\b" + _PREVIEW_LABEL + r"[.]")
TEXT_SUFFIXES = (".html", ".md", ".txt", ".json", ".xml", ".js", ".css", ".svg")
FETCHED_LINK_RELS = {"stylesheet", "preload", "modulepreload", "prefetch", "icon", "shortcut", "apple-touch-icon", "manifest", "mask-icon"}


def read(path):
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return handle.read()


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def walk_files(dist):
    for base, _dirs, names in os.walk(dist):
        for name in sorted(names):
            path = os.path.join(base, name)
            yield path, os.path.relpath(path, dist).replace(os.sep, "/")


# ------------------------------------------------------------------ layout


def flatten(dist):
    """X/index.html -> X for every page directory that holds nothing else."""
    flattened = 0
    for base, dirs, names in sorted(os.walk(dist, topdown=False), key=lambda item: -len(item[0])):
        rel = os.path.relpath(base, dist).replace(os.sep, "/")
        if rel == "." or rel in ROOT_DIRS or rel.split("/")[0] in SKIP_DIRS or "index.html" not in names:
            continue
        if os.listdir(base) != ["index.html"]:
            raise SystemExit(rel + ": a page directory also holds other files; the page cannot become a file")
        os.replace(os.path.join(base, "index.html"), base + ".tmp-page")
        os.rmdir(base)
        os.replace(base + ".tmp-page", base)
        flattened += 1
    return flattened


def remove_build_leftovers(dist):
    """Source maps (kept for the license trace) and search UI files the site does not load."""
    removed = 0
    for path, rel in list(walk_files(dist)):
        name = os.path.basename(rel)
        unused = rel.startswith("pagefind/") and name.startswith(
            ("pagefind-ui.", "pagefind-modular-ui.", "pagefind-component-ui.", "pagefind-highlight.")
        )
        if rel.endswith(".map") or unused:
            os.remove(path)
            removed += 1
    return removed


def copy_raw(dist, raw_dir):
    copied = 0
    for base, _dirs, names in os.walk(raw_dir):
        for name in names:
            source = os.path.join(base, name)
            rel = os.path.relpath(source, raw_dir)
            target = os.path.join(dist, rel)
            if os.path.exists(target):
                raise SystemExit(rel.replace(os.sep, "/") + ": the build already produced this file")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(source, "rb") as src, open(target, "wb") as dst:
                dst.write(src.read())
            copied += 1
    return copied


def write_moved(dist, manifest):
    for old, new in MOVED.items():
        for prefix in ("", "zh/"):
            url = manifest["siteUrl"] + "/" + prefix + new
            if not os.path.isfile(os.path.join(dist, prefix + new)):
                raise SystemExit(prefix + new + ": the page an old address leads to is missing")
            for name, text in (
                (prefix + old, '<!doctype html><html lang="' + ("zh-CN" if prefix else "en") + '"><head><meta charset="utf-8"><title>Moved</title>'
                 '<link rel="canonical" href="' + url + '"><meta name="robots" content="noindex">'
                 '<meta http-equiv="refresh" content="0; url=/' + prefix + new + '"></head>'
                 '<body><a href="/' + prefix + new + '">' + url + "</a></body></html>\n"),
                (prefix + old + ".md", "Moved to " + url + ".md\n"),
            ):
                target = os.path.join(dist, name)
                if os.path.exists(target):
                    raise SystemExit(name + ": the build still has a page at this old address")
                write(target, text)


def tidy_metadata(dist, manifest):
    """Canonical home URL with a slash; sitemap without English copies; robots.txt."""
    base = manifest["siteUrl"]
    write(os.path.join(dist, "robots.txt"), "User-agent: *\nAllow: /\n\nSitemap: " + base + "/sitemap-index.xml\n")
    home = os.path.join(dist, "index.html")
    text = read(home)
    text = text.replace('rel="canonical" href="' + base + '"', 'rel="canonical" href="' + base + '/"')
    text = text.replace('property="og:url" content="' + base + '"', 'property="og:url" content="' + base + '/"')
    write(home, text)
    duplicates = {base + page["route"] for page in manifest["pages"] if page["fallback"]}
    for name in sorted(os.listdir(dist)):
        if name.startswith("sitemap-") and name.endswith(".xml") and name != "sitemap-index.xml":
            path = os.path.join(dist, name)
            xml = read(path)
            kept = re.sub(
                r"<url><loc>([^<]*)</loc>.*?</url>",
                lambda m: "" if m[1] in duplicates else m[0],
                xml,
                flags=re.S,
            )
            write(path, kept)


# ------------------------------------------------------------------- checks


class PageScan(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids = set()
        self.refs = []  # (tag, attribute, url, rel)
        self.links = []  # (href)
        self.inline_script_bytes = 0
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        if a.get("name") and tag == "a":
            self.ids.add(a["name"])
        if tag == "script":
            if a.get("src"):
                self.refs.append((tag, "src", a["src"], ""))
            else:
                self._in_script = True
        elif tag == "link":
            rels = set((a.get("rel") or "").lower().split())
            if rels & FETCHED_LINK_RELS and a.get("href"):
                self.refs.append((tag, "href", a["href"], a.get("rel", "")))
        elif tag in ("img", "source", "iframe", "frame", "embed", "video", "audio", "track", "input", "object"):
            for attribute in ("src", "data", "poster"):
                if a.get(attribute):
                    self.refs.append((tag, attribute, a[attribute], ""))
            for candidate in (a.get("srcset") or "").split(","):
                url = candidate.strip().split(" ")[0]
                if url:
                    self.refs.append((tag, "srcset", url, ""))
        elif tag == "a" and a.get("href") is not None:
            self.links.append(a["href"])
        elif tag == "form" and a.get("action"):
            self.refs.append((tag, "action", a["action"], ""))

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline_script_bytes += len(data.encode("utf-8"))


def is_external(url, host):
    if url.startswith("//"):
        url = "https:" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme in ("http", "https"):
        return parsed.hostname != host
    return bool(parsed.scheme) and parsed.scheme not in ("data", "about")


def static_imports(js):
    """Files a module imports before it runs (not dynamic import())."""
    return re.findall(r'(?:^|[;}\s])(?:import|export)\s*(?:[\w*{},\s$]*?\s*from\s*)?["\'](\./[^"\']+\.js)["\']', js)


def initial_js_bytes(dist, page_path, scan):
    """Bytes of JavaScript the page loads up front, following static imports."""
    total = scan.inline_script_bytes
    seen = set()
    queue = []
    for tag, _attr, url, rel in scan.refs:
        if (tag == "script") or (tag == "link" and "modulepreload" in rel):
            queue.append(url)
    while queue:
        url = queue.pop()
        target = urllib.parse.urlparse(url).path
        if not target.startswith("/"):
            target = "/" + posix_dir(page_path) + target
        target = os.path.normpath(target).replace(os.sep, "/")
        if target in seen:
            continue
        seen.add(target)
        file = os.path.join(dist, target.lstrip("/"))
        if not os.path.isfile(file):
            continue
        total += os.path.getsize(file)
        if file.endswith(".js"):
            for imported in static_imports(read(file)):
                queue.append(os.path.join(os.path.dirname(target), imported))
    return total


def posix_dir(path):
    return os.path.dirname(path) + "/" if os.path.dirname(path) else ""


def locate(dist, path):
    """The file a URL path is served from, or None."""
    rel = urllib.parse.unquote(path).lstrip("/")
    for candidate in (rel, os.path.join(rel, "index.html")):
        full = os.path.join(dist, candidate)
        if os.path.isfile(full):
            return full
    return None


def check(dist, manifest):
    problems = []
    host = urllib.parse.urlparse(manifest["siteUrl"]).hostname
    staging = manifest["staging"]
    scans = {}
    widest = ("", 0)
    for path, rel in walk_files(dist):
        if rel.endswith(TEXT_SUFFIXES):
            text = read(path)
            if staging and PROD_DOMAIN_RE.search(text):
                problems.append(rel + ": production domain left in staging site")
            if not staging and STAGING_MARKER_RE.search(text):
                problems.append(rel + ": non-production preview marker in formal site")
            if rel.endswith(".css"):
                for url in re.findall(r"url\(\s*['\"]?([^'\")]+)", text) + re.findall(r"@import\s+['\"]([^'\"]+)", text):
                    if is_external(url, host):
                        problems.append(rel + ": stylesheet asks for another host: " + url)
        if rel.endswith(".html") or "." not in os.path.basename(rel):
            scan = PageScan()
            scan.feed(read(path))
            scans[rel] = scan
            for tag, attribute, url, _rel in scan.refs:
                if is_external(url, host):
                    problems.append(rel + ": <" + tag + " " + attribute + "> asks for another host: " + url)
            if not rel.startswith(("pagefind/",)):
                size = initial_js_bytes(dist, "/" + rel, scan)
                if size > widest[1]:
                    widest = (rel, size)
                if size > JS_BUDGET_BYTES:
                    problems.append("%s: %d bytes of page JavaScript, over the %d byte limit" % (rel, size, JS_BUDGET_BYTES))

    def page_ids(url_path):
        file = locate(dist, url_path)
        if file is None:
            return None
        rel = os.path.relpath(file, dist).replace(os.sep, "/")
        if rel not in scans:
            return set() if not rel.endswith(".html") and "." in os.path.basename(rel) else None
        return scans[rel].ids

    for rel, scan in sorted(scans.items()):
        route = "/" + rel[: -len("index.html")].rstrip("/") if rel.endswith("index.html") else "/" + rel
        for href in scan.links:
            parsed = urllib.parse.urlparse(href)
            if parsed.scheme in ("http", "https", "mailto") or href.startswith("//"):
                continue
            if parsed.path.startswith("/api/"):
                continue  # served by the application, not by this site
            if parsed.scheme:
                problems.append(rel + ": link scheme not allowed " + href)
                continue
            target_path = parsed.path or route
            if not target_path.startswith("/"):
                target_path = urllib.parse.urljoin(route + ("/" if rel.endswith("index.html") and route != "/" else ""), target_path)
            if locate(dist, target_path) is None:
                problems.append(rel + ": dead link " + href)
                continue
            if parsed.fragment:
                ids = page_ids(target_path)
                if ids is not None and urllib.parse.unquote(parsed.fragment) not in ids:
                    problems.append(rel + ": dead anchor " + href)
    for page in manifest["pages"]:
        if locate(dist, page["route"]) is None:
            problems.append("missing page " + page["route"])
    return problems, widest, len(scans)


def main(argv):
    dist = os.path.join(ROOT, "target", "site")
    site = os.path.join(ROOT, "site")
    args = argv[1:]
    while args:
        arg = args.pop(0)
        if arg in ("-h", "--help"):
            print(__doc__.strip())
            return 0
        if arg == "--dist" and args:
            dist = os.path.abspath(args.pop(0))
        elif arg == "--site" and args:
            site = os.path.abspath(args.pop(0))
        else:
            print("unknown argument: " + arg, file=sys.stderr)
            return 2
    with open(os.path.join(site, ".generated", "manifest.json"), encoding="utf-8") as handle:
        manifest = json.load(handle)
    removed = remove_build_leftovers(dist)
    flattened = flatten(dist)
    copied = copy_raw(dist, os.path.join(site, ".generated", "raw"))
    write_moved(dist, manifest)
    tidy_metadata(dist, manifest)
    problems, widest, pages = check(dist, manifest)
    print("site-postbuild: %d pages flattened, %d source files copied, %d build leftovers removed, %d pages checked" % (flattened, copied, removed, pages))
    print("site-postbuild: most initial JavaScript on one page: %d bytes (%s), limit %d" % (widest[1], widest[0], JS_BUDGET_BYTES))
    if problems:
        print("\n".join(sorted(set(problems))), file=sys.stderr)
        print("site-postbuild: %d problems" % len(set(problems)), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
