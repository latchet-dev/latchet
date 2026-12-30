#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for the documentation site. Usage: python3 scripts/test-site.py

The sync tests run on their own. The built-site tests read target/site and are
skipped when the site has not been built; scripts/site.sh runs this file again
after a build.
"""

from html.parser import HTMLParser
import importlib.util
import json
import os
import re
import shutil
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sync = load("site_sync", "site-sync.py")
postbuild = load("site_postbuild", "site-postbuild.py")
gendocs = load("gen_docs", "gen-docs.py")
DIST = os.path.join(sync.ROOT, "target", "site")
FRONT = re.compile(r"\A---\n(.*?)\n---\n", re.S)


def front(path):
    """The frontmatter of a generated content file, parsed (every value is JSON)."""
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    block = FRONT.match(text)[1]
    return {k: json.loads(v) for k, v in (line.split(": ", 1) for line in block.splitlines())}


class _TextLangScanner(HTMLParser):
    VOID = frozenset(
        {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
    )

    def __init__(self):
        super().__init__()
        self.stack = []
        self.nodes = []

    def handle_starttag(self, tag, attrs):
        if tag in self.VOID:
            return
        lang = dict(attrs).get("lang")
        inherited = lang if lang is not None else (self.stack[-1][1] if self.stack else None)
        self.stack.append((tag, inherited))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        text = data.strip()
        if not text:
            return
        tags = {t for t, _ in self.stack}
        if tags & {"script", "style", "option"}:
            return
        lang = self.stack[-1][1] if self.stack else None
        self.nodes.append((text, lang))


def run_sync(**kwargs):
    site = tempfile.mkdtemp()
    kwargs.setdefault("site_dir", site)
    sync.sync(**kwargs)
    return site


class AudienceTests(unittest.TestCase):
    OPEN, CLOSE = "<!-- agent-only -->", "<!-- /agent-only -->"

    def test_readers_lose_agent_blocks_and_agents_lose_only_markers(self):
        text = f"a {self.OPEN}inline{self.CLOSE}.\n\n{self.OPEN}\nblock\n{self.CLOSE}\n\nz\n"
        self.assertEqual(gendocs.filter_audience(text, "x"), "a .\n\nz\n")
        self.assertEqual(gendocs.filter_audience(text, "x", for_agents=True), "a inline.\n\nblock\n\nz\n")

    def test_bad_markers_stop_the_generation(self):
        for text in (
            f"{self.OPEN}\nx\n",
            f"x\n{self.CLOSE}\n",
            f"{self.OPEN}\n{self.OPEN}\nx\n{self.CLOSE}\n{self.CLOSE}\n",
            "<!--agent-only-->\nx\n<!--/agent-only-->\n",
            "<!-- Agent-Only -->\nx\n",
            "<!-- human-only\nx\n-->\n",
        ):
            for for_agents in (False, True):
                with self.subTest(text=text), self.assertRaises(SystemExit):
                    gendocs.filter_audience(text, "x", for_agents=for_agents)


class CheckTests(unittest.TestCase):
    INDEX = "## A\n\n- [One](one.md): x\n- [Two](two.md): y\n"

    def test_clean_site_passes(self):
        pages = {"one.md": "# One\n\n[two](two.md#two)\n", "two.md": "# Two\n"}
        self.assertEqual(sync.check_site(pages, {}, self.INDEX), [])

    def test_dead_link_anchor_and_unlisted_page_fail(self):
        pages = {"one.md": "# One\n\n[x](gone.md) [y](two.md#nope)\n", "two.md": "# Two\n", "three.md": "# Three\n"}
        problems = "\n".join(sync.check_site(pages, {}, self.INDEX))
        self.assertIn("one.md: dead link gone.md", problems)
        self.assertIn("dead anchor two.md#nope", problems)
        self.assertIn("three.md: not listed in llms.txt", problems)

    def test_links_in_code_are_ignored(self):
        pages = {"one.md": "# One\n\n`[x](gone.md)`\n\n```\n[y](gone.md)\n```\n", "two.md": "# Two\n"}
        self.assertEqual(sync.check_site(pages, {}, self.INDEX), [])

    def test_full_text_cap(self):
        pages = {"one.md": "# One\n", "two.md": "# Two\n"}
        big = {"llms-full-big.txt": "x" * (sync.FULL_TOKEN_CAP * 4 + 4)}
        self.assertIn("llms-full-big.txt: over", "\n".join(sync.check_site(pages, big, self.INDEX)))

    def test_anchors_match_github_slugs(self):
        self.assertEqual(sync.headings("# T\n\n## 2.1 AUTH layout\n\n## Same\n\n## Same\n"), {"t", "21-auth-layout", "same", "same-1"})


class RewriteTests(unittest.TestCase):
    def rewrite(self, text, locale="en", **kwargs):
        return sync.rewrite_links(text, "spec/relay.md", locale, {"llms.txt", "cloud/commands.json"}, **kwargs)

    def test_page_links_become_routes_in_the_readers_language(self):
        self.assertEqual(self.rewrite("[a](compat.md#x) [b](../quickstart.md)"), "[a](/spec/compat#x) [b](/quickstart)")
        self.assertEqual(self.rewrite("[a](compat.md#x)", "zh"), "[a](/zh/spec/compat#x)")

    def test_other_files_link_to_the_site_root(self):
        self.assertEqual(self.rewrite("[a](../llms.txt) [b](/cloud/commands.json)", "zh"), "[a](/llms.txt) [b](/cloud/commands.json)")

    def test_code_and_external_links_are_untouched(self):
        text = "`[a](x.md)` [b](https://example.com/x.md)\n\n```\n[c](x.md)\n```"
        self.assertEqual(self.rewrite(text), text)

    def test_english_body_links_to_english_when_translated_page_lacks_the_anchor(self):
        anchors = {"spec/compat.md": {"zh-heading"}}
        out = self.rewrite("[a](compat.md#uninstall) [b](compat.md#zh-heading)", "zh", english_body=True, loc_anchors=anchors)
        self.assertEqual(out, "[a](/spec/compat#uninstall) [b](/zh/spec/compat#zh-heading)")

    def test_title_and_description(self):
        self.assertEqual(sync.split_title("<!-- c -->\n# Title\n\nBody\n", "x"), ("Title", "Body"))
        self.assertEqual(sync.describe("# T\n\nFirst   paragraph.\n\nSecond.\n"), "First paragraph.")


class SyncTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.site = run_sync()
        cls.content = os.path.join(cls.site, "src", "content", "docs")
        with open(os.path.join(cls.site, "src", "generated", "site.json"), encoding="utf-8") as handle:
            cls.config = json.load(handle)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.site, ignore_errors=True)

    def test_every_page_has_markdown_identical_to_source(self):
        raw = os.path.join(self.site, ".generated", "raw")
        for path, text in sync.collect(sync.DOCS, "").items():
            with open(os.path.join(raw, path), "rb") as handle:
                self.assertEqual(handle.read(), text.encode("utf-8"), path)
            self.assertTrue(os.path.isfile(os.path.join(self.content, path)), path)
        for locale in sync.LOCALES:
            for path, text in sync.collect(os.path.join(sync.DOCS, locale), "", exclude_dirs=()).items():
                if path not in ("index.md", "llms.md"):
                    with open(os.path.join(raw, locale, path), "rb") as handle:
                        self.assertEqual(handle.read(), text.encode("utf-8"), locale + "/" + path)

    def test_full_text_files_fit_the_cap(self):
        names = [n for n in os.listdir(sync.DOCS) if n.startswith("llms-full") and n.endswith(".txt")]
        self.assertTrue(names)
        for name in names:
            self.assertLessEqual(os.path.getsize(os.path.join(sync.DOCS, name)) // 4, sync.FULL_TOKEN_CAP, name)
        self.assertFalse(os.path.exists(os.path.join(sync.DOCS, "llms-full.txt")))

    def test_llms_txt_is_served_as_written(self):
        with open(os.path.join(sync.DOCS, "llms.txt"), "rb") as source, open(os.path.join(self.site, ".generated", "raw", "llms.txt"), "rb") as out:
            self.assertEqual(source.read(), out.read())
        self.assertFalse(os.path.exists(os.path.join(self.site, ".generated", "raw", "zh", "llms.txt")))

    def test_policy_schema_is_published_and_linked_from_site_root(self):
        with (
            open(os.path.join(sync.DOCS, "spec", "policy.schema.json"), "rb") as source,
            open(os.path.join(self.site, ".generated", "raw", "spec", "policy.schema.json"), "rb") as out,
        ):
            self.assertEqual(source.read(), out.read())
        self.assertFalse(os.path.exists(os.path.join(self.site, ".generated", "raw", "zh", "spec", "policy.schema.json")))
        for rel in (os.path.join("spec", "policy.md"), os.path.join("zh", "spec", "policy.md")):
            with open(os.path.join(self.content, rel), encoding="utf-8") as handle:
                self.assertIn("(/spec/policy.schema.json)", handle.read(), rel)

    def test_sidebar_has_four_reference_groups_and_localized_labels(self):
        by_label = {g["label"]: g for g in self.config["sidebar"]}
        reference = by_label["Reference"]
        self.assertEqual([g["label"] for g in reference["items"]], ["SDK", "CLI", "Recipes", "Guides"])
        self.assertEqual(sum(len(g["items"]) for g in reference["items"]), 37)
        self.assertIn("reference/firewall-ports", {i["slug"] for i in reference["items"][3]["items"]})
        self.assertEqual(reference["translations"]["zh-CN"], "\u53c2\u8003")
        self.assertEqual(reference["items"][2]["translations"]["zh-CN"], "\u793a\u4f8b")
        self.assertIn("Full text", by_label)
        operate = {i["slug"] for i in by_label["Operate"]["items"]}
        self.assertLessEqual({"reference/cold-standby", "reference/recipe-public-tcp-udp"}, operate)
        for group in reference["items"]:
            self.assertTrue(all(i["slug"].startswith("reference/") or i["slug"] in ("resource-usage", "c-abi", "troubleshooting") for i in group["items"]))

    def test_sidebar_labels_use_the_translation_when_there_is_one(self):
        self.assertEqual(front(os.path.join(self.content, "zh", "quickstart.md"))["sidebar"]["label"], "\u5feb\u901f\u5f00\u59cb")
        self.assertEqual(front(os.path.join(self.content, "zh", "troubleshooting.md"))["sidebar"]["label"], "Troubleshooting")

    def test_upper_case_page_names_keep_their_case(self):
        self.assertEqual(front(os.path.join(self.content, "spec", "README.md"))["slug"], "spec/README")
        self.assertEqual(front(os.path.join(self.content, "zh", "AGENT.md"))["slug"], "zh/AGENT")

    def test_untranslated_pages_fall_back_to_english_without_being_indexed(self):
        data = front(os.path.join(self.content, "zh", "troubleshooting.md"))
        self.assertIs(data["pagefind"], False)
        self.assertEqual(data["head"][0]["attrs"], {"rel": "canonical", "href": "https://docs.latchet.dev/troubleshooting"})
        self.assertEqual(data["head"][1]["attrs"]["content"], "noindex")
        self.assertIn("data-fallback-notice", data["banner"]["content"])
        translated = front(os.path.join(self.content, "zh", "quickstart.md"))
        self.assertNotIn("head", translated)
        self.assertNotIn("pagefind", translated)

    def test_translations_that_are_current_carry_no_notice(self):
        for locale in sync.LOCALES:
            self.assertNotIn("banner", front(os.path.join(self.content, locale, "quickstart.md")))
        self.assertEqual(sync.check_translation_freshness(), [])

    def test_home_pages_come_from_index_md(self):
        self.assertEqual(front(os.path.join(self.content, "index.md"))["mdSource"], "index.md")
        self.assertEqual(front(os.path.join(self.content, "zh", "index.md"))["mdSource"], "zh/index.md")
        self.assertEqual(front(os.path.join(self.content, "zh", "index.md"))["slug"], "zh")

    def test_cloud_directory_is_mounted_and_indexed(self):
        with tempfile.TemporaryDirectory() as cloud:
            with open(os.path.join(cloud, "billing.md"), "w", encoding="utf-8") as handle:
                handle.write("# Billing\n\nHow billing works.\n")
            site = run_sync(cloud=cloud)
            try:
                with open(os.path.join(site, ".generated", "raw", "llms.txt"), encoding="utf-8") as handle:
                    self.assertIn("[Billing](cloud/billing.md): How billing works.", handle.read())
                self.assertTrue(os.path.isfile(os.path.join(site, ".generated", "raw", "cloud", "billing.md")))
                self.assertTrue(os.path.isfile(os.path.join(site, "src", "content", "docs", "cloud", "billing.md")))
                self.assertTrue(os.path.isfile(os.path.join(site, "src", "content", "docs", "zh", "cloud", "billing.md")))
            finally:
                shutil.rmtree(site)

    def test_cloud_page_with_a_script_link_is_refused(self):
        with tempfile.TemporaryDirectory() as cloud:
            with open(os.path.join(cloud, "bad.md"), "w", encoding="utf-8") as handle:
                handle.write("# Bad\n\n[click](javascript:alert(1))\n")
            with self.assertRaises(sync.SiteError) as raised:
                run_sync(cloud=cloud)
            self.assertIn("link scheme not allowed", str(raised.exception))

    def test_cloud_localized_pages_are_mounted(self):
        with tempfile.TemporaryDirectory() as cloud:
            os.makedirs(os.path.join(cloud, "zh"))
            with open(os.path.join(cloud, "commands.json"), "w", encoding="utf-8") as handle:
                handle.write("{}\n")
            with open(os.path.join(cloud, "plans.md"), "w", encoding="utf-8") as handle:
                handle.write("# Plans\n\nEnglish plans. See [commands](/cloud/commands.json).\n")
            with open(os.path.join(cloud, "zh", "plans.md"), "w", encoding="utf-8") as handle:
                handle.write("# \u5957\u9910\n\n\u4e2d\u6587\u5957\u9910\u3002\n\n[commands](../commands.json)\n")
            site = run_sync(cloud=cloud)
            try:
                for locale, word in (("zh", "\u4e2d\u6587\u5957\u9910"),):
                    path = os.path.join(site, "src", "content", "docs", locale, "cloud", "plans.md")
                    with open(path, encoding="utf-8") as handle:
                        body = handle.read()
                    self.assertIn(word, body)
                    self.assertIn("(/cloud/commands.json)", body)
                    self.assertNotIn("banner", front(path))
            finally:
                shutil.rmtree(site)

    def test_staging_build_rewrites_and_forbids_production_domains(self):
        pages = {"one.md": "# One\n\nRun `curl -fsSL https://get.latchet.dev | sh` and see https://docs.latchet.dev/ref.\n"}
        index = "## Docs\n\n- [One](one.md): install.\n"
        self.assertTrue(sync.check_site(pages, {}, index, staging=True))
        label = "st" + "aging"
        self.assertTrue(sync.check_site({"one.md": f"# One\n\nhttps://get.{label}.latchet.dev\n"}, {}, index, staging=False))
        formal = self.site
        for base, _dirs, names in os.walk(formal):
            for name in names:
                with open(os.path.join(base, name), encoding="utf-8") as handle:
                    self.assertNotRegex(handle.read(), sync.STAGING_MARKER_RE, name)
        site = run_sync(staging=True)
        try:
            for base, _dirs, names in os.walk(os.path.join(site, "src")):
                for name in names:
                    with open(os.path.join(base, name), encoding="utf-8") as handle:
                        self.assertNotRegex(handle.read(), sync.PROD_DOMAIN_RE, name)
            with open(os.path.join(site, ".generated", "raw", "operator", "install.md"), encoding="utf-8") as handle:
                self.assertIn(f"https://get.{label}.latchet.dev", handle.read())
            with open(os.path.join(site, "src", "generated", "site.json"), encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["siteUrl"], f"https://docs.{label}.latchet.dev")
        finally:
            shutil.rmtree(site)

    def test_stale_translation_is_marked_when_english_source_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            docs_copy = os.path.join(tmp, "docs")
            shutil.copytree(sync.DOCS, docs_copy)
            with open(os.path.join(docs_copy, "quickstart.md"), "a", encoding="utf-8") as handle:
                handle.write("\nAdditional upstream note.\n")
            stale = sync.check_translation_freshness(docs_copy)
            self.assertIn("zh/quickstart.md", stale)
            site = run_sync(docs_dir=docs_copy)
            try:
                content = os.path.join(site, "src", "content", "docs")
                for locale in sync.LOCALES:
                    banner = front(os.path.join(content, locale, "quickstart.md"))["banner"]["content"]
                    self.assertIn('data-stale-translation="true"', banner)
                    self.assertIn(sync.UI[locale]["stale_link"], banner)
                    self.assertIn('href="/quickstart"', banner)
                    self.assertIn('data-lang="en"', banner)
                    self.assertNotIn("banner", front(os.path.join(content, locale, "operator", "install.md")))
            finally:
                shutil.rmtree(site)

    def test_no_link_text_is_a_bare_file_name(self):
        bare = re.compile(r"\[`?[A-Za-z0-9_./-]+\.(?:md|txt|json)`?\]\(")
        found = []
        for locale in ("",) + sync.LOCALES:
            base = os.path.join(sync.DOCS, locale)
            for path, text in sync.collect(base, "", exclude_dirs=("zh",)).items():
                for line in sync.strip_comments(text).splitlines():
                    if bare.search(sync.CODE_SPAN.sub("", line)) and not line.startswith("- [llms-full"):
                        found.append(os.path.join(locale, path) + ": " + line.strip()[:80])
        self.assertEqual(found, [])

    def test_ui_defines_async_state_strings_for_every_locale(self):
        required = ("copied", "copy_failed", "search_loading", "search_error", "search_retry", "table_scroll")
        for locale in ("en",) + sync.LOCALES:
            strings = self.config["ui"][locale]
            for key in required:
                self.assertTrue(strings.get(key), f"missing ui.{locale}.{key}")

    def test_404_page_has_no_md_source_is_unindexed_and_has_recovery_links(self):
        path = os.path.join(self.content, "404.md")
        self.assertTrue(os.path.isfile(path))
        data = front(path)
        self.assertNotIn("mdSource", data)
        self.assertIs(data["pagefind"], False)
        self.assertIs(data["tableOfContents"], False)
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        for target in ("(/)", "(/zh)", "(/quickstart)", "(/zh/quickstart)"):
            self.assertIn(target, body)
        zh_open = f'<section lang="{sync.LANG_TAGS["zh"]}">'
        self.assertIn(zh_open, body)
        self.assertIn("<h2>\u9875\u9762\u672a\u627e\u5230</h2>", body)
        self.assertIn("</section>", body)
        zh_section = body[body.index(zh_open) : body.index("</section>")]
        self.assertIn("(/zh)", zh_section)
        self.assertIn("(/zh/quickstart)", zh_section)
        self.assertFalse(os.path.exists(os.path.join(self.site, ".generated", "raw", "404.md")))
        with open(os.path.join(self.site, ".generated", "manifest.json"), encoding="utf-8") as handle:
            manifest = json.load(handle)
        self.assertFalse(any(p["route"] == "/404" or p["path"] == "404.md" for p in manifest["pages"]))


@unittest.skipUnless(os.path.isfile(os.path.join(DIST, "index.html")), "site not built (scripts/site.sh)")
class BuiltSiteTests(unittest.TestCase):
    def page(self, rel):
        with open(os.path.join(DIST, rel), encoding="utf-8") as handle:
            return handle.read()

    def test_every_page_is_a_file_next_to_its_markdown_source(self):
        for path, text in sync.collect(sync.DOCS, "").items():
            with open(os.path.join(DIST, path), "rb") as handle:
                self.assertEqual(handle.read(), text.encode("utf-8"), path)
            page = "index.html" if path == "index.md" else path[:-3]
            self.assertTrue(os.path.isfile(os.path.join(DIST, page)), path)

    def test_page_top_has_only_the_two_entries(self):
        page = self.page("AGENT")
        start = page.index('<div class="doc-actions"')
        top = page[start:page.index("</div>", start)]
        self.assertEqual(top.count("<a "), 1)
        self.assertEqual(top.count("<button"), 1)

    def test_search_and_copy_controls_include_async_state_markup(self):
        for rel, locale in (("index.html", "en"), ("zh/quickstart", "zh")):
            page = self.page(rel)
            ui = sync.UI[locale]
            self.assertIn('data-loading-label="' + ui["search_loading"] + '"', page)
            self.assertIn('data-error-label="' + ui["search_error"] + '"', page)
            self.assertIn("data-search-status", page)
            self.assertIn("data-search-retry", page)
            self.assertIn(ui["search_retry"], page)
            self.assertIn('data-copy-failed="' + ui["copy_failed"] + '"', page)

    def test_multilingual_pages_hreflang_and_fallback(self):
        self.assertTrue(os.path.isfile(os.path.join(DIST, "llms.txt")))
        self.assertFalse(os.path.exists(os.path.join(DIST, "zh", "llms.txt")))
        base = "https://docs.latchet.dev"
        for locale, tag in (("zh", "zh-CN"),):
            for rel, en_url, own in (
                ("index.html", base + "/", base + "/" + locale),
                ("changelog", base + "/changelog", base + "/" + locale + "/changelog"),
                ("quickstart", base + "/quickstart", base + "/" + locale + "/quickstart"),
                ("operator/install", base + "/operator/install", base + "/" + locale + "/operator/install"),
            ):
                page = self.page(locale + "/" + rel)
                self.assertIn('<link rel="canonical" href="' + own + '"/>', page)
                self.assertIn('hreflang="en" href="' + en_url + '"', page)
                self.assertIn('hreflang="' + tag + '" href="' + own + '"', page)
                self.assertIn('hreflang="x-default" href="' + en_url + '"', page)
                self.assertNotIn('data-stale-translation="true"', page)
            fallback = self.page(locale + "/troubleshooting")
            self.assertIn('<link rel="canonical" href="' + base + '/troubleshooting"/>', fallback)
            self.assertIn('<meta name="robots" content="noindex"/>', fallback)
            self.assertNotIn('rel="alternate"', fallback)
            self.assertTrue(os.path.isfile(os.path.join(DIST, locale, "troubleshooting.md")))
        self.assertIn('<link rel="canonical" href="' + base + '/"/>', self.page("index.html"))

    def test_english_pages_carry_the_crawler_safe_language_script(self):
        home = self.page("index.html")
        self.assertIn("latchet-docs-lang", home)
        self.assertIn("if(s==='en')return;", home)
        self.assertIn("bot|crawl|spider", home)
        self.assertIn("[data-lang]", home)
        self.assertIn("getAttribute('data-lang')", home)
        zh_page = self.page("zh/quickstart")
        self.assertIn("[data-lang]", zh_page)
        self.assertIn("getAttribute('data-lang')", zh_page)

    def test_build_leftovers_are_not_published(self):
        found = [f for _b, _d, names in os.walk(DIST) for f in names if f.endswith(".map")]
        self.assertEqual(found, [])

    def test_fallback_pages_are_left_out_of_the_sitemap(self):
        with open(os.path.join(DIST, "sitemap-0.xml"), encoding="utf-8") as handle:
            sitemap = handle.read()
        self.assertNotIn("/zh/troubleshooting<", sitemap)
        self.assertIn("/zh/quickstart<", sitemap)
        self.assertIn("/troubleshooting<", sitemap)

    def test_robots_names_the_sitemap(self):
        with open(os.path.join(DIST, "robots.txt"), encoding="utf-8") as handle:
            robots = handle.read()
        url = robots.split("Sitemap: ")[1].strip()
        self.assertTrue(os.path.isfile(os.path.join(DIST, url.rsplit("/", 1)[1])), url)

    def test_shipped_files_pass_the_post_build_checks(self):
        with open(os.path.join(sync.ROOT, "site", ".generated", "manifest.json"), encoding="utf-8") as handle:
            manifest = json.load(handle)
        problems, widest, _pages = postbuild.check(DIST, manifest)
        self.assertEqual(problems, [])
        self.assertLessEqual(widest[1], postbuild.JS_BUDGET_BYTES)
        with (
            open(os.path.join(sync.DOCS, "spec", "policy.schema.json"), "rb") as source,
            open(os.path.join(DIST, "spec", "policy.schema.json"), "rb") as out,
        ):
            self.assertEqual(source.read(), out.read())

    def test_404_page_omits_markdown_actions_and_locale_redirect_and_has_recovery_links(self):
        page = self.page("404.html")
        self.assertNotIn('class="doc-actions"', page)
        self.assertNotIn('data-copy-md="', page)
        self.assertNotIn("data-lang-redirect", page)
        self.assertNotIn("location.replace", page)
        self.assertNotIn("<starlight-toc", page)
        self.assertNotIn("<mobile-starlight-toc", page)
        for href in ('href="/"', 'href="/zh"', 'href="/quickstart"', 'href="/zh/quickstart"'):
            self.assertIn(href, page)
        scanner = _TextLangScanner()
        scanner.feed(page)
        cjk = re.compile(r"[\u3400-\u9fff]")
        zh_nodes = [(text, lang) for text, lang in scanner.nodes if cjk.search(text)]
        self.assertTrue(zh_nodes, "expected Chinese text nodes in 404.html")
        for text, lang in zh_nodes:
            self.assertEqual(lang, sync.LANG_TAGS["zh"], f"unexpected lang {lang!r} for {text!r}")

    def test_markdown_tables_are_wrapped_in_focusable_scroll_regions(self):
        for rel, locale in (("reference/firewall-ports", "en"), ("zh/reference/firewall-ports", "zh")):
            page = self.page(rel)
            expected = (
                '<div class="table-scroll" tabindex="0" role="group" aria-label="'
                + sync.UI[locale]["table_scroll"]
                + '"><table>'
            )
            table_count = page.count("<table>")
            self.assertGreaterEqual(table_count, 2, rel)
            self.assertEqual(page.count(expected), table_count, rel)
        bare = []
        for path, rel in postbuild.walk_files(DIST):
            if rel.startswith(("pagefind/", "_astro/")) or ("." in os.path.basename(rel) and not rel.endswith(".html")):
                continue
            text = postbuild.read(path)
            if "<table" not in text:
                continue
            locale = "zh" if rel == "zh/index.html" or rel.startswith("zh/") else "en"
            expected = (
                '<div class="table-scroll" tabindex="0" role="group" aria-label="'
                + sync.UI[locale]["table_scroll"]
                + '"><table>'
            )
            if text.count("<table>") != text.count(expected):
                bare.append(rel)
        self.assertEqual(bare, [], "unwrapped tables found in: " + ", ".join(bare))


class ExternalScanTests(unittest.TestCase):
    def scan(self, html):
        page = postbuild.PageScan()
        page.feed(html)
        return [url for _t, _a, url, _r in page.refs if postbuild.is_external(url, "docs.latchet.dev")]

    def test_off_site_resources_are_found(self):
        html = (
            '<script src="https://cdn.example.com/a.js"></script><link rel="stylesheet" href="//fonts.example.com/x.css">'
            '<link rel="preload" href="https://x.example.com/f.woff2" as="font"><link rel="icon" href="https://x.example.com/i.png">'
            '<img src="https://x.example.com/p.png"><a href="https://example.com/">fine</a>'
        )
        self.assertEqual(len(self.scan(html)), 5)

    def test_same_site_resources_pass(self):
        html = '<script src="/_astro/a.js"></script><link rel="icon" href="/favicon.svg"><img src="https://docs.latchet.dev/x.png">'
        self.assertEqual(self.scan(html), [])


if __name__ == "__main__":
    unittest.main()
