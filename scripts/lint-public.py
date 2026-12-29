#!/usr/bin/env python3
"""Validate public files and their links. Run via scripts/lint-public.sh."""

import argparse
import hashlib
import html.parser
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlsplit

RULES = {
    "internal infrastructure": re.compile(
        r"(?i)d[s]h[/-]|/op[t]/d[s]h|/User[s]/|docker[.]m[.]daocloud[.]io|"
        r"(?<![\w.])(?:192[.]168|172[.]16)[.]\d+|"
        r"(?<![\w-])(?:loli[.]vg|13a[.]com|a[-]tyo|hors[e])(?![\w-])"
    ),
    "retired name": re.compile(r"(?i)(?<![a-z])(?:ring[l]ink|go[t]ouch|str[a]nd)(?![a-z])"),
    "project plan ID": re.compile(r"\b[A-Z][0-9]+\b|\bc[p]-[\w.-]+|\bQ-[0-9]+\b"),
    "untracked work marker": re.compile(r"\b(?:TO[D]O|FIX[M]E|XX[X]|HA[C]K)\b(?!\s*\(#\d+\):|\s*#\d+\b)"),
    "process or owner cost": re.compile(
        r"(?i)\b(?:CI (?:quota|budget|minutes)|billing multiplier|save (?:CI )?minutes|"
        r"(?:this|last) (?:patch|commit|milestone|checkpoint) (?:adds?|changed?|introduced?))\b|"
        r"^\s*(?:[-*#]+\s*)?(?:20\d\d-\d\d-\d\d\s*(?:[:—–]|$)|"
        r"(?:update|progress|investigation log)\s*:)"
    ),
    "commented code": re.compile(
        r"^\s*(?://|#)\s+(?:let\s+(?:mut\s+)?\w+\s*=|(?:pub\s+)?fn\s+\w+\([^)]*\)\s*\{|"
        r"def\s+\w+\([^)]*\):|(?:sudo\s+)?(?:docker|cargo)\s+.*(?:&&|;|\\)$)"
    ),
    "CJK text": re.compile(r"[\u2e80-\u2fff\u3040-\u30ff\u31f0-\u31ff\u3400-\u9fff\uac00-\ud7af\uf900-\ufaff\U00020000-\U000323af]"),
    "email address": re.compile(r"(?i)[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b"),
    "private document reference": re.compile(
        r"(?:^|[\s\x27\x22(\x60/])(?:PROGRES[S]|DECISION[S]|QUESTION[S]|HANDOF[F])\.md\b|"
        r"(?:^|[\s\x27\x22(\x60/])(?:plannin[g]|acceptanc[e]|report[s]|[.]scratc[h])/"
    ),
    "banned marketing phrase": re.compile(
        r"(?i)\b(?:"
        r"s[e]amles(?:s|sly|sness)|r[o]bus(?:t|tly|tness)|l[e]verag(?:e|es|ed|ing)|"
        r"e[f]fortles(?:s|sly|sness)|e[m]power(?:s|ed|ing|ment)?|d[e]lv(?:e|es|ed|ing)|"
        r"c[o]mprehensiv(?:e|ely)|c[u]tting[- ]edg[e]|s[t]ate[- ]of[- ]the[- ]art|"
        r"b[e]st[- ]in[- ]clas[s]|w[o]rld[- ]clas[s]|n[e]xt-generatio[n]|"
        r"f[u]ture[- ]proo[f]|g[a]me[- ]chang(?:er|ing)|o[n]e[- ]sto[p]|"
        r"a[l]l[- ]in[- ]on[e]|a[l]l in on[e]|s[t]reamlin(?:e|es|ed|ing)|"
        r"h[o]listic(?:ally)?|s[y]nerg(?:y|ies|istic)|e[l]evat(?:e|es|ing)|"
        r"i[n] today(?:'|\u2019)s|i[t](?:'|\u2019)s worth notin[g]|i[t] is worth notin[g]"
        r")\b"
    ),
    "banned marketing phrase (zh)": re.compile(
        r"\u65e0\u7f1d|\u8d4b\u80fd|\u4e00\u7ad9\u5f0f|\u786e\u4fdd|\u52a9\u529b|"
        r"\u6253\u9020|\u5168\u65b9\u4f4d|\u8f7b\u677e|\u5f3a\u5927|\u65e8\u5728|"
        r"\u503c\u5f97\u6ce8\u610f\u7684\u662f|\u503c\u5f97\u4e00\u63d0|"
        r"\u5373\u53ef|\u4e00\u952e|\u4f18\u96c5|\u5f00\u7bb1\u5373\u7528|\u53ea\u9700|"
        r"\u5f53\u524d\u6682|\u8282\u70b9\u8def\u7531\u89d2\u8272|\u8eab\u4efd\u63d0\u4f9b\u65b9|"
        r"\u8fdb\u884c[\u4e00-\u9fff]{2,}|\u5bf9[\u4e00-\u9fff]+\u8fdb\u884c|"
        r"\u88ab[\u4e00-\u9fff]+\u6240"
    ),
    "defensive historical-fix phrase": re.compile(
        r"(?i)(?:\bwitho[u]t\s+\x60?--state-dir\b|"
        r"\bno\s+\x60?(?:kubectl|docker)\s+exec\b|"
        r"\bwitho[u]t\s+replacing\b[^\n]*--set-string\b|"
        r"\u540c\u6837\u65e0\u9700|\u65e0\u9700\u4f20\s*\x60?--state-dir|"
        r"\u4e0d\u7528\u8fdb\u5bb9\u5668|\u4e0d\u9700\u8981\u8fdb\u5165\u5bb9\u5668|"
        r"\u8fdb\u5165\u5bb9\u5668\u6267\u884c\u547d\u4ee4|"
        r"\u4e0d\u9700\u8981\s*\x60?(?:kubectl|docker)\s+exec|"
        r"\u4e0d\u5fc5\u7528\s*\x60?--set-string)"
    ),
    "staging URL or marker": re.compile(r"(?i)\bst[a]ging[.]"),
    "retired organization": re.compile(r"(?i)s[u]zuka[a](?:[-]a)?"),
    "development version": re.compile(r"0[.]\d+[.]\d+[-]d[e]v"),
}
LICENSE_FILES = {"LICENSE-APACHE", "LICENSE-AGPL", "NOTICE"}
# Vendored upstream source and its patches are third-party text: only the rules
# that catch our own leaks apply to them.
THIRD_PARTY_PREFIXES = ("third_party/", "native/third_party/")
THIRD_PARTY_RULES = {"internal infrastructure", "retired name", "retired organization",
                     "private document reference", "staging URL or marker"}
STYLE_SKIP_EXTS = {".json", ".lock", ".toml", ".h", ".c"}
PROSE_EXTS = {".md", ".txt"}
# Exact exceptions requiring a non-empty justification string.
# Format: (path_suffix, rule, snippet, reason)
PROSE_ALLOWLIST = ()
TRIPLE_PARALLEL_EN = re.compile(
    r"(?is)\b(?:"
    r"no\s+[^,.;:\n]{2,45},\s*no\s+[^,.;:\n]{2,45}(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)no\s+[^,.;:\n]{2,45}|"
    r"never\s+[^,.;:\n]{2,45},\s*never\s+[^,.;:\n]{2,45}(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)never\s+[^,.;:\n]{2,45}|"
    r"without\s+[^,.;:\n]{2,45},\s*without\s+[^,.;:\n]{2,45}(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)without\s+[^,.;:\n]{2,45}|"
    r"not\s+[^,.;:\n]{2,45},\s*not\s+[^,.;:\n]{2,45}(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)not\s+[^,.;:\n]{2,45}|"
    r"every\s+[^,.;:\n]{2,45},\s*every\s+[^,.;:\n]{2,45}(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)every\s+[^,.;:\n]{2,45}|"
    r"zero\s+[^,.;:\n]{2,45},\s*zero\s+[^,.;:\n]{2,45}(?:,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)zero\s+[^,.;:\n]{2,45}"
    r")"
)
TRIPLE_PARALLEL_ZH = re.compile(
    r"(?:\u6ca1\u6709|\u65e0\u9700|\u4e0d\u7528|\u4e0d|\u4ece\u4e0d|\u96f6)"
    r"[^\uff0c\u3001\uff1b\u3002\n]{1,20}[\uff0c\u3001]\s*"
    r"(?:\u6ca1\u6709|\u65e0\u9700|\u4e0d\u7528|\u4e0d|\u4ece\u4e0d|\u96f6)"
    r"[^\uff0c\u3001\uff1b\u3002\n]{1,20}[\uff0c\u3001\u548c\u4e0e]\s*"
    r"(?:\u6ca1\u6709|\u65e0\u9700|\u4e0d\u7528|\u4e0d|\u4ece\u4e0d|\u96f6)"
    r"[^\uff0c\u3001\uff1b\u3002\n]{1,20}"
)
DUP_STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were", "been", "being",
    "its", "these", "those", "only", "one", "two", "not", "nor", "can", "may", "will", "must",
    "should", "would", "could", "did", "have", "has", "had", "all", "any", "each", "more", "other",
    "into", "than", "over", "under", "out", "down", "which", "who", "what", "where", "how", "there",
    "then", "when", "while", "but", "yet", "still", "also", "node", "nodes", "latchet", "server", "relay", "peer",
    "peers", "network", "connection", "port", "ports",
}
ZH_STOPCHARS = set("\u7684\u4e86\u662f\u5728\u548c\u4e0e\u628a\u5c06\u4f1a\u8fd8\u90fd\u4e5f\u5c31\u5230\u540e\u4e4b")
CONTRAST_EN = re.compile(r"(?i)^(?:however|instead|otherwise|unless|except|but|although|though|whereas|conversely)\b")
CONTRAST_ZH = re.compile(r"^(?:\u4f46|\u4e0d\u8fc7|\u76f8\u53cd)")
POLARITY_EN = re.compile(r"(?i)\b(?:not|never|without|same|different|only|before|after)\b")
# These are language/format tokens, not milestone or checkpoint names.
PLAN_LITERAL = {"X25519", "L2", "L3", "L4", "L7", "L8", "Q1", "Q3", "S1", "S2", "S3", "S4", "V4", "V6"}
CHINESE_DOCS = {"README.zh.md"}
LOCALE_PREFIXES = ("docs/zh/",)
SITE_LOCALE_PREFIXES = ("zh/",)
SITE_BILINGUAL_PAGES = {"404.html"}
LANG_SWITCHER_RE = re.compile(r'<div class="langs">.*?</div>')
SOURCE_SHA_RE = re.compile(r"<!--\s*source-sha256:\s*([0-9a-f]{64})\s*-->")
LATCHET_SUBCOMMANDS = {
    "up", "login", "status", "peers", "services", "expose", "forward", "nc", "routes", "exit-node", "set", "policy",
    "proxy", "local-proxy", "ping", "down", "logout", "uninstall", "update", "admin", "events", "doctor", "completion", "request", "audit", "cross-org",
    "version", "help", "--version", "-V", "--help", "-h",
}
LATCHET_SERVER_SUBCOMMANDS = {
    "init", "run", "restore", "admin", "help", "--version", "-V", "--help", "-h",
}
LATCHET_SERVER_ADMIN_SUBCOMMANDS = {
    "key", "node", "policy", "routes", "endpoint", "relay", "name", "suffix",
    "server-key", "audit", "cross-org", "events", "stats", "status", "backup", "help",
}
LATCHET_GLOBAL_VALUE_FLAGS = {"--state-dir", "--join"}
LATCHET_SERVER_GLOBAL_VALUE_FLAGS = {"--data"}
SECURITY_MAIL = set()
# The release signer identity and the OpenSSH key type name look like addresses
# but are the fixed words of the published signature check.
SSH_SIGNATURE_WORDS = {"release@latchet.dev", "sk-ssh-ed25519@openssh.com"}
# Exact file/token pairs for specification notation and third-party text.
EXCEPTIONS = {
    # Synthetic HTTP proxy test credentials on a reserved example domain.
    "email address": {
        ("crates/latchet-core/src/proxy/tests.rs", "pass" "@proxy.example"),
        ("crates/latchet-core/src/proxy/tests.rs", "s3cret" "@proxy.example"),
        ("native/crates/latchet-core/src/proxy/tests.rs", "pass" "@proxy.example"),
        ("native/crates/latchet-core/src/proxy/tests.rs", "s3cret" "@proxy.example"),
    },
    # The checker defines the nonpublic paths and patterns of its own rules.
    "private document reference": {("scripts/lint-public.py", "\"PROGRESS.md"),
                                   ("scripts/lint-public.py", "\"DECISIONS.md"),
                                   ("scripts/lint-public.py", "\"QUESTIONS.md"),
                                   ("scripts/lint-public.py", "\"HANDOFF.md")},
    "process or owner cost": {("scripts/lint-public.py", "billing multiplier")},
    "project plan ID": {("scripts/lint-public.py", "U00020000"),
                        # The X server's socket path in the browser opener.
                        ("crates/latchet-cli/src/sys/browser.rs", "X" "11"),
                        ("crates/latchet-cli/src/sys/browser.rs", "X" "0"),
                        ("native/crates/latchet-cli/src/sys/browser.rs", "X" "11"),
                        ("native/crates/latchet-cli/src/sys/browser.rs", "X" "0")},
    # macOS Directory Service record path in user_home_of and its test.
    "internal infrastructure": {
        ("scripts/get.sh", "/User" "s/"),
        ("scripts/test-get-sh.sh", "/User" "s/"),
    },
}


def git(*args, root):
    return subprocess.check_output(["git", "-C", str(root), *args])


def tracked(root):
    paths = {}
    for record in git("ls-files", "--stage", "-z", root=root).split(b"\0"):
        if not record:
            continue
        meta, name = record.decode().split("\t", 1)
        mode, _, stage = meta.split()
        if stage != "0":
            raise ValueError(f"unmerged path: {name}")
        paths[name] = mode
    return paths


def relative_path(path):
    parts = PurePosixPath(path).parts
    if not parts or path != "/".join(parts) or any(
        part in {"/", "..", ".", ".git"} for part in parts
    ) or "\\" in path or any(ord(char) < 32 for char in path):
        raise ValueError(f"invalid inventory path: {path!r}")
    return path


def validate_allowlist(allowlist=PROSE_ALLOWLIST):
    """Ensure every structural or phrasing exception states a non-empty reason."""
    for entry in allowlist:
        if len(entry) != 4:
            raise ValueError(f"invalid allowlist entry: {entry!r}")
        path_suffix, rule, snippet, reason = entry
        if not path_suffix or not rule or not snippet or not str(reason).strip():
            raise ValueError(f"allowlist entry requires non-empty path, rule, snippet, and reason: {entry!r}")


def prose_allowlisted(file, rule, snippet, allowlist=PROSE_ALLOWLIST):
    validate_allowlist(allowlist)
    low = snippet.lower()
    return any(
        (file == path_suffix or file.endswith("/" + path_suffix))
        and entry_rule == rule
        and entry_snippet.lower() in low
        for path_suffix, entry_rule, entry_snippet, _reason in allowlist
    )


def allowed(rule, match, file, line, allowlist=PROSE_ALLOWLIST):
    token = match[0]
    if (file, token) in EXCEPTIONS.get(rule, ()):
        return True
    if rule == "defensive historical-fix phrase":
        # Only enforce on user-facing prose docs, not lab test harness comments.
        if file.startswith("lab/") or file in LICENSE_FILES:
            return True
        return prose_allowlisted(file, rule, token, allowlist) or prose_allowlisted(file, rule, line, allowlist)
    if rule.startswith("banned marketing phrase") or rule in {
        "staging URL or marker",
        "retired organization",
        "development version",
    }:
        if file in LICENSE_FILES:
            return True
        return prose_allowlisted(file, rule, token, allowlist) or prose_allowlisted(file, rule, line, allowlist)
    if rule == "project plan ID":
        # Hashes in lock files and path data in vector graphics are not labels.
        if (file.endswith("package-lock.json") and '"integrity"' in line) or "data:image/svg+xml" in line or (
            file.endswith(".svg") and ' d="' in line
        ):
            return True
        # Compiler options and Python lint rule codes are not project labels.
        prefix = line[:match.start()]
        if ((token == "O" + "2" and prefix.endswith("-")) or
                (token == "W" + "4" and prefix.endswith("/")) or
                (token in {"E" + "402", "N" + "802"} and prefix.endswith("# noqa: "))):
            return True
        # Published RFC 6962 input bytes must not change.
        return token in PLAN_LITERAL or (file.endswith("crates/latchet-audit/tests/vectors.rs") and
                                        token in {"L" + "123456", "N" + "123", "N" + "456"})
    if rule == "CJK text":
        if file in CHINESE_DOCS or file in SITE_BILINGUAL_PAGES or file.startswith(LOCALE_PREFIXES) or file.startswith(SITE_LOCALE_PREFIXES):
            return True
        # The Terms table names each term in every language.
        if file == TERMS_FILE and line.startswith("|"):
            return True
        # Rendered site HTML pages carry the language switcher labels (zh).
        if '<div class="langs">' in line:
            stripped = LANG_SWITCHER_RE.sub("", line)
            return not RULES["CJK text"].search(stripped)
        return False
    if rule == "email address":
        return token.lower() in SECURITY_MAIL or token.lower() in SSH_SIGNATURE_WORDS
    return False


def _prose_paragraphs(text):
    out, buf = [], []
    fence = ""
    for raw in text.splitlines():
        s = raw.strip()
        marker = FENCE.match(raw)
        if marker:
            mark = marker[1]
            if not fence:
                fence = mark
            elif mark[0] == fence[0] and len(mark) >= len(fence) and not raw[marker.end():].strip():
                fence = ""
            if buf:
                out.append(" ".join(buf))
                buf = []
            continue
        if fence:
            continue
        if not s or s.startswith(("#", "|", "---", "===")) or re.match(r"^(?:[-*]|\d+[a-z]?\.)\s+", s):
            if buf:
                out.append(" ".join(buf))
                buf = []
            if re.match(r"^(?:[-*]|\d+[a-z]?\.)\s+", s):
                buf.append(re.sub(r"^(?:[-*]|\d+[a-z]?\.)\s+", "", s))
            continue
        buf.append(s)
    if buf:
        out.append(" ".join(buf))
    return out


def _en_content_tokens(sentence):
    raw = re.findall(r"[A-Za-z]{3,}", sentence)
    tokens = set()
    for word in raw:
        low = word.lower()
        if low in DUP_STOPWORDS:
            continue
        stem = re.sub(r"(?:ily|ing|ied|ed|ly|es|s)$", "", low) if len(low) > 4 else low
        if len(stem) >= 3 and stem not in DUP_STOPWORDS:
            tokens.add(stem)
    return tokens


def _zh_features(sentence):
    chars = "".join(re.findall(r"[\u4e00-\u9fff]+", sentence))
    if len(chars) < 6:
        return set(), set()
    bigrams = {chars[i:i + 2] for i in range(len(chars) - 1)}
    unigrams = {c for c in chars if c not in ZH_STOPCHARS}
    return bigrams, unigrams


def _duplicate_sentences_in_paragraph(para):
    clean = re.sub(r"\x60[^\x60]+\x60", " ", para)
    clean = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", clean)
    # Use char class ordering that avoids matching project plan ID regex literals.
    en_sents = [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[0-9A-Z])", clean) if len(s.strip()) > 30]
    for i in range(len(en_sents)):
        w1 = _en_content_tokens(en_sents[i])
        n1 = set(re.findall(r"\b\d+\b", en_sents[i]))
        p1 = {w.lower() for w in POLARITY_EN.findall(en_sents[i])}
        if len(w1) < 5:
            continue
        for j in range(i + 1, len(en_sents)):
            if CONTRAST_EN.match(en_sents[j]):
                continue
            if set(re.findall(r"\b\d+\b", en_sents[j])) != n1:
                continue
            p2 = {w.lower() for w in POLARITY_EN.findall(en_sents[j])}
            if p1 != p2:
                continue
            w2 = _en_content_tokens(en_sents[j])
            if len(w2) < 5:
                continue
            inter = w1 & w2
            if len(inter) >= 5 and (len(inter) / len(w1 | w2)) >= 0.52:
                yield en_sents[j]
                break
    zh_sents = [s.strip() for s in re.split(r"[\u3002\uff01\uff1f]+", clean) if len(s.strip()) >= 8]
    for i in range(len(zh_sents)):
        b1, u1 = _zh_features(zh_sents[i])
        a1 = set(re.findall(r"[0-9A-Za-z_.-]+", zh_sents[i]))
        if len(b1) < 5 or len(u1) < 6:
            continue
        for j in range(i + 1, len(zh_sents)):
            if CONTRAST_ZH.match(zh_sents[j]):
                continue
            if set(re.findall(r"[0-9A-Za-z_.-]+", zh_sents[j])) != a1:
                continue
            b2, u2 = _zh_features(zh_sents[j])
            if len(b2) < 5 or len(u2) < 6:
                continue
            inter_b = b1 & b2
            jacc_b = len(inter_b) / len(b1 | b2)
            jacc_u = len(u1 & u2) / len(u1 | u2)
            if (len(inter_b) >= 5 and jacc_b >= 0.45) or (len(inter_b) >= 4 and jacc_u >= 0.65):
                yield zh_sents[j]
                break


def style_errors(name, text, allowlist=PROSE_ALLOWLIST):
    if name in LICENSE_FILES or PurePosixPath(name).suffix.lower() in STYLE_SKIP_EXTS:
        return
    ext = PurePosixPath(name).suffix.lower()
    if ext == ".html":
        return
    normalized = re.sub(r"\n(?:\s*(?:///?|#!|#|\*)\s*|\s+)", " ", text)
    seen = set()
    for pattern in (TRIPLE_PARALLEL_EN, TRIPLE_PARALLEL_ZH):
        for match in pattern.finditer(normalized):
            snippet = " ".join(match[0].split())
            if snippet in seen:
                continue
            seen.add(snippet)
            if not prose_allowlisted(name, "triple parallelism", snippet, allowlist):
                yield f"{name}: triple parallelism: {snippet[:80]}"
    if ext in PROSE_EXTS:
        for para in _prose_paragraphs(text):
            for dup in _duplicate_sentences_in_paragraph(para):
                if not prose_allowlisted(name, "duplicate claim in paragraph", dup, allowlist):
                    yield f"{name}: duplicate claim in paragraph: {dup[:80]}"


WORKFLOW_PATH_RE = re.compile(r"^(?:\.github/workflows/[^/]+|scripts/mirrors/[^/]+/ci)\.ya?ml$")
USES_LINE_RE = re.compile(r"^(\s*)(?:-\s*)?uses:\s*([^\s#]+)(?:\s*(#.*))?$")
PINNED_ACTION_RE = re.compile(r"^[^/\s]+/[^@\s]+@[0-9a-f]{40}$")
ACTION_VERSION_COMMENT_RE = re.compile(r"^#\s*v?\d+(?:\.\d+)*\b")


def workflow_pin_errors(name, text):
    """Require exported workflow Actions to pin a 40-char commit SHA and version."""
    if not WORKFLOW_PATH_RE.match(name):
        return
    block_indent = None
    for lineno, line in enumerate(text.splitlines(), 1):
        if block_indent is not None:
            if line.strip() and (len(line) - len(line.lstrip(" "))) > block_indent:
                continue
            block_indent = None
        match = USES_LINE_RE.match(line)
        if match:
            target = match[2].strip("\"'")
            comment = (match[3] or "").strip()
            if not target.startswith(("./", "../", "docker://")):
                if not PINNED_ACTION_RE.match(target):
                    yield f"{name}:{lineno}: workflow action must pin a 40-char commit SHA ({target})"
                elif not ACTION_VERSION_COMMENT_RE.match(comment):
                    yield f"{name}:{lineno}: pinned action requires trailing # vX.Y.Z version comment ({target})"
        if re.match(r"^\s*[^#].*:\s*[|>][+-]?\d*\s*(?:#.*)?$", line):
            block_indent = len(line) - len(line.lstrip(" "))


def _parse_cli_invocations(line):
    """Yield (tool, subcommand, admin_subcommand) tuples from command position."""
    for segment in re.split(r"(?:&&|\|\||;|\|)", line):
        segment = segment.strip()
        if not segment or segment.startswith("#"):
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        if not tokens:
            continue
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok in {"sudo", "env", "&", "wait_for"} or (
                re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok) and not tok.startswith("-")
            ):
                idx += 1
                continue
            if tok == "sh" and idx + 2 < len(tokens) and tokens[idx + 1] == "-c":
                yield from _parse_cli_invocations(tokens[idx + 2])
                break
            # Strip shell command-substitution prefix like `LATCHET_JOIN="$("$BIN/latchet-server"`.
            clean_tok = tok.lstrip("$(\"'")
            base = clean_tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if base in {"latchet", "latchet.exe", "latchet-server", "latchet-server.exe"}:
                tool = "latchet-server" if "server" in base else "latchet"
                val_flags = LATCHET_SERVER_GLOBAL_VALUE_FLAGS if tool == "latchet-server" else LATCHET_GLOBAL_VALUE_FLAGS
                j = idx + 1
                while j < len(tokens):
                    t = tokens[j]
                    if t in val_flags:
                        j += 2
                        continue
                    if any(t.startswith(f + "=") for f in val_flags) or t == "--json":
                        j += 1
                        continue
                    if t.startswith("-") and t not in {"--version", "-V", "--help", "-h"}:
                        j += 1
                        continue
                    sub = t
                    admin_sub = None
                    if tool == "latchet-server" and sub == "admin" and j + 1 < len(tokens):
                        cand = tokens[j + 1]
                        if not cand.startswith("-"):
                            admin_sub = cand
                    yield tool, sub, admin_sub
                    break
            # Only inspect command position; do not treat arguments to kubectl/helm/docker/rm as latchet commands.
            break


def cli_command_errors(name, text):
    """Ensure latchet and latchet-server commands in translated docs exist."""
    if not name.startswith(LOCALE_PREFIXES) or not name.endswith(".md"):
        return
    fence = ""
    fence_lang = ""
    code_lines = []
    for lineno, line in enumerate(text.splitlines(), 1):
        marker = FENCE.match(line)
        if marker:
            mark = marker[1]
            if not fence:
                fence = mark
                fence_lang = line[marker.end():].strip().lower()
            elif mark[0] == fence[0] and len(mark) >= len(fence) and not line[marker.end():].strip():
                fence = ""
                fence_lang = ""
            continue
        if fence:
            if fence_lang in {"", "sh", "bash", "shell", "zsh", "powershell", "ps1"}:
                code_lines.append((lineno, line))
        else:
            for m in re.finditer(r"`([^`]+)`", line):
                snippet = m.group(1).strip()
                if snippet.startswith(("latchet ", "latchet-server ", "sudo latchet ")):
                    code_lines.append((lineno, snippet))
    for lineno, cmd in code_lines:
        for tool, sub, admin_sub in _parse_cli_invocations(cmd):
            if tool == "latchet" and sub not in LATCHET_SUBCOMMANDS:
                yield f"{name}:{lineno}: unknown latchet subcommand '{sub}'"
            elif tool == "latchet-server":
                if sub not in LATCHET_SERVER_SUBCOMMANDS:
                    yield f"{name}:{lineno}: unknown latchet-server subcommand '{sub}'"
                elif admin_sub and admin_sub not in LATCHET_SERVER_ADMIN_SUBCOMMANDS:
                    yield f"{name}:{lineno}: unknown latchet-server admin subcommand '{admin_sub}'"


def translation_freshness_errors(root, files):
    """Require docs/zh/ pages to carry a current source-sha256 header."""
    for name in sorted(files):
        if not name.startswith(LOCALE_PREFIXES) or not name.endswith(".md"):
            continue
        rel = name.split("/", 2)[2]
        en_rel = "docs/" + rel
        if rel == "llms.md" or (rel == "index.md" and not (root / en_rel).is_file()):
            en_rel = "docs/llms.txt"
        en_path = root / en_rel
        if not en_path.is_file():
            yield f"{name}: translation has no English source ({en_rel})"
            continue
        expected = hashlib.sha256(en_path.read_bytes()).hexdigest()
        text = (root / name).read_text(encoding="utf-8")
        match = SOURCE_SHA_RE.search(text[:512])
        if not match:
            yield f"{name}: missing source-sha256 header for {en_rel}"
        elif match.group(1) != expected:
            yield f"{name}: translation is behind English source ({en_rel})"


TERMS_FILE = "NAMING.md"


def banned_terms(root):
    """Words the Terms table in NAMING.md forbids in user-facing text."""
    path = root / TERMS_FILE
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8")
    start = text.find("\n## Terms")
    if start < 0:
        raise ValueError(f"{TERMS_FILE}: the Terms section is missing")
    terms = []
    for line in text[start:].splitlines():
        if line.startswith("## ") and not line.startswith("## Terms"):
            break
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 5 and line.startswith("|") and not set(cells[4]) <= set("-"):
            terms += re.findall(r"`([^`]+)`", cells[4])
    if not terms:
        raise ValueError(f"{TERMS_FILE}: the Terms table lists no forbidden words")
    return terms


# Prose people read: the docs (the protocol spec keeps its technical terms),
# the agent kit and the READMEs. Code and its comments are not checked.
TERM_SCOPES = ("docs/", "agent-kit/", "README")


AGENT_ONLY_REFERENCE_DOCS = {
    "docs/reference/guardrails.md",
    "docs/reference/workflow.md",
}
AGENT_DIRECTIVE_RE = re.compile(
    r"(?i)(?:"
    r"\bthe human\b|"
    r"\bprompt injection\b|"
    r"scripts/profile\b|"
    r"scripts/detect-project\b|"
    r"\bWhat an agent must not do\b|"
    r"\bWhat the human does\b"
    r")"
)


def agent_directive_errors(name, text):
    """Reject leaked AI-agent directives in human-facing docs/reference pages."""
    if not (name.startswith("docs/reference/") and name.endswith(".md")):
        return
    if name in AGENT_ONLY_REFERENCE_DOCS:
        return
    for n, line in enumerate(text.splitlines(), 1):
        match = AGENT_DIRECTIVE_RE.search(line)
        if match:
            yield f"{name}:{n}: leaked agent directive {match.group(0)!r}"


def term_errors(name, text, terms):
    if name == TERMS_FILE or not name.startswith(TERM_SCOPES) or name.startswith(("docs/spec/", "docs/llms-full-spec")):
        return
    for n, line in enumerate(text.splitlines(), 1):
        for term in terms:
            if term in line:
                yield f"{name}:{n}: forbidden term {term!r} (see the Terms table in {TERMS_FILE})"


def content_errors(root, files, allowlist=PROSE_ALLOWLIST):
    validate_allowlist(allowlist)
    terms = banned_terms(root)
    for name in sorted(files):
        data = (root / name).read_bytes()
        try:
            text = data.decode("utf-8")
            if "\0" in text:
                raise UnicodeError("NUL")
        except UnicodeError:
            yield f"{name}: public input must be UTF-8 text"
            continue
        third_party = name.startswith(THIRD_PARTY_PREFIXES)
        for n, line in enumerate([name, *text.splitlines()]):
            for rule, pattern in RULES.items():
                if third_party and rule not in THIRD_PARTY_RULES:
                    continue
                if any(not allowed(rule, match, name, line, allowlist) for match in pattern.finditer(line)):
                    yield f"{name}:{n}: {rule}" if n else f"{name}: {rule} in path"
        if third_party:
            continue
        yield from workflow_pin_errors(name, text)
        yield from style_errors(name, text, allowlist)
        yield from cli_command_errors(name, text)
        yield from term_errors(name, text, terms)
        yield from agent_directive_errors(name, text)
    yield from translation_freshness_errors(root, files)


class _PageText(html.parser.HTMLParser):
    """The text a reader sees on a built page: no scripts, styles, icons or language menu."""

    SKIP = {"script", "style", "svg", "noscript", "template", "starlight-lang-select", "starlight-theme-select", "head"}
    BREAK = {"p", "li", "ul", "ol", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "div", "section", "pre", "blockquote", "table", "details", "summary", "nav", "aside", "main", "header", "footer", "br"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.depth += 1
        elif tag in self.BREAK:
            self.out.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self.depth = max(0, self.depth - 1)
        elif tag in self.BREAK:
            self.out.append("\n")

    def handle_data(self, data):
        if not self.depth:
            self.out.append(data)


def site_errors(root):
    """The generated documentation site gets the same content rules as its sources.

    Page sources, llms.txt and the JSON files are checked as they are; pages are
    checked as the text a reader sees, since scripts and markup are not prose.
    """
    site = root / "target" / "site"
    if not site.is_dir():
        return []
    errors = []
    with tempfile.TemporaryDirectory() as tmp:
        names = []
        for path in sorted(site.rglob("*")):
            rel = path.relative_to(site).as_posix()
            if not path.is_file() or rel.startswith(("_astro/", "pagefind/")) or path.suffix in (".xml", ".svg", ".woff2", ".ico"):
                continue
            if path.suffix in (".md", ".txt", ".json"):
                data = path.read_text(encoding="utf-8")
            else:
                parser = _PageText()
                parser.feed(path.read_text(encoding="utf-8"))
                data = "".join(parser.out)
            target = Path(tmp) / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(data, encoding="utf-8")
            names.append(rel)
        errors = [f"target/site/{error}" for error in content_errors(Path(tmp), names)]
    return errors


FENCE = re.compile(r"^\s{0,3}(\x60{3,}|~{3,})")
INLINE_LINK = re.compile(r"!?\[[^\]\n]*\]\(\s*(?:<([^<>\n]+)>|((?:[^\s()]+|\([^()]*\))*))(?:\s+[^)\n]*)?\)")
REFERENCE = re.compile(r"^\s{0,3}\[[^\]\n]+\]:\s*(?:<([^<>\n]+)>|(\S+))")
HTML_LINK = re.compile(r"\b(?:href|src)=[\x22\x27]([^\x22\x27]+)[\x22\x27]", re.I)
HTML_ANCHOR = re.compile(r"<(?:a\s+(?:name|id)|\w+\s+id)=[\x22\x27]([^\x22\x27]+)[\x22\x27]", re.I)
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)(?:\s+#+)?\s*$")


def markdown_lines(text):
    fence = ""
    for n, line in enumerate(re.sub(r"<!--.*?-->", lambda m: "\n" * m[0].count("\n"), text, flags=re.S).splitlines(), 1):
        marker = FENCE.match(line)
        if marker:
            mark = marker[1]
            if not fence:
                fence = mark
            elif mark[0] == fence[0] and len(mark) >= len(fence) and not line[marker.end():].strip():
                fence = ""
            continue
        if not fence:
            yield n, line


def anchors(text):
    result = set()
    previous = ""
    for _, line in markdown_lines(text):
        result.update(HTML_ANCHOR.findall(line))
        heading = HEADING.match(line)
        label = heading[1] if heading else previous if re.fullmatch(r"\s*(?:=+|-+)\s*", line) else ""
        previous = line.strip() if not heading else ""
        if not label:
            continue
        label = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", label)
        slug = re.sub(r"[^\w\s-]", "", label.lower()).replace(" ", "-")
        candidate, n = slug, 1
        while candidate in result:
            candidate = f"{slug}-{n}"
            n += 1
        result.add(candidate)
    return result


def link_errors(root, files, generated=("Makefile",)):
    files = {**{name: None for name in generated}, **files}
    directories = {p.as_posix() for name in files for p in PurePosixPath(name).parents}
    pages = {name: (root / source).read_text(encoding="utf-8") for name, source in files.items()
             if source and (name.lower().endswith(".md") or
                            name == "docs/llms.txt" or name.startswith("docs/llms-full"))}
    anchor_map = {name: anchors(text) for name, text in pages.items()}
    for name, text in pages.items():
        for n, line in markdown_lines(text):
            line = re.sub(r"(\x60+).*?\1", "", line)
            urls = [a or b for a, b in INLINE_LINK.findall(line) + REFERENCE.findall(line)] + HTML_LINK.findall(line)
            for url in urls:
                if not url or url.startswith(("//", "<DOCS_URL>/")):
                    continue
                try:
                    parsed = urlsplit(url)
                except ValueError:
                    yield f"{name}:{n}: invalid link {url}"
                    continue
                if parsed.scheme:
                    continue
                path = unquote(parsed.path)
                target = name
                if path:
                    target = posixpath.normpath(path.lstrip("/") if path.startswith("/") else
                                                str(PurePosixPath(name).parent / path))
                if target not in files and target not in directories:
                    # Translated docs/zh/* pages fall back to docs/* for untranslated targets.
                    fallback = None
                    if name.startswith(LOCALE_PREFIXES) and target.startswith(LOCALE_PREFIXES):
                        fallback = "docs/" + target.split("/", 2)[2]
                    if fallback and (fallback in files or fallback in directories):
                        target = fallback
                    else:
                        yield f"{name}:{n}: missing link target {url}"
                        continue
                if parsed.fragment and target in anchor_map and unquote(parsed.fragment) not in anchor_map[target]:
                    yield f"{name}:{n}: missing heading {url}"


# Prebuilt Go libraries are the only binary files a repository may track (in the
# commit a release tag of latchet-go points at). They are checked against
# lib/SHA256SUMS instead of being read as text.
PREBUILT = re.compile(r"lib/[a-z0-9]+_[a-z0-9]+/liblatchet_ffi\.a")


def prebuilt_errors(root, names):
    listed = {}
    sums = root / "lib" / "SHA256SUMS"
    if "lib/SHA256SUMS" in names and sums.is_file():
        for line in sums.read_text().splitlines():
            digest, _, name = line.partition("  ")
            listed[name] = digest
    for name in sorted(names):
        if not PREBUILT.fullmatch(name):
            continue
        if name not in listed:
            yield f"{name}: not listed in lib/SHA256SUMS"
        elif hashlib.sha256((root / name).read_bytes()).hexdigest() != listed[name]:
            yield f"{name}: does not match lib/SHA256SUMS"
    for name in sorted(set(listed) - set(names)):
        yield f"lib/SHA256SUMS: {name} is listed but not tracked"
    if listed and "lib/SOURCE" not in names:
        yield "lib/SOURCE: missing next to lib/SHA256SUMS"


API_PARITY_DOC = "docs/api-parity.md"
API_PARITY_COLUMNS = {
    "Rust": "agent-kit/skills/latchet/reference/api-rust.md",
    "Python": "agent-kit/skills/latchet/reference/api-python.md",
    "Node.js": "agent-kit/skills/latchet/reference/api-node.md",
    "Go": "agent-kit/skills/latchet/reference/api-go.md",
    "Kotlin": "agent-kit/skills/latchet/reference/api-kotlin.md",
    "Swift": "agent-kit/skills/latchet/reference/api-swift.md",
}


def _parity_identifiers(cell):
    stripped = cell.strip()
    if not stripped or stripped.lower().startswith("not available"):
        return []
    result = []
    for raw in re.findall(r"\x60([^\x60]+)\x60", stripped):
        parts = raw.split("...") if "..." in raw else [raw]
        for part in parts:
            ident = re.sub(r"\([^)]*\)$", "", part.strip())
            ident = ident.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", ident):
                result.append((raw, ident))
    return result


def api_parity_errors(root):
    parity_path = root / API_PARITY_DOC
    if not parity_path.is_file():
        return
    in_names = False
    col_idx = {}
    rows = []
    for line_no, line in markdown_lines(parity_path.read_text(encoding="utf-8")):
        heading = HEADING.match(line)
        if heading:
            level = len(line.lstrip()) - len(line.lstrip().lstrip("#"))
            if not in_names and level == 2 and heading[1].strip() == "Names":
                in_names = True
                continue
            if in_names and level <= 2:
                break
        if not in_names:
            continue
        stripped = line.strip()
        if not stripped.startswith("|"):
            if col_idx:
                break
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not col_idx:
            col_idx = {name: i for i, name in enumerate(cells) if name in API_PARITY_COLUMNS}
            continue
        if all(set(cell) <= {"-", ":", " "} for cell in cells):
            continue
        rows.append((line_no, cells))

    ref_texts = {}
    for lang in col_idx:
        ref_rel = API_PARITY_COLUMNS[lang]
        ref_path = root / ref_rel
        if not ref_path.is_file():
            yield f"{ref_rel}: missing SDK reference file listed in {API_PARITY_DOC}"
        else:
            ref_texts[ref_rel] = ref_path.read_text(encoding="utf-8")

    for line_no, cells in rows:
        for lang, idx in col_idx.items():
            ref_rel = API_PARITY_COLUMNS[lang]
            if ref_rel not in ref_texts or idx >= len(cells):
                continue
            text = ref_texts[ref_rel]
            for raw, ident in _parity_identifiers(cells[idx]):
                if not re.search(rf"\b{re.escape(ident)}\b", text):
                    yield f"{ref_rel}: missing {lang} API symbol `{raw}` listed in {API_PARITY_DOC}:{line_no}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--static", action="store_true", help="used by the shell wrapper to skip external tools")
    parser.parse_args()
    root = Path.cwd()
    try:
        public = tracked(root)
        text = {name: mode for name, mode in public.items() if not PREBUILT.fullmatch(name)}
        errors = list(content_errors(root, text)) + site_errors(root)
        errors += list(prebuilt_errors(root, set(public)))
        errors += list(link_errors(root, {name: name for name in public}, generated=()))
        errors += list(api_parity_errors(root))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(error, file=sys.stderr)
        return 1
    for error in sorted(set(errors)):
        print(error, file=sys.stderr)
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
