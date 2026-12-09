#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check that the built site still answers every URL the previous site answered.

Usage:
  scripts/check-site-urls.py [--dist DIR] [--cloud] [--list FILE]   check a build
  scripts/check-site-urls.py --list-from DIR                        print the URL list of a built site
  scripts/check-site-urls.py --serve PORT [--dist DIR]              serve a build for a browser

The list (site/legacy-urls.txt) holds one URL path and its content type per
line. The build is served by a small server that follows the web server's
rules: a file without an extension is text/html, .md and .txt are text/plain,
a path ending in a slash serves its index.html, and /zh (no slash)
serve their home pages with status 200 and no redirect. Paths under /cloud/,
/zh/cloud/ are only required with --cloud.
"""

from __future__ import annotations

import functools
import http.client
import http.server
import os
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLOUD_PREFIXES = ("cloud/", "zh/cloud/")
HOME_ALIASES = {"/zh": "zh/index.html"}


def content_type(name):
    base = os.path.basename(name)
    if "." not in base:
        return "text/html"
    if base.endswith((".md", ".txt")):
        return "text/plain"
    if base.endswith(".json"):
        return "application/json"
    if base.endswith(".html"):
        return "text/html"
    if base.endswith(".xml"):
        return "application/xml"
    if base.endswith(".js"):
        return "text/javascript"
    if base.endswith(".css"):
        return "text/css"
    if base.endswith(".svg"):
        return "image/svg+xml"
    if base.endswith(".woff2"):
        return "font/woff2"
    return "application/octet-stream"


class Handler(http.server.BaseHTTPRequestHandler):
    def __init__(self, *args, directory, **kwargs):
        self.directory = directory
        super().__init__(*args, **kwargs)

    def resolve(self, path):
        path = path.split("?", 1)[0].split("#", 1)[0]
        if path in HOME_ALIASES:
            return HOME_ALIASES[path]
        rel = path.lstrip("/")
        if rel == "" or path.endswith("/"):
            rel += "index.html"
        return rel

    def respond(self, send_body):
        rel = self.resolve(self.path)
        full = os.path.normpath(os.path.join(self.directory, rel))
        if not full.startswith(self.directory) or not os.path.isfile(full):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        with open(full, "rb") as handle:
            data = handle.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type(rel) + "; charset=utf-8" if content_type(rel).startswith("text/") else content_type(rel))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if send_body:
            self.wfile.write(data)

    def do_GET(self):
        self.respond(True)

    def do_HEAD(self):
        self.respond(False)

    def log_message(self, *args):
        pass


def make_server(dist, port=0):
    handler = functools.partial(Handler, directory=os.path.abspath(dist))
    return http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)


def list_from(directory):
    """URL path and content type of every file below a built site."""
    lines = set()
    for base, _dirs, names in os.walk(directory):
        for name in names:
            rel = os.path.relpath(os.path.join(base, name), directory).replace(os.sep, "/")
            if rel.endswith("index.html"):
                url = "/" + rel[: -len("index.html")]
                lines.add(url + "\t" + content_type(rel))
                if url in ("/zh/",):
                    lines.add(url.rstrip("/") + "\t" + content_type(rel))
            else:
                lines.add("/" + rel + "\t" + content_type(rel))
    return sorted(lines)


def check(dist, list_file, with_cloud):
    server = make_server(dist)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    checked = 0
    problems = []
    with open(list_file, encoding="utf-8") as handle:
        entries = [line.rstrip("\n").split("\t") for line in handle if line.strip()]
    for url, expected in entries:
        if not with_cloud and url.lstrip("/").startswith(CLOUD_PREFIXES):
            continue
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", url)
        response = connection.getresponse()
        response.read()
        actual = (response.getheader("Content-Type") or "").split(";")[0].strip()
        checked += 1
        if response.status != 200:
            problems.append(url + ": status " + str(response.status))
        elif actual != expected:
            problems.append(url + ": content type " + actual + ", expected " + expected)
        connection.close()
    server.shutdown()
    return checked, problems


def main(argv):
    dist = os.path.join(ROOT, "target", "site")
    list_file = os.path.join(ROOT, "site", "legacy-urls.txt")
    with_cloud = False
    args = argv[1:]
    while args:
        arg = args.pop(0)
        if arg in ("-h", "--help"):
            print(__doc__.strip())
            return 0
        if arg == "--dist" and args:
            dist = os.path.abspath(args.pop(0))
        elif arg == "--list" and args:
            list_file = os.path.abspath(args.pop(0))
        elif arg == "--cloud":
            with_cloud = True
        elif arg == "--list-from" and args:
            print("\n".join(list_from(os.path.abspath(args.pop(0)))))
            return 0
        elif arg == "--serve" and args:
            port = int(args.pop(0))
            print("serving " + dist + " on http://127.0.0.1:" + str(port))
            make_server(dist, port).serve_forever()
            return 0
        else:
            print("unknown argument: " + arg, file=sys.stderr)
            return 2
    checked, problems = check(dist, list_file, with_cloud)
    print("check-site-urls: %d URLs checked%s" % (checked, " (with cloud pages)" if with_cloud else ""))
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
