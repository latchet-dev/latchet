#!/usr/bin/env python3
"""Upload finalized Latchet downloads or docs to S3-compatible object storage.

Usage:
  python3 scripts/publish-r2.py --installer-dir DIR --version VERSION [--sdk-dir DIR]
      [--bucket BUCKET] [--endpoint URL] [--dry-run]
  python3 scripts/publish-r2.py --docs-dir DIR [--bucket BUCKET] [--endpoint URL] [--dry-run]
  python3 scripts/publish-r2.py --android-apk FILE [--dry-run]
  python3 scripts/publish-r2.py --self-test

Upload ordering and cache policy for download buckets:
  1. Versioned paths (`<version>/*` and `sdk/<version>/*`) are uploaded first
     with `Cache-Control: public, max-age=31536000, immutable` and conditional
     `If-None-Match: *` PUTs (plus a fast-path HEAD check). If a versioned
     object already exists (or a concurrent upload returns HTTP 412) with a
     different SHA-256 digest, the upload aborts without touching root
     entrypoints.
  2. Unversioned archive and provenance files (`latchet-*`, `provenance.json`,
     `VERSION`) are uploaded second with `Cache-Control: public, max-age=60`.
  3. Unversioned entrypoints (`SHA256SUMS`, `SHA256SUMS.sig`, `k8s.yaml`,
     `get.sh`, `get.ps1`, `latest`) are switched last with
     `Cache-Control: public, max-age=60`. Versioned paths are immutable and
     complete before root flips; unversioned root paths have a brief switchover
     window between phases 2 and 3 during which installers fail closed on
     checksum mismatch and succeed on retry.

Credentials are read strictly from environment variables (`R2_ACCESS_KEY_ID`,
`R2_SECRET_ACCESS_KEY`) and are never printed or accepted on the command line.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import http.client
import http.server
import json
import mimetypes
import os
import pathlib
import re
import socketserver
import sys
import tempfile
import threading
import urllib.parse

REQUIRED_ARCHIVES = (
    "latchet-linux-amd64.tar.gz",
    "latchet-linux-arm64.tar.gz",
    "latchet-linux-riscv64.tar.gz",
    "latchet-linux-amd64-musl.tar.gz",
    "latchet-linux-arm64-musl.tar.gz",
    "latchet-darwin-amd64.tar.gz",
    "latchet-darwin-arm64.tar.gz",
    "latchet-windows-amd64.zip",
    "latchet-windows-arm64.zip",
    "latchet-gateway-linux-amd64.tar.gz",
    "latchet-gateway-linux-arm64.tar.gz",
    "latchet-skill.tar.gz",
)

IMMUTABLE_CACHE = "public, max-age=31536000, immutable"
SHORT_CACHE = "public, max-age=60"


# `latchet update` runs the one under /<version>/ after checking its checksum.
INSTALLERS = ("get.sh", "get.ps1")


def release_files(version: str) -> tuple[str, ...]:
    """Everything SHA256SUMS lists for one release."""
    return (*REQUIRED_ARCHIVES, f"latchet-{version}.cdx.json", *INSTALLERS)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: pathlib.Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def content_type_for(key: str) -> str:
    name = pathlib.PurePosixPath(key).name
    if name in {"get.sh", "get.ps1", "SHA256SUMS", "SHA256SUMS.sig", "VERSION", "latest"}:
        return "text/plain; charset=utf-8"
    if name.endswith(".yaml") or name.endswith(".yml"):
        return "application/yaml; charset=utf-8"
    if name.endswith(".json"):
        return "application/json; charset=utf-8"
    if name.endswith(".tar.gz") or name.endswith(".tgz"):
        return "application/gzip"
    if name.endswith(".zip") or name.endswith(".whl") or name.endswith(".aar"):
        return "application/zip"
    if name.endswith(".apk"):
        return "application/vnd.android.package-archive"
    if name.endswith(".txt") or name.endswith(".md"):
        return "text/plain; charset=utf-8"
    guessed, _ = mimetypes.guess_type(name)
    return guessed or "application/octet-stream"


def aws_sign_v4(
    method: str,
    host: str,
    canonical_uri: str,
    payload_hash: str,
    access_key: str,
    secret_key: str,
    region: str,
    extra_headers: dict[str, str],
) -> dict[str, str]:
    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    headers = {k.lower(): v.strip() for k, v in extra_headers.items()}
    headers["host"] = host
    headers["x-amz-content-sha256"] = payload_hash
    headers["x-amz-date"] = amz_date

    signed_keys = sorted(headers.keys())
    canonical_headers = "".join(f"{k}:{headers[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_request = "\n".join(
        [method, canonical_uri, "", canonical_headers, signed_headers, payload_hash]
    )

    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    def sign(key_bytes: bytes, msg: str) -> bytes:
        return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = sign(k_date, region)
    k_service = sign(k_region, "s3")
    k_signing = sign(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    out = dict(extra_headers)
    out["Host"] = host
    out["x-amz-content-sha256"] = payload_hash
    out["x-amz-date"] = amz_date
    out["Authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


class S3Client:
    """Minimal S3-compatible client over stdlib http.client with AWS SigV4."""

    def __init__(
        self,
        endpoint: str,
        bucket: str,
        access_key: str,
        secret_key: str,
        region: str = "auto",
        timeout: int = 60,
    ):
        parsed = urllib.parse.urlparse(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"invalid object-storage endpoint URL: {endpoint!r}")
        self.scheme = parsed.scheme
        self.host = parsed.hostname or ""
        self.port = parsed.port
        self.host_header = parsed.netloc
        self.base_path = parsed.path.rstrip("/")
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key
        self.region = region
        self.timeout = timeout

    def _connect(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def _uri(self, key: str) -> str:
        quoted = urllib.parse.quote(key.lstrip("/"), safe="/-_.~")
        return f"{self.base_path}/{self.bucket}/{quoted}"

    def head(self, key: str) -> tuple[int, dict[str, str]]:
        uri = self._uri(key)
        empty_hash = sha256_bytes(b"")
        headers = aws_sign_v4(
            "HEAD",
            self.host_header,
            uri,
            empty_hash,
            self.access_key,
            self.secret_key,
            self.region,
            {},
        )
        conn = self._connect()
        try:
            conn.request("HEAD", uri, headers=headers)
            resp = conn.getresponse()
            resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}
        finally:
            conn.close()

    def put(
        self,
        key: str,
        data: bytes,
        content_type: str,
        cache_control: str,
        sha256_hex: str,
        if_none_match: bool = False,
    ) -> int:
        uri = self._uri(key)
        extra = {
            "Content-Type": content_type,
            "Cache-Control": cache_control,
            "Content-Length": str(len(data)),
            "x-amz-meta-sha256": sha256_hex,
        }
        if if_none_match:
            extra["If-None-Match"] = "*"
        headers = aws_sign_v4(
            "PUT",
            self.host_header,
            uri,
            sha256_hex,
            self.access_key,
            self.secret_key,
            self.region,
            extra,
        )
        conn = self._connect()
        try:
            conn.request("PUT", uri, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status == 412 and if_none_match:
                return 412
            if resp.status not in (200, 201, 204):
                snippet = body.decode("utf-8", errors="replace")[:300]
                raise RuntimeError(f"PUT {key} failed with HTTP {resp.status}: {snippet}")
            return resp.status
        finally:
            conn.close()


def validate_installer_dir(installer_dir: pathlib.Path, version: str) -> None:
    missing = []
    for name in release_files(version):
        p = installer_dir / name
        if not p.is_file() or p.stat().st_size == 0:
            missing.append(name)
    if missing:
        raise SystemExit(
            f"publish-r2: refusing to publish incomplete installer set; missing: {', '.join(missing)}"
        )
    for req in ("SHA256SUMS", "SHA256SUMS.sig", "k8s.yaml"):
        p = installer_dir / req
        if not p.is_file() or p.stat().st_size == 0:
            raise SystemExit(f"publish-r2: missing required finalized file {p}")
    sums_lines = [
        line.strip()
        for line in (installer_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    listed = {line.split()[-1] for line in sums_lines}
    if listed != set(release_files(version)):
        raise SystemExit(
            f"publish-r2: SHA256SUMS entries {sorted(listed)} do not match the required files"
        )
    ver_dir = installer_dir / version
    if not ver_dir.is_dir():
        raise SystemExit(
            f"publish-r2: missing versioned directory {ver_dir}; finalize with INSTALLER_VERSIONED=1"
        )
    for name in (*release_files(version), "SHA256SUMS", "SHA256SUMS.sig", "k8s.yaml"):
        p = ver_dir / name
        if not p.is_file() or p.stat().st_size == 0:
            raise SystemExit(f"publish-r2: missing versioned file {p}")


_SHA256SUM_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+(\S+)$")


def validate_sdk_dir(sdk_dir: pathlib.Path, version: str) -> list[str]:
    """Validate flat SDK root and versioned directories against SHA256SUMS."""
    if not sdk_dir.is_dir():
        raise SystemExit(f"publish-r2: sdk dir does not exist: {sdk_dir}")
    ver_dir = sdk_dir / version
    if ver_dir.is_symlink() or not ver_dir.is_dir():
        raise SystemExit(f"publish-r2: missing or invalid versioned SDK directory {ver_dir}")

    for folder in (sdk_dir, ver_dir):
        for req in ("SHA256SUMS", "SHA256SUMS.sig"):
            p = folder / req
            if p.is_symlink() or not p.is_file() or p.stat().st_size == 0:
                raise SystemExit(f"publish-r2: missing required SDK file {p}")

    root_sums_bytes = (sdk_dir / "SHA256SUMS").read_bytes()
    ver_sums_bytes = (ver_dir / "SHA256SUMS").read_bytes()
    if root_sums_bytes != ver_sums_bytes:
        raise SystemExit("publish-r2: root and versioned SDK SHA256SUMS differ")

    root_sig_bytes = (sdk_dir / "SHA256SUMS.sig").read_bytes()
    ver_sig_bytes = (ver_dir / "SHA256SUMS.sig").read_bytes()
    if root_sig_bytes != ver_sig_bytes:
        raise SystemExit("publish-r2: root and versioned SDK SHA256SUMS.sig differ")

    expected_digests: dict[str, str] = {}
    for raw_line in root_sums_bytes.decode("utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _SHA256SUM_LINE_RE.match(line)
        if not match:
            raise SystemExit(f"publish-r2: malformed entry in SDK SHA256SUMS: {line!r}")
        digest_hex, name = match.group(1).lower(), match.group(2)
        if (
            "/" in name
            or "\\" in name
            or name.startswith(".")
            or name in {".", "..", "SHA256SUMS", "SHA256SUMS.sig", version}
        ):
            raise SystemExit(f"publish-r2: invalid SDK filename in SHA256SUMS: {name!r}")
        if name in expected_digests:
            raise SystemExit(f"publish-r2: duplicate SDK filename in SHA256SUMS: {name!r}")
        expected_digests[name] = digest_hex

    if not expected_digests:
        raise SystemExit(f"publish-r2: SDK SHA256SUMS has no entries: {sdk_dir / 'SHA256SUMS'}")

    allowed_files = set(expected_digests) | {"SHA256SUMS", "SHA256SUMS.sig"}
    for folder, allow_version_dir in ((sdk_dir, True), (ver_dir, False)):
        present: set[str] = set()
        for entry in sorted(folder.iterdir(), key=lambda p: p.name):
            if entry.is_symlink():
                raise SystemExit(f"publish-r2: refusing symlink in SDK directory: {entry}")
            if entry.is_dir():
                if allow_version_dir and entry.name == version:
                    continue
                raise SystemExit(f"publish-r2: unexpected subdirectory in SDK directory: {entry}")
            if not entry.is_file():
                raise SystemExit(f"publish-r2: unexpected non-file entry in SDK directory: {entry}")
            if entry.name.startswith("."):
                raise SystemExit(f"publish-r2: unexpected hidden file in SDK directory: {entry}")
            if entry.name not in allowed_files:
                raise SystemExit(f"publish-r2: unexpected unlisted file in SDK directory: {entry}")
            if entry.name not in {"SHA256SUMS", "SHA256SUMS.sig"}:
                present.add(entry.name)

        missing = sorted(set(expected_digests) - present)
        if missing:
            raise SystemExit(
                f"publish-r2: missing SDK file(s) listed in SHA256SUMS under {folder}: {', '.join(missing)}"
            )
        for name, expected_hex in sorted(expected_digests.items()):
            p = folder / name
            if p.stat().st_size == 0:
                raise SystemExit(f"publish-r2: empty SDK file {p}")
            actual_hex, _ = sha256_file(p)
            if actual_hex != expected_hex:
                raise SystemExit(
                    f"publish-r2: SDK checksum mismatch for {p} "
                    f"(expected {expected_hex}, got {actual_hex})"
                )

    return sorted(expected_digests)


def build_installer_plan(
    installer_dir: pathlib.Path, version: str, sdk_dir: pathlib.Path | None
) -> list[dict]:
    """Return ordered list of upload items across phases 1 -> 2 -> 3."""
    plan: list[dict] = []

    # Phase 1: versioned paths (append-only, immutable cache).
    ver_dir = installer_dir / version
    for path in sorted(p for p in ver_dir.rglob("*") if p.is_file() and not p.name.startswith(".")):
        rel = path.relative_to(installer_dir).as_posix()
        digest, size = sha256_file(path)
        plan.append(
            {
                "phase": 1,
                "key": rel,
                "path": path,
                "append_only": True,
                "cache_control": IMMUTABLE_CACHE,
                "content_type": content_type_for(rel),
                "sha256": digest,
                "size": size,
            }
        )

    if sdk_dir is not None:
        sdk_files = validate_sdk_dir(sdk_dir, version)
        # Schedule only manifest-listed SDK files plus SHA256SUMS and SHA256SUMS.sig.
        for name in (*sdk_files, "SHA256SUMS", "SHA256SUMS.sig"):
            ver_path = sdk_dir / version / name
            ver_key = f"sdk/{version}/{name}"
            ver_digest, ver_size = sha256_file(ver_path)
            plan.append(
                {
                    "phase": 1,
                    "key": ver_key,
                    "path": ver_path,
                    "append_only": True,
                    "cache_control": IMMUTABLE_CACHE,
                    "content_type": content_type_for(ver_key),
                    "sha256": ver_digest,
                    "size": ver_size,
                }
            )
            root_path = sdk_dir / name
            root_key = f"sdk/{name}"
            root_digest, root_size = sha256_file(root_path)
            plan.append(
                {
                    "phase": 2,
                    "key": root_key,
                    "path": root_path,
                    "append_only": False,
                    "cache_control": SHORT_CACHE,
                    "content_type": content_type_for(root_key),
                    "sha256": root_digest,
                    "size": root_size,
                }
            )

    # Phase 2: unversioned archives and metadata (before entrypoints flip).
    for name in (*release_files(version), "provenance.json", "VERSION"):
        if name in INSTALLERS:
            continue
        path = installer_dir / name
        if path.is_file():
            digest, size = sha256_file(path)
            plan.append(
                {
                    "phase": 2,
                    "key": name,
                    "path": path,
                    "append_only": False,
                    "cache_control": SHORT_CACHE,
                    "content_type": content_type_for(name),
                    "sha256": digest,
                    "size": size,
                }
            )

    # Phase 3: entrypoints switched last (root has a brief window between phases 2 and 3).
    for name in ("SHA256SUMS", "SHA256SUMS.sig", "k8s.yaml", "get.sh", "get.ps1"):
        path = installer_dir / name
        digest, size = sha256_file(path)
        plan.append(
            {
                "phase": 3,
                "key": name,
                "path": path,
                "append_only": False,
                "cache_control": SHORT_CACHE,
                "content_type": content_type_for(name),
                "sha256": digest,
                "size": size,
            }
        )

    latest_bytes = (version + "\n").encode("utf-8")
    plan.append(
        {
            "phase": 3,
            "key": "latest",
            "bytes": latest_bytes,
            "append_only": False,
            "cache_control": SHORT_CACHE,
            "content_type": "text/plain; charset=utf-8",
            "sha256": sha256_bytes(latest_bytes),
            "size": len(latest_bytes),
        }
    )

    plan.sort(key=lambda item: (item["phase"], item["key"]))
    return plan


def build_docs_plan(docs_dir: pathlib.Path) -> list[dict]:
    if not docs_dir.is_dir():
        raise SystemExit(f"publish-r2: docs dir does not exist: {docs_dir}")
    plan: list[dict] = []
    for path in sorted(p for p in docs_dir.rglob("*") if p.is_file() and not p.name.startswith(".")):
        rel = path.relative_to(docs_dir).as_posix()
        digest, size = sha256_file(path)
        name = path.name
        is_html = name.endswith(".html") or ("." not in name and bool(name))
        # Upload assets before HTML/txt index files; extensionless docs pages are HTML.
        is_entry = is_html or rel.endswith((".txt", ".xml")) or rel in {"index.html", "llms.txt"}
        ctype = "text/html; charset=utf-8" if is_html else content_type_for(rel)
        plan.append(
            {
                "phase": 2 if is_entry else 1,
                "key": rel,
                "path": path,
                "append_only": False,
                "cache_control": SHORT_CACHE if is_entry else "public, max-age=3600",
                "content_type": ctype,
                "sha256": digest,
                "size": size,
            }
        )
    # /zh (no slash) answers with the home page like /zh/ does. A
    # bucket has no directories, so the same object is stored under both keys.
    for item in [i for i in plan if i["key"] in ("zh/index.html",)]:
        plan.append({**item, "key": item["key"].split("/", 1)[0]})
    plan.sort(key=lambda item: (item["phase"], item["key"]))
    return plan


def build_android_plan(apk: pathlib.Path) -> list[dict]:
    if not apk.is_file():
        raise SystemExit(f"publish-r2: APK does not exist: {apk}")
    digest, size = sha256_file(apk)
    key = "android/latchet.apk"
    return [
        {
            "phase": 1,
            "key": key,
            "path": apk,
            "append_only": False,
            "cache_control": SHORT_CACHE,
            "content_type": content_type_for(key),
            "sha256": digest,
            "size": size,
        }
    ]


def execute_plan(plan: list[dict], client: S3Client | None, dry_run: bool) -> dict:
    uploaded = 0
    skipped_identical = 0
    for item in plan:
        if dry_run:
            print(
                f"[dry-run phase {item['phase']}] PUT {item['key']} "
                f"({item['size']} B, sha256={item['sha256'][:12]}..., "
                f"cache={item['cache_control']!r}, append_only={item['append_only']})"
            )
            uploaded += 1
            continue

        assert client is not None
        if item["append_only"]:
            status, headers = client.head(item["key"])
            if status == 200:
                existing_sha = headers.get("x-amz-meta-sha256", "")
                if existing_sha == item["sha256"]:
                    print(f"[phase {item['phase']}] SKIP identical immutable {item['key']}")
                    skipped_identical += 1
                    continue
                raise SystemExit(
                    f"publish-r2: refusing to overwrite append-only object {item['key']} "
                    f"(remote sha256={existing_sha or 'unknown'}, local sha256={item['sha256']})"
                )
            elif status not in (404,):
                raise SystemExit(
                    f"publish-r2: HEAD {item['key']} returned unexpected HTTP {status}"
                )

        data = item["bytes"] if "bytes" in item else item["path"].read_bytes()
        put_status = client.put(
            item["key"],
            data,
            item["content_type"],
            item["cache_control"],
            item["sha256"],
            if_none_match=item["append_only"],
        )
        if put_status == 412 and item["append_only"]:
            # Another uploader created this versioned key between our HEAD and PUT.
            # Accept idempotently only if the stored SHA-256 matches ours.
            head_status, head_headers = client.head(item["key"])
            existing_sha = head_headers.get("x-amz-meta-sha256", "") if head_status == 200 else ""
            if existing_sha == item["sha256"]:
                print(
                    f"[phase {item['phase']}] SKIP identical immutable {item['key']} "
                    "(concurrent 412 matched digest)"
                )
                skipped_identical += 1
                continue
            raise SystemExit(
                f"publish-r2: refusing to overwrite append-only object {item['key']} "
                f"(HTTP 412 Precondition Failed; remote sha256={existing_sha or 'unknown'}, "
                f"local sha256={item['sha256']})"
            )
        print(
            f"[phase {item['phase']}] PUT {item['key']} "
            f"({item['size']} B, sha256={item['sha256'][:12]}...)"
        )
        uploaded += 1

    return {"uploaded": uploaded, "skipped_identical": skipped_identical, "total": len(plan)}


def run_self_test() -> int:
    store: dict[str, dict] = {}
    put_order: list[str] = []
    put_if_none_match: dict[str, str | None] = {}
    # Inject a simulated race between HEAD (404) and PUT (412) for a target path.
    race_inject: dict[str, bytes] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _check_auth(self) -> bool:
            auth = self.headers.get("Authorization", "")
            return auth.startswith("AWS4-HMAC-SHA256 Credential=test-key/") and bool(
                self.headers.get("x-amz-content-sha256")
            )

        def do_HEAD(self):
            if not self._check_auth():
                self.send_response(403)
                self.end_headers()
                return
            entry = store.get(self.path)
            if not entry:
                self.send_response(404)
                self.end_headers()
                if self.path in race_inject:
                    raced = race_inject.pop(self.path)
                    store[self.path] = {
                        "body": raced,
                        "sha256": sha256_bytes(raced),
                        "cache_control": IMMUTABLE_CACHE,
                        "content_type": "application/gzip",
                    }
                return
            self.send_response(200)
            self.send_header("x-amz-meta-sha256", entry["sha256"])
            self.send_header("Cache-Control", entry["cache_control"])
            self.send_header("Content-Type", entry["content_type"])
            self.end_headers()

        def do_PUT(self):
            if not self._check_auth():
                self.send_response(403)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            digest = sha256_bytes(body)
            assert digest == self.headers.get("x-amz-content-sha256")
            inm = self.headers.get("If-None-Match")
            put_if_none_match[self.path] = inm
            if inm == "*" and self.path in store:
                self.send_response(412)
                self.end_headers()
                return
            store[self.path] = {
                "body": body,
                "sha256": digest,
                "cache_control": self.headers.get("Cache-Control", ""),
                "content_type": self.headers.get("Content-Type", ""),
            }
            put_order.append(self.path)
            self.send_response(200)
            self.end_headers()

    httpd = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    try:
        with tempfile.TemporaryDirectory(prefix="latchet-r2-selftest-") as tmp:
            root = pathlib.Path(tmp)
            ver = "0.1.0-rc.1"
            (root / ver).mkdir()
            sums = []
            for name in release_files(ver):
                payload = f"binary-{name}".encode("utf-8")
                (root / name).write_bytes(payload)
                (root / ver / name).write_bytes(payload)
                sums.append(f"{sha256_bytes(payload)}  {name}")
            sums_txt = "\n".join(sums) + "\n"
            for rel, content in [
                ("SHA256SUMS", sums_txt),
                ("SHA256SUMS.sig", "-----BEGIN SSH SIGNATURE-----\ntest\n-----END SSH SIGNATURE-----\n"),
                ("k8s.yaml", "apiVersion: v1\n"),
                ("provenance.json", json.dumps({"version": ver})),
                ("VERSION", f"version {ver}\n"),
            ]:
                (root / rel).write_text(content, encoding="utf-8")
                if rel in {"SHA256SUMS", "SHA256SUMS.sig", "k8s.yaml", "provenance.json", "VERSION"}:
                    (root / ver / rel).write_text(content, encoding="utf-8")

            validate_installer_dir(root, ver)
            plan = build_installer_plan(root, ver, None)
            client = S3Client(
                f"http://127.0.0.1:{port}", "latchet-get", "test-key", "test-secret"
            )
            stats = execute_plan(plan, client, dry_run=False)
            assert stats["uploaded"] == len(plan)

            # Verify ordering: every /0.1.0-rc.1/* upload occurred before any root entrypoint.
            ver_indices = [i for i, p in enumerate(put_order) if f"/{ver}/" in p]
            entry_indices = [
                i
                for i, p in enumerate(put_order)
                if p.rsplit("/", 1)[-1] in {"get.sh", "get.ps1", "k8s.yaml", "SHA256SUMS", "SHA256SUMS.sig", "latest"}
                and f"/{ver}/" not in p
            ]
            assert max(ver_indices) < min(entry_indices), (ver_indices, entry_indices)

            # Verify conditional If-None-Match: * was sent for versioned paths only.
            assert put_if_none_match[f"/latchet-get/{ver}/latchet-darwin-arm64.tar.gz"] == "*"
            assert put_if_none_match["/latchet-get/get.sh"] is None

            # Verify cache headers.
            assert store[f"/latchet-get/{ver}/latchet-darwin-arm64.tar.gz"]["cache_control"] == IMMUTABLE_CACHE
            assert store["/latchet-get/get.sh"]["cache_control"] == SHORT_CACHE
            assert store["/latchet-get/latest"]["body"] == f"{ver}\n".encode("utf-8")

            # Verify idempotent re-run skips identical immutable objects.
            stats2 = execute_plan(plan, client, dry_run=False)
            assert stats2["skipped_identical"] == len(ver_indices)

            # Verify HEAD-then-PUT race: identical concurrent write -> 412 -> idempotent skip.
            race_key = f"/latchet-get/{ver}/latchet-linux-amd64.tar.gz"
            identical_bytes = store.pop(race_key)["body"]
            race_inject[race_key] = identical_bytes
            stats_race_ok = execute_plan(plan, client, dry_run=False)
            assert stats_race_ok["skipped_identical"] == len(ver_indices)

            # Verify HEAD-then-PUT race: conflicting concurrent write -> 412 -> fail-closed.
            store.pop(race_key)
            race_inject[race_key] = b"concurrent-different-bytes"
            try:
                execute_plan(plan, client, dry_run=False)
                raise AssertionError("expected 412 conflict failure")
            except SystemExit as exc:
                assert "HTTP 412 Precondition Failed" in str(exc)
            # Restore original object for subsequent checks.
            store[race_key] = {
                "body": identical_bytes,
                "sha256": sha256_bytes(identical_bytes),
                "cache_control": IMMUTABLE_CACHE,
                "content_type": "application/gzip",
            }

            # Verify the APK lands under its stable key and a newer one replaces it.
            for payload in (b"apk-1", b"apk-2"):
                apk = root / "latchet-universal.apk"
                apk.write_bytes(payload)
                execute_plan(build_android_plan(apk), client, dry_run=False)
                assert store["/latchet-get/android/latchet.apk"]["body"] == payload
            assert store["/latchet-get/android/latchet.apk"]["content_type"] == "application/vnd.android.package-archive"
            assert store["/latchet-get/android/latchet.apk"]["cache_control"] == SHORT_CACHE

            # Verify SDK allowlist upload and fail-closed rejection on stray files/subdirs.
            sdk_root = root / "sdk-dist"
            (sdk_root / ver).mkdir(parents=True)
            sdk_payloads = {
                f"latchet-{ver}-py3-none-any.whl": b"wheel-payload",
                f"latchet-go-{ver}.tar.gz": b"go-sdk-payload",
            }
            sdk_sums_lines = []
            for sdk_name, sdk_bytes in sorted(sdk_payloads.items()):
                (sdk_root / sdk_name).write_bytes(sdk_bytes)
                (sdk_root / ver / sdk_name).write_bytes(sdk_bytes)
                sdk_sums_lines.append(f"{sha256_bytes(sdk_bytes)}  {sdk_name}")
            sdk_sums_txt = "\n".join(sdk_sums_lines) + "\n"
            sdk_sig_txt = "-----BEGIN SSH SIGNATURE-----\nsdk-test\n-----END SSH SIGNATURE-----\n"
            for folder in (sdk_root, sdk_root / ver):
                (folder / "SHA256SUMS").write_text(sdk_sums_txt, encoding="utf-8")
                (folder / "SHA256SUMS.sig").write_text(sdk_sig_txt, encoding="utf-8")

            assert validate_sdk_dir(sdk_root, ver) == sorted(sdk_payloads)
            sdk_plan = build_installer_plan(root, ver, sdk_root)
            sdk_keys = {item["key"] for item in sdk_plan if item["key"].startswith("sdk/")}
            expected_sdk_keys = {
                *(f"sdk/{ver}/{n}" for n in (*sdk_payloads, "SHA256SUMS", "SHA256SUMS.sig")),
                *(f"sdk/{n}" for n in (*sdk_payloads, "SHA256SUMS", "SHA256SUMS.sig")),
            }
            assert sdk_keys == expected_sdk_keys, (sdk_keys, expected_sdk_keys)
            execute_plan(sdk_plan, client, dry_run=False)
            assert put_if_none_match[f"/latchet-get/sdk/{ver}/latchet-{ver}-py3-none-any.whl"] == "*"
            assert put_if_none_match[f"/latchet-get/sdk/latchet-{ver}-py3-none-any.whl"] is None
            assert store[f"/latchet-get/sdk/{ver}/SHA256SUMS"]["cache_control"] == IMMUTABLE_CACHE
            assert store["/latchet-get/sdk/SHA256SUMS"]["cache_control"] == SHORT_CACHE

            # Stray root SDK file must be rejected.
            stray_root = sdk_root / "stray-root.whl"
            stray_root.write_bytes(b"unlisted")
            try:
                build_installer_plan(root, ver, sdk_root)
                raise AssertionError("expected stray root SDK file failure")
            except SystemExit as exc:
                assert "stray-root.whl" in str(exc)
            stray_root.unlink()

            # Stray versioned SDK file must be rejected.
            stray_ver = sdk_root / ver / "stray-ver.whl"
            stray_ver.write_bytes(b"unlisted")
            try:
                build_installer_plan(root, ver, sdk_root)
                raise AssertionError("expected stray versioned SDK file failure")
            except SystemExit as exc:
                assert "stray-ver.whl" in str(exc)
            stray_ver.unlink()

            # Unexpected root subdirectory in SDK dir must be rejected.
            extra_dir = sdk_root / "extra-subdir"
            extra_dir.mkdir()
            (extra_dir / "hidden-payload.whl").write_bytes(b"unlisted")
            try:
                build_installer_plan(root, ver, sdk_root)
                raise AssertionError("expected unexpected root SDK subdirectory failure")
            except SystemExit as exc:
                assert "extra-subdir" in str(exc)
            (extra_dir / "hidden-payload.whl").unlink()
            extra_dir.rmdir()

            # Unexpected nested subdirectory in versioned SDK dir must be rejected.
            nested_dir = sdk_root / ver / "nested-subdir"
            nested_dir.mkdir()
            (nested_dir / "hidden-payload.whl").write_bytes(b"unlisted")
            try:
                build_installer_plan(root, ver, sdk_root)
                raise AssertionError("expected unexpected versioned SDK subdirectory failure")
            except SystemExit as exc:
                assert "nested-subdir" in str(exc)
            (nested_dir / "hidden-payload.whl").unlink()
            nested_dir.rmdir()

            # Hidden file in SDK dir must be rejected.
            hidden_sdk = sdk_root / ".hidden"
            hidden_sdk.write_bytes(b"hidden")
            try:
                build_installer_plan(root, ver, sdk_root)
                raise AssertionError("expected hidden SDK file failure")
            except SystemExit as exc:
                assert ".hidden" in str(exc)
            hidden_sdk.unlink()

            # Symlink in SDK dir must be rejected.
            symlink_sdk = sdk_root / "link.whl"
            symlink_sdk.symlink_to(sdk_root / "SHA256SUMS")
            try:
                build_installer_plan(root, ver, sdk_root)
                raise AssertionError("expected symlink SDK file failure")
            except SystemExit as exc:
                assert "link.whl" in str(exc)
            symlink_sdk.unlink()

            # Mismatched root/versioned SDK SHA256SUMS.sig must be rejected.
            (sdk_root / ver / "SHA256SUMS.sig").write_text("different-sig\n", encoding="utf-8")
            try:
                validate_sdk_dir(sdk_root, ver)
                raise AssertionError("expected mismatched SDK SHA256SUMS.sig failure")
            except SystemExit as exc:
                assert "SHA256SUMS.sig differ" in str(exc)
            (sdk_root / ver / "SHA256SUMS.sig").write_text(sdk_sig_txt, encoding="utf-8")

            # Verify append-only refusal when a versioned object is mutated.
            (root / ver / "latchet-darwin-arm64.tar.gz").write_bytes(b"tampered")
            plan_tampered = build_installer_plan(root, ver, None)
            try:
                execute_plan(plan_tampered, client, dry_run=False)
                raise AssertionError("expected append-only refusal")
            except SystemExit as exc:
                assert "refusing to overwrite append-only object" in str(exc)

            # Verify fail-closed rejection when the SBOM is missing.
            (root / f"latchet-{ver}.cdx.json").unlink()
            try:
                validate_installer_dir(root, ver)
                raise AssertionError("expected missing SBOM failure")
            except SystemExit as exc:
                assert f"latchet-{ver}.cdx.json" in str(exc)
            (root / f"latchet-{ver}.cdx.json").write_bytes(b"sbom")

            # Verify fail-closed rejection when one platform is missing.
            (root / "latchet-darwin-arm64.tar.gz").unlink()
            try:
                validate_installer_dir(root, ver)
                raise AssertionError("expected missing platform failure")
            except SystemExit as exc:
                assert "latchet-darwin-arm64.tar.gz" in str(exc)

        print("publish-r2 self-test passed (ordering, Cache-Control, If-None-Match 412, append-only, fail-closed, SigV4)")
        return 0
    finally:
        httpd.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload Latchet releases to S3-compatible object storage.")
    parser.add_argument("--installer-dir", type=pathlib.Path)
    parser.add_argument("--sdk-dir", type=pathlib.Path)
    parser.add_argument("--docs-dir", type=pathlib.Path)
    parser.add_argument("--android-apk", type=pathlib.Path)
    parser.add_argument("--version", default="")
    parser.add_argument("--bucket", default=os.environ.get("R2_BUCKET", ""))
    parser.add_argument("--endpoint", default=os.environ.get("R2_ENDPOINT", ""))
    parser.add_argument("--region", default=os.environ.get("R2_REGION", "auto"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    if sum(map(bool, (args.installer_dir, args.docs_dir, args.android_apk))) != 1:
        parser.error("pass exactly one of --installer-dir, --docs-dir or --android-apk")

    if args.installer_dir:
        if not args.version:
            parser.error("--version is required with --installer-dir")
        validate_installer_dir(args.installer_dir, args.version)
        if args.sdk_dir is not None:
            validate_sdk_dir(args.sdk_dir, args.version)
        plan = build_installer_plan(args.installer_dir, args.version, args.sdk_dir)
    elif args.android_apk:
        plan = build_android_plan(args.android_apk)
    else:
        plan = build_docs_plan(args.docs_dir)

    client = None
    if not args.dry_run:
        access_key = os.environ.get("R2_ACCESS_KEY_ID", "").strip()
        secret_key = os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()
        if not args.bucket or not args.endpoint or not access_key or not secret_key:
            raise SystemExit(
                "publish-r2: set --bucket (R2_BUCKET), --endpoint (R2_ENDPOINT), "
                "R2_ACCESS_KEY_ID, and R2_SECRET_ACCESS_KEY (or pass --dry-run)"
            )
        client = S3Client(args.endpoint, args.bucket, access_key, secret_key, args.region)

    stats = execute_plan(plan, client, dry_run=args.dry_run)
    print(json.dumps(stats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
