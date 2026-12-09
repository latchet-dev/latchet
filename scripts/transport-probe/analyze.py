#!/usr/bin/env python3
"""Analyze and chart latchet-transport-probe JSONL captures (real WAN or lab replay).

Zero external Python dependencies (stdlib only). Generates:
  - summary.json: per-network, per-transport, per-hour, and lead/lag onset stats
  - Markdown summary tables (printed or saved via --summary-md)
  - SVG charts under --charts-dir:
      1. throughput_vs_hour.svg   (goodput comparison: direct-udp vs relay-udp vs relay-tcp)
      2. rtt_loss_timeseries.svg  (sub-second sample timeline for degraded vs clean rounds)
      3. lab_replay_overview.svg  (lab tc profile comparison: UDP vs TCP fallback)

Usage:
  python3 scripts/transport-probe/analyze.py [--charts-dir DIR] [--summary-json FILE] INPUT.jsonl...
"""

import argparse
import datetime
import json
import math
import statistics
import sys
from collections import defaultdict
from html import escape
from pathlib import Path


def pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    idx = int((len(s) - 1) * p / 100.0)
    return s[idx]


def load_rows(paths):
    rows = []
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if obj.get("schema") == "latchet-transport-probe/v1":
                        rows.append(obj)
                except ValueError:
                    pass
    return rows


def extract_metrics(r):
    q = r.get("quic_summary") or {}
    pre = r.get("pre_ping_ms") or {}
    return {
        "ts_unix": r.get("ts_unix", 0),
        "network": r.get("network", "unknown"),
        "host": r.get("host", "unknown"),
        "transport": r.get("requested_transport", "unknown"),
        "direction": r.get("direction", "upload"),
        "ok": bool(r.get("ok")),
        "matched": bool(r.get("expected_path_matched")),
        "goodput_mbps": r.get("app_goodput_mbps"),
        "quic_delivery_mbps": q.get("quic_delivery_mbps"),
        "loss_rate": q.get("loss_rate"),
        "rtt_min_ms": q.get("rtt_min_ms"),
        "rtt_p50_ms": q.get("rtt_smoothed_p50_ms") if q.get("rtt_smoothed_p50_ms") is not None else q.get("rtt_smoothed_end_ms"),
        "rtt_p95_ms": q.get("rtt_smoothed_p95_ms") if q.get("rtt_smoothed_p95_ms") is not None else q.get("rtt_smoothed_end_ms"),
        "jitter_p50_ms": q.get("rtt_jitter_p50_ms") if q.get("rtt_jitter_p50_ms") is not None else q.get("rtt_jitter_end_ms"),
        "jitter_p95_ms": q.get("rtt_jitter_p95_ms") if q.get("rtt_jitter_p95_ms") is not None else q.get("rtt_jitter_end_ms"),
        "inflight_p50": q.get("bytes_in_flight_p50"),
        "inflight_max": q.get("bytes_in_flight_max"),
        "congestion_events": q.get("congestion_events"),
        "ping_p50_ms": pre.get("p50_ms"),
        "ping_jitter_ms": pre.get("jitter_rfc3550_ms"),
        "samples": r.get("samples") or [],
    }


def analyze_lead_lag(samples):
    """Detect whether RTT elevation or packet loss appears earlier within a degraded round."""
    if len(samples) < 4:
        return None
    baseline_rtts = [s["rtt_smoothed_ms"] for s in samples[:3] if s.get("rtt_smoothed_ms")]
    base_rtt = statistics.median(baseline_rtts) if baseline_rtts else None
    t_loss = None
    t_rtt = None
    for s in samples:
        t = s.get("t_ms", 0)
        if t_loss is None and (s.get("d_lost_packets", 0) > 0 or (s.get("loss_rate_window") or 0.0) > 0.01):
            t_loss = t
        if t_rtt is None and base_rtt and s.get("rtt_smoothed_ms", 0.0) > base_rtt * 1.4 + 5.0:
            t_rtt = t
    return {"t_first_loss_ms": t_loss, "t_first_rtt_spike_ms": t_rtt}


def build_summary(rows):
    parsed = [extract_metrics(r) for r in rows]
    groups = defaultdict(list)
    for m in parsed:
        groups[(m["network"], m["direction"], m["transport"])].append(m)

    table = []
    for (net, direction, tr), items in sorted(groups.items()):
        ok_items = [x for x in items if x["ok"]]
        goodputs = [x["goodput_mbps"] for x in ok_items if x["goodput_mbps"] is not None]
        losses = [x["loss_rate"] for x in ok_items if x["loss_rate"] is not None]
        rtts = [x["rtt_p50_ms"] for x in ok_items if x["rtt_p50_ms"] is not None]
        jitters = [x["jitter_p50_ms"] for x in ok_items if x["jitter_p50_ms"] is not None]
        inflight = [x["inflight_max"] for x in ok_items if x["inflight_max"] is not None]
        lead_lags = [analyze_lead_lag(x["samples"]) for x in ok_items]
        loss_first = sum(
            1 for ll in lead_lags
            if ll and ll["t_first_loss_ms"] is not None
            and (ll["t_first_rtt_spike_ms"] is None or ll["t_first_loss_ms"] < ll["t_first_rtt_spike_ms"])
        )
        rtt_first = sum(
            1 for ll in lead_lags
            if ll and ll["t_first_rtt_spike_ms"] is not None
            and (ll["t_first_loss_ms"] is None or ll["t_first_rtt_spike_ms"] < ll["t_first_loss_ms"])
        )
        table.append({
            "network": net,
            "direction": direction,
            "transport": tr,
            "runs": len(items),
            "ok_runs": len(ok_items),
            "goodput_p50_mbps": round(pct(goodputs, 50), 3) if goodputs else None,
            "goodput_p10_mbps": round(pct(goodputs, 10), 3) if goodputs else None,
            "loss_p50_pct": round(pct(losses, 50) * 100.0, 3) if losses else None,
            "loss_p95_pct": round(pct(losses, 95) * 100.0, 3) if losses else None,
            "rtt_p50_ms": round(pct(rtts, 50), 2) if rtts else None,
            "jitter_p50_ms": round(pct(jitters, 50), 2) if jitters else None,
            "inflight_max_p50_bytes": int(pct(inflight, 50)) if inflight else None,
            "loss_before_rtt_count": loss_first,
            "rtt_before_loss_count": rtt_first,
        })
    return {"total_records": len(rows), "groups": table}


def svg_bar_comparison(summary, out_path):
    """Render a clean grouped SVG bar chart of goodput (Mbit/s) by network and transport."""
    groups = summary["groups"]
    networks = []
    seen = set()
    for g in groups:
        key = (g["network"], g["direction"])
        if key not in seen:
            seen.add(key)
            networks.append(key)
    if not networks:
        return

    by_key = {(g["network"], g["direction"], g["transport"]): g for g in groups}
    transports = ["direct-udp", "relay-udp", "relay-tcp"]
    colors = {"direct-udp": "#2563eb", "relay-udp": "#ea580c", "relay-tcp": "#16a34a"}

    max_val = max(
        (g["goodput_p50_mbps"] or 0.0) for g in groups
    )
    max_val = max(max_val * 1.15, 1.0)

    w, row_h, pad_l, pad_r, pad_t, pad_b = 880, 44, 240, 80, 56, 36
    h = pad_t + len(networks) * row_h + pad_b
    plot_w = w - pad_l - pad_r

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" style="font-family:system-ui,-apple-system,sans-serif;background:#ffffff">',
        f'<text x="{w // 2}" y="24" text-anchor="middle" font-size="15" font-weight="600" fill="#111827">Goodput Median (Mbit/s) by Network &amp; Transport</text>',
    ]
    # Legend
    lx = pad_l
    for tr in transports:
        lines.append(f'<rect x="{lx}" y="34" width="12" height="12" rx="2" fill="{colors[tr]}"/>')
        lines.append(f'<text x="{lx + 16}" y="44" font-size="11" fill="#374151">{escape(tr)}</text>')
        lx += 110

    # Grid lines
    for frac in (0.25, 0.5, 0.75, 1.0):
        gx = pad_l + frac * plot_w
        lines.append(f'<line x1="{gx:.1f}" y1="{pad_t}" x2="{gx:.1f}" y2="{h - pad_b}" stroke="#e5e7eb" stroke-width="1"/>')
        lines.append(f'<text x="{gx:.1f}" y="{h - 12}" text-anchor="middle" font-size="10" fill="#6b7280">{max_val * frac:.1f}</text>')

    for idx, (net, d) in enumerate(networks):
        y0 = pad_t + idx * row_h
        label = f"{net} ({d})"
        lines.append(f'<text x="{pad_l - 10}" y="{y0 + 24}" text-anchor="end" font-size="11" fill="#1f2937">{escape(label)}</text>')
        for ti, tr in enumerate(transports):
            g = by_key.get((net, d, tr))
            if not g or g["goodput_p50_mbps"] is None:
                continue
            val = g["goodput_p50_mbps"]
            bw = max(2.0, (val / max_val) * plot_w)
            by = y0 + 5 + ti * 11
            lines.append(f'<rect x="{pad_l}" y="{by}" width="{bw:.1f}" height="9" rx="2" fill="{colors[tr]}"/>')
            lines.append(f'<text x="{pad_l + bw + 5:.1f}" y="{by + 8}" font-size="10" fill="#374151">{val:.2f}</text>')

    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def svg_sample_timeline(rows, out_path):
    """Plot sub-second delivery rate, smoothed RTT, and loss rate for up to 3 illustrative rounds."""
    candidates = [r for r in rows if r.get("ok") and len(r.get("samples") or []) >= 3]
    if not candidates:
        return
    # Prefer showing a periodic transition timeline first, then highest-loss relay-udp, relay-tcp, direct-udp
    selected = []
    transitions = [r for r in candidates if "transition" in (r.get("network") or "")]
    if transitions:
        transitions.sort(key=lambda r: len(r.get("samples") or []), reverse=True)
        selected.append(transitions[0])
    for target_tr in ("relay-udp", "relay-tcp", "direct-udp"):
        matching = [r for r in candidates if r.get("requested_transport") == target_tr and r not in selected]
        if matching:
            matching.sort(key=lambda r: (r.get("quic_summary") or {}).get("loss_rate") or 0.0, reverse=True)
            selected.append(matching[0])
    if len(selected) > 3:
        selected = selected[:3]
    if not selected:
        selected = candidates[:3]

    w, panel_h, pad_l, pad_r, pad_t, pad_b = 880, 150, 70, 70, 36, 28
    h = len(selected) * panel_h + 24
    plot_w = w - pad_l - pad_r
    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" style="font-family:system-ui,-apple-system,sans-serif;background:#ffffff">',
    ]
    for idx, r in enumerate(selected):
        samples = r["samples"]
        y0 = 16 + idx * panel_h
        max_t = max(s["t_ms"] for s in samples) or 1
        max_mbps = max((s["app_goodput_mbps"] for s in samples), default=1.0) * 1.15 or 1.0
        max_rtt = max((s["rtt_smoothed_ms"] for s in samples), default=1.0) * 1.15 or 1.0

        title = f'{r.get("network")} / {r.get("requested_transport")} ({r.get("start_path")})'
        lines.append(f'<text x="{pad_l}" y="{y0 + 14}" font-size="12" font-weight="600" fill="#111827">{escape(title)}</text>')
        lines.append(f'<rect x="{pad_l}" y="{y0 + 22}" width="{plot_w}" height="{panel_h - 48}" fill="#f9fafb" stroke="#e5e7eb"/>')

        ph = panel_h - 48
        py_base = y0 + 22 + ph

        def poly(field, ymax, color):
            pts = []
            for s in samples:
                x = pad_l + (s["t_ms"] / max_t) * plot_w
                y = py_base - min(1.0, (s.get(field) or 0.0) / ymax) * ph
                pts.append(f"{x:.1f},{y:.1f}")
            return f'<polyline fill="none" stroke="{color}" stroke-width="2" points="{" ".join(pts)}"/>'

        lines.append(poly("app_goodput_mbps", max_mbps, "#2563eb"))
        lines.append(poly("rtt_smoothed_ms", max_rtt, "#dc2626"))
        lines.append(f'<text x="{pad_l - 6}" y="{y0 + 32}" text-anchor="end" font-size="10" fill="#2563eb">{max_mbps:.1f} Mbps</text>')
        lines.append(f'<text x="{pad_l + plot_w + 6}" y="{y0 + 32}" text-anchor="start" font-size="10" fill="#dc2626">{max_rtt:.0f} ms RTT</text>')
        lines.append(f'<text x="{pad_l + plot_w}" y="{py_base + 14}" text-anchor="end" font-size="10" fill="#6b7280">{max_t/1000.0:.1f}s</text>')

    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser(description="Analyze latchet-transport-probe JSONL captures.")
    ap.add_argument("inputs", nargs="+", help="Input JSONL file(s)")
    ap.add_argument("--charts-dir", help="Optional output directory for SVG charts")
    ap.add_argument("--summary-json", help="Optional output path for summary JSON")
    args = ap.parse_args()

    rows = load_rows(args.inputs)
    summary = build_summary(rows)
    if args.summary_json:
        Path(args.summary_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.summary_json).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.charts_dir:
        cdir = Path(args.charts_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        svg_bar_comparison(summary, cdir / "goodput-by-network.svg")
        svg_sample_timeline(rows, cdir / "sample-timeline.svg")

    print(f"# Transport Probe Summary ({summary['total_records']} records)")
    print("| Network | Dir | Transport | Runs (OK) | Goodput p50 (Mbit/s) | Loss p50 (%) | RTT p50 (ms) | Jitter p50 (ms) | InFlight max p50 (B) |")
    print("|---|---|---|---:|---:|---:|---:|---:|---:|")
    for g in summary["groups"]:
        print(
            f"| {g['network']} | {g['direction']} | {g['transport']} | "
            f"{g['runs']} ({g['ok_runs']}) | "
            f"{g['goodput_p50_mbps'] if g['goodput_p50_mbps'] is not None else '-'} | "
            f"{g['loss_p50_pct'] if g['loss_p50_pct'] is not None else '-'} | "
            f"{g['rtt_p50_ms'] if g['rtt_p50_ms'] is not None else '-'} | "
            f"{g['jitter_p50_ms'] if g['jitter_p50_ms'] is not None else '-'} | "
            f"{g['inflight_max_p50_bytes'] if g['inflight_max_p50_bytes'] is not None else '-'} |"
        )


if __name__ == "__main__":
    main()
