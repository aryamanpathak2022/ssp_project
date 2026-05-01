#!/usr/bin/env python3
"""
analyze.py -- aggregate the raw bench outputs into summary.csv and charts.

Inputs under <results-dir>:
  * <stack>-<size>.ghz.json        (gRPC stacks)
  * <stack>-<size>.ab.txt          (REST stack)
  * <stack>-<size>.single.json     (per-request server-side timings)
  * <stack>.perfmon_v2.jsonl       (kernel-side eBPF events)

Outputs:
  * summary.csv
  * tax_breakdown_<size>.png   -- four-axis stacked bar + baseline reference lines
  * latency_p50_p99.png        -- p50/p99 grouped bar + baseline lines
  * cpu_split.png              -- normalised user vs kernel CPU
  * throughput_rps.png         -- requests-per-second comparison
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from collections import defaultdict

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    import numpy as np
except Exception:  # pragma: no cover
    plt = None
    np = None

STACKS = [
    "rest-json", "grpc-baseline", "grpc-zerocopy",
    "grpc-sockmap", "grpc-offload", "grpc-xdp",
]
# Payload sizes in bytes. Must match PAYLOAD_SIZES env-var in run-bench.sh.
SIZES = [512, 1024, 10240, 102400, 1048576]

# Stacks that ARE the baselines (shown as reference lines, not improvement bars)
BASELINE_STACKS = {"rest-json", "grpc-baseline"}
# Human-readable labels
LABELS = {
    "rest-json":      "REST/JSON\n(baseline)",
    "grpc-baseline":  "gRPC\n(baseline)",
    "grpc-zerocopy":  "gRPC\nZero-copy",
    "grpc-sockmap":   "gRPC\nSockmap",
    "grpc-offload":   "gRPC\nOffload",
    "grpc-xdp":       "gRPC\nXDP",
}
COLORS = {
    "rest-json":     "#aec7e8",
    "grpc-baseline": "#1f77b4",
    "grpc-zerocopy": "#2ca02c",
    "grpc-sockmap":  "#d62728",
    "grpc-offload":  "#9467bd",
    "grpc-xdp":      "#8c564b",
}


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

def parse_ghz(path: str) -> dict:
    try:
        with open(path) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    return {
        "rps":    data.get("rps"),
        "avg_ns": data.get("average"),
        "p50_ns": (data.get("latencyDistribution") or [{}])[0].get("latency"),
        "p99_ns": next(
            (d["latency"] for d in (data.get("latencyDistribution") or [])
             if d.get("percentage") == 99),
            None),
        "count": data.get("count"),
    }


def parse_ghz_stream(path: str, msgs_per_stream: int = 20) -> dict:
    """Parse a streaming ghz result.

    ghz reports latency per *stream* (not per message). We convert to
    per-message latency by dividing by msgs_per_stream so the numbers are
    directly comparable with unary per-request latency.
    """
    raw = parse_ghz(path)
    if not raw:
        return {}
    out: dict = {}
    for k in ("rps", "avg_ns", "p50_ns", "p99_ns"):
        v = raw.get(k)
        if v is None:
            continue
        if k == "rps":
            # ghz RPS for streaming = streams/sec; convert to messages/sec
            out["stream_rps"] = v * msgs_per_stream
        else:
            # latency is per-stream; convert to per-message
            out[f"stream_{k}"] = v / msgs_per_stream
    out["stream_count"] = raw.get("count")
    return out


def parse_ab(path: str) -> dict:
    try:
        with open(path) as f:
            txt = f.read()
    except FileNotFoundError:
        return {}
    out: dict = {}
    m = re.search(r"Requests per second:\s*([\d.]+)", txt)
    if m:
        out["rps"] = float(m.group(1))
    m = re.search(r"Time per request:\s*([\d.]+)\s*\[ms\]\s*\(mean\)", txt)
    if m:
        out["avg_ns"] = float(m.group(1)) * 1e6
    m = re.search(r"^\s*50%\s+(\d+)\s*$", txt, flags=re.MULTILINE)
    if m:
        out["p50_ns"] = float(m.group(1)) * 1e6
    m = re.search(r"^\s*99%\s+(\d+)\s*$", txt, flags=re.MULTILINE)
    if m:
        out["p99_ns"] = float(m.group(1)) * 1e6
    return out


def parse_single(path: str) -> dict:
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def parse_perfmon(path: str) -> dict:
    """Aggregate perfmon_v2 events by mode tag, returning raw totals."""
    if not os.path.exists(path):
        return {}
    by_tag: dict[str, dict] = defaultdict(lambda: {
        "tcp_send_ns": 0, "tcp_send_count": 0, "tcp_send_bytes": 0,
        "ctx_switches": 0, "copy_bytes": 0,
    })
    with open(path) as f:
        for line in f:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            tag = e.get("mode", "")
            if not tag or tag == "idle":
                continue
            ev = e.get("event_type", "")
            if ev == "TCP_SENDMSG":
                by_tag[tag]["tcp_send_ns"]    += e.get("latency_ns", 0)
                by_tag[tag]["tcp_send_count"] += 1
                by_tag[tag]["tcp_send_bytes"] += e.get("size_bytes", 0)
            elif ev in ("SYS_SENDTO", "SYS_RECVFROM",
                        "SYS_SENDMSG", "SYS_RECVMSG"):
                by_tag[tag]["ctx_switches"] += 1
            elif ev == "SKB_COPY_ITER":
                by_tag[tag]["copy_bytes"] += e.get("size_bytes", 0)
    return by_tag


# ---------------------------------------------------------------------------
# Collect
# ---------------------------------------------------------------------------

def collect(results_dir: str) -> list[dict]:
    rows: list[dict] = []
    for stack in STACKS:
        perf_path = os.path.join(results_dir, f"{stack}.perfmon_v2.jsonl")
        if not os.path.exists(perf_path):
            perf_path = os.path.join(results_dir, "perfmon_v2.jsonl")
        perfmon = parse_perfmon(perf_path)

        for size in SIZES:
            tag  = f"{stack}-{size}"
            row  = {"stack": stack, "size": size}

            row.update(parse_ghz(os.path.join(results_dir, f"{tag}.ghz.json")))
            if not row.get("rps"):
                row.update(parse_ab(os.path.join(results_dir, f"{tag}.ab.txt")))

            # Streaming benchmark (gRPC stacks only)
            row.update(parse_ghz_stream(
                os.path.join(results_dir, f"{tag}.stream.ghz.json")))

            sgl = parse_single(os.path.join(results_dir, f"{tag}.single.json"))
            for k, v in sgl.items():
                if isinstance(v, str) and v.isdigit():
                    sgl[k] = int(v)
            row["ser_ns"]        = sgl.get("serializationNs")   or sgl.get("serialization_ns")
            row["deser_ns"]      = sgl.get("deserializationNs") or sgl.get("deserialization_ns")
            row["server_ns"]     = sgl.get("serverProcessingNs") or sgl.get("server_processing_ns")
            row["server_copies"] = sgl.get("serverCopies")      or sgl.get("server_copies")
            row["offload_served"]= sgl.get("offloadServed")     or sgl.get("offload_served")

            # Look up per-size tag first (e.g. "grpc-baseline-1024"),
            # then fall back to the base stack tag (e.g. "grpc-baseline") for
            # runs where the mode_map was only set once without the size suffix.
            pm = perfmon.get(tag) or perfmon.get(stack, {})
            row.update(pm)

            # Normalize eBPF counters to per-request values.
            # "count" is the number of RPC requests ghz/ab issued.
            # The perfmon totals span the entire benchmark run, so dividing
            # by count yields a per-request kernel cost.
            n = row.get("count") or 200  # safe fallback
            for field in ("tcp_send_ns", "tcp_send_bytes",
                          "ctx_switches", "copy_bytes"):
                raw = pm.get(field)
                if raw is not None:
                    row[f"{field}_per_req"] = raw / n
                else:
                    row[f"{field}_per_req"] = None

            rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

def write_csv(rows: list[dict], path: str) -> None:
    if not rows:
        return
    keys = sorted({k for r in rows for k in r.keys()})
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow(r)


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _get(rows, stack, size, field, default=0.0):
    r = next((x for x in rows if x["stack"] == stack and x["size"] == size), None)
    if r is None:
        return default
    v = r.get(field)
    return float(v) if v is not None else default


def _add_reduction_labels(ax, bars, baseline_val, unit=""):
    """Annotate each bar with its % reduction vs baseline_val."""
    if baseline_val <= 0:
        return
    for bar in bars:
        h = bar.get_height()
        if h <= 0:
            continue
        pct = (baseline_val - h) / baseline_val * 100
        color = "green" if pct > 0 else "red"
        sign  = "-" if pct > 0 else "+"
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            h + baseline_val * 0.01,
            f"{sign}{abs(pct):.0f}%",
            ha="center", va="bottom", fontsize=6.5, color=color, fontweight="bold",
        )


# ---------------------------------------------------------------------------
# Chart 1: Four-axis tax breakdown (per size)
# ---------------------------------------------------------------------------

def chart_tax_breakdown(rows: list[dict], outdir: str) -> None:
    if plt is None:
        return

    for size in SIZES:
        labels   = [LABELS[s] for s in STACKS]
        colors   = [COLORS[s] for s in STACKS]

        ser_vals   = [_get(rows, s, size, "ser_ns",   0) / 1e3 for s in STACKS]
        deser_vals = [_get(rows, s, size, "deser_ns", 0) / 1e3 for s in STACKS]
        # Use per-request kernel TCP time (normalised by request count)
        kern_vals  = [_get(rows, s, size, "tcp_send_ns_per_req", 0) / 1e3 for s in STACKS]
        # Memory copies: per-request bytes → KiB
        copy_vals  = [_get(rows, s, size, "copy_bytes_per_req", 0) / 1024.0 for s in STACKS]

        # Baseline reference values (grpc-baseline)
        ref_ser   = _get(rows, "grpc-baseline", size, "ser_ns",   0) / 1e3
        ref_deser = _get(rows, "grpc-baseline", size, "deser_ns", 0) / 1e3
        ref_kern  = _get(rows, "grpc-baseline", size, "tcp_send_ns_per_req", 0) / 1e3
        ref_copy  = _get(rows, "grpc-baseline", size, "copy_bytes_per_req", 0) / 1024.0

        x = np.arange(len(STACKS))
        bar_w = 0.55

        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 5))
        fig.suptitle(f"Per-request RPC tax decomposition  —  payload {size//1024 if size >= 1024 else size} {'KiB' if size >= 1024 else 'B'}",
                     fontsize=13, fontweight="bold")

        # --- LEFT: stacked CPU-time bars ---
        b_ser   = ax1.bar(x, ser_vals,   bar_w, label="Serialization",    color="#2196F3")
        b_deser = ax1.bar(x, deser_vals, bar_w, label="Deserialization",  color="#FF9800",
                          bottom=ser_vals)
        bottom2 = [s + d for s, d in zip(ser_vals, deser_vals)]
        b_kern  = ax1.bar(x, kern_vals,  bar_w, label="Kernel TCP (eBPF)",color="#4CAF50",
                          bottom=bottom2)

        ax1.set_xticks(x)
        ax1.set_xticklabels(labels, fontsize=8)
        ax1.set_ylabel("CPU time per request (µs)")
        ax1.set_title("Serialization + Deserialization + Kernel TCP tax")

        # Baseline (gRPC baseline) reference lines
        total_ref = ref_ser + ref_deser + ref_kern
        if total_ref > 0:
            ax1.axhline(total_ref, color="#1f77b4", linestyle="--", linewidth=1.2,
                        label=f"gRPC baseline total ({total_ref:.0f} µs)")
        if ref_ser > 0:
            ax1.axhline(ref_ser, color="#2196F3", linestyle=":", linewidth=1.0, alpha=0.6,
                        label=f"  └ ser baseline ({ref_ser:.0f} µs)")

        # Shade baseline columns
        for i, s in enumerate(STACKS):
            if s in BASELINE_STACKS:
                ax1.get_children()  # no-op; highlight via edge
                ax1.patches  # highlight bar edges below

        # Bold-edge the baseline bars
        for patch in ax1.patches:
            px = patch.get_x() + patch.get_width() / 2
            idx = int(round(px - bar_w / 2 + bar_w / 2))  # approximate stack index
            # We'll just highlight by hatching
            pass

        # Annotate total height with % vs grpc-baseline
        for i, s in enumerate(STACKS):
            if s in BASELINE_STACKS:
                continue
            total_i = ser_vals[i] + deser_vals[i] + kern_vals[i]
            if total_ref > 0 and total_i > 0:
                pct = (total_ref - total_i) / total_ref * 100
                clr = "green" if pct > 0 else "red"
                sgn = "−" if pct > 0 else "+"
                ax1.text(x[i], total_i + total_ref * 0.01,
                         f"{sgn}{abs(pct):.0f}%",
                         ha="center", va="bottom", fontsize=7,
                         color=clr, fontweight="bold")

        ax1.legend(fontsize=7, loc="upper right")
        ax1.tick_params(axis="x", rotation=15)

        # --- RIGHT: memory copies bar ---
        bar_copy = ax2.bar(x, copy_vals, bar_w,
                           color=[COLORS[s] for s in STACKS], edgecolor="white")
        ax2.set_xticks(x)
        ax2.set_xticklabels(labels, fontsize=8)
        ax2.set_ylabel("Memory copied per request (KiB)")
        ax2.set_title("Memory bandwidth tax\n(skb_copy_datagram_iter)")

        if ref_copy > 0:
            ax2.axhline(ref_copy, color="#1f77b4", linestyle="--", linewidth=1.2,
                        label=f"gRPC baseline ({ref_copy:.0f} KiB)")
            ax2.legend(fontsize=7)

        # Annotate each copy bar
        for i, s in enumerate(STACKS):
            if s in BASELINE_STACKS or copy_vals[i] == 0:
                continue
            if ref_copy > 0:
                pct = (ref_copy - copy_vals[i]) / ref_copy * 100
                clr = "green" if pct > 0 else "red"
                sgn = "−" if pct > 0 else "+"
                ax2.text(x[i], copy_vals[i] + ref_copy * 0.01,
                         f"{sgn}{abs(pct):.0f}%",
                         ha="center", va="bottom", fontsize=7,
                         color=clr, fontweight="bold")

        ax2.tick_params(axis="x", rotation=15)

        fig.tight_layout()
        fig.savefig(os.path.join(outdir, f"tax_breakdown_{size}.png"), dpi=150)
        plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 2: p99 latency with baseline reference lines
# ---------------------------------------------------------------------------

def chart_latency(rows: list[dict], outdir: str) -> None:
    if plt is None:
        return

    x     = np.arange(len(SIZES))
    bar_w = 0.12
    fig, ax = plt.subplots(figsize=(13, 5.5))

    bars_by_stack = {}
    for i, stack in enumerate(STACKS):
        ys = [_get(rows, stack, sz, "p99_ns", 0) / 1e6 for sz in SIZES]
        offset = x + i * bar_w
        br = ax.bar(offset, ys, bar_w, label=LABELS[stack],
                    color=COLORS[stack],
                    edgecolor="black" if stack in BASELINE_STACKS else "none",
                    linewidth=1.2 if stack in BASELINE_STACKS else 0)
        bars_by_stack[stack] = (offset, ys)

    # Dashed horizontal lines for the two baselines (at 1 MB to give scale)
    for bl in ("grpc-baseline", "rest-json"):
        ref_1m = _get(rows, bl, 1048576, "p99_ns", 0) / 1e6
        if ref_1m > 0:
            ax.axhline(ref_1m, color=COLORS[bl], linestyle="--", linewidth=1.1, alpha=0.7,
                       label=f"{LABELS[bl].replace(chr(10),' ')} p99 @ 1 MB ({ref_1m:.0f} ms)")

    # % improvement annotations above each non-baseline bar for the 1-MB column
    ref_grpc_1m = _get(rows, "grpc-baseline", 1048576, "p99_ns", 0) / 1e6
    for stack in STACKS:
        if stack in BASELINE_STACKS:
            continue
        _, ys = bars_by_stack[stack]
        if ref_grpc_1m > 0 and ys[-1] > 0:
            pct = (ref_grpc_1m - ys[-1]) / ref_grpc_1m * 100
            clr = "green" if pct > 0 else "red"
            sgn = "−" if pct > 0 else "+"
            # position above the last group
            idx = STACKS.index(stack)
            xpos = x[-1] + idx * bar_w + bar_w / 2
            ax.text(xpos, ys[-1] + ref_grpc_1m * 0.02,
                    f"{sgn}{abs(pct):.0f}%",
                    ha="center", va="bottom", fontsize=7, color=clr, fontweight="bold")

    ax.set_xticks(x + (len(STACKS) / 2.0) * bar_w)
    ax.set_xticklabels([f"{s//1024} KiB" if s >= 1024 else f"{s} B" for s in SIZES])
    ax.set_xlabel("Payload size")
    ax.set_ylabel("p99 latency (ms)")
    ax.set_title("p99 latency per stack per payload size\n"
                 "(dashed lines = baselines; % labels = change vs gRPC baseline at 1 MB)")
    ax.legend(fontsize=7.5, ncol=2)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "latency_p50_p99.png"), dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 3: Throughput (RPS)
# ---------------------------------------------------------------------------

def chart_throughput(rows: list[dict], outdir: str) -> None:
    if plt is None:
        return

    x     = np.arange(len(SIZES))
    bar_w = 0.12
    fig, ax = plt.subplots(figsize=(13, 5.5))

    for i, stack in enumerate(STACKS):
        ys = [_get(rows, stack, sz, "rps", 0) for sz in SIZES]
        ax.bar(x + i * bar_w, ys, bar_w, label=LABELS[stack],
               color=COLORS[stack],
               edgecolor="black" if stack in BASELINE_STACKS else "none",
               linewidth=1.2 if stack in BASELINE_STACKS else 0)

    # Dashed reference lines for baselines at 1 KB (small payload, highest RPS)
    for bl in ("grpc-baseline", "rest-json"):
        ref = _get(rows, bl, 1024, "rps", 0)
        if ref > 0:
            ax.axhline(ref, color=COLORS[bl], linestyle="--", linewidth=1.1, alpha=0.7,
                       label=f"{LABELS[bl].replace(chr(10),' ')} RPS @ 1 KiB ({ref:.0f})")

    ax.set_xticks(x + (len(STACKS) / 2.0) * bar_w)
    ax.set_xticklabels([f"{s//1024} KiB" if s >= 1024 else f"{s} B" for s in SIZES])
    ax.set_xlabel("Payload size")
    ax.set_ylabel("Throughput (requests / second)")
    ax.set_title("Throughput per stack per payload size\n"
                 "(higher is better; dashed = baseline reference)")
    ax.legend(fontsize=7.5, ncol=2)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "throughput_rps.png"), dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 4: User vs kernel CPU split
# ---------------------------------------------------------------------------

def chart_cpu_split(rows: list[dict], outdir: str) -> None:
    if plt is None:
        return

    SIZE = 1048576
    labels    = [LABELS[s] for s in STACKS]
    user_pct  = []
    kern_pct  = []

    for stack in STACKS:
        u = _get(rows, stack, SIZE, "server_ns", 0)
        k = _get(rows, stack, SIZE, "tcp_send_ns_per_req", 0)
        total = max(u + k, 1)
        user_pct.append(100 * u / total)
        kern_pct.append(100 * k / total)

    x     = np.arange(len(STACKS))
    bar_w = 0.5
    fig, ax = plt.subplots(figsize=(11, 5))

    b_user = ax.bar(x, user_pct, bar_w, label="User-space (server processing)", color="#1f77b4")
    b_kern = ax.bar(x, kern_pct, bar_w, bottom=user_pct,
                    label="Kernel TCP (eBPF tcp_sendmsg)", color="#ff7f0e")

    # Mark baseline stack bars with a border
    for i, s in enumerate(STACKS):
        if s in BASELINE_STACKS:
            rect = plt.Rectangle((x[i] - bar_w / 2, 0), bar_w, 100,
                                  fill=False, edgecolor="black",
                                  linewidth=2, linestyle="--", zorder=5)
            ax.add_patch(rect)

    # Annotate % kernel reduction vs grpc-baseline
    ref_kern = kern_pct[STACKS.index("grpc-baseline")]
    for i, s in enumerate(STACKS):
        if s in BASELINE_STACKS:
            ax.text(x[i], 102, "baseline", ha="center", fontsize=7, style="italic")
            continue
        if ref_kern > 0:
            pct = (ref_kern - kern_pct[i]) / ref_kern * 100
            clr = "green" if pct > 0 else "red"
            sgn = "−" if pct > 0 else "+"
            ax.text(x[i], 102, f"kern {sgn}{abs(pct):.0f}%",
                    ha="center", fontsize=7, color=clr, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8.5)
    ax.set_ylim(0, 115)
    ax.set_ylabel("CPU time share (%)")
    ax.set_title("User-space vs kernel CPU split @ 1 MB\n"
                 "(dashed border = baseline stack; % labels = kernel share change vs gRPC baseline)")
    ax.legend(fontsize=9)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "cpu_split.png"), dpi=150)
    plt.close(fig)


# ---------------------------------------------------------------------------
# Chart 5: Unary vs Streaming — latency and throughput comparison
# ---------------------------------------------------------------------------

def chart_unary_vs_stream(rows: list[dict], outdir: str) -> None:
    """Side-by-side comparison of RunBenchmark (unary) vs StreamBenchmark.

    For each gRPC stack at each payload size we plot:
      Left  : p99 latency per message (ms)   — lower is better
      Right : throughput (msgs/s)            — higher is better

    REST/JSON is unary-only so it is included in the unary bars for reference
    but has no streaming bar.
    The chart directly shows how much overhead is saved by keeping a long-lived
    stream instead of opening a new connection per request.
    """
    if plt is None:
        return

    # Only gRPC stacks have streaming data
    grpc_stacks = [s for s in STACKS if s != "rest-json"]
    n = len(grpc_stacks)
    bar_w = 0.35
    x = np.arange(n)

    for size in SIZES:
        # Collect unary and streaming metrics per gRPC stack
        u_p99, s_p99 = [], []
        u_rps, s_rps = [], []
        has_stream = False

        for stack in grpc_stacks:
            r = next((row for row in rows
                      if row["stack"] == stack and row["size"] == size), None)
            u_p99.append(_get(rows, stack, size, "p99_ns", 0) / 1e6)
            u_rps.append(_get(rows, stack, size, "rps",    0))
            sp99 = _get(rows, stack, size, "stream_p99_ns", 0) / 1e6
            srps = _get(rows, stack, size, "stream_rps", 0)
            s_p99.append(sp99)
            s_rps.append(srps)
            if sp99 > 0 or srps > 0:
                has_stream = True

        if not has_stream:
            continue  # no streaming data collected yet for this size

        labels = [LABELS[s].replace("\n", " ") for s in grpc_stacks]
        fig, (ax_lat, ax_thr) = plt.subplots(1, 2, figsize=(14, 5))
        size_label = f"{size // 1024} KiB" if size >= 1024 else f"{size} B"
        fig.suptitle(
            f"Unary (RunBenchmark) vs Streaming (StreamBenchmark)  —  {size_label} payload\n"
            f"Per-message metrics: streaming amortises connection + framing overhead across messages",
            fontsize=12, fontweight="bold")

        # --- Latency ---
        b_u = ax_lat.bar(x - bar_w / 2, u_p99, bar_w, label="Unary p99",
                         color="#1f77b4", alpha=0.85)
        b_s = ax_lat.bar(x + bar_w / 2, s_p99, bar_w, label="Streaming p99 (per msg)",
                         color="#ff7f0e", alpha=0.85)
        ax_lat.set_xticks(x)
        ax_lat.set_xticklabels(labels, fontsize=8.5, rotation=10)
        ax_lat.set_ylabel("p99 latency per message (ms)")
        ax_lat.set_title("p99 latency — lower is better")
        ax_lat.legend(fontsize=9)

        # Annotate % difference
        for i in range(n):
            if u_p99[i] > 0 and s_p99[i] > 0:
                pct = (u_p99[i] - s_p99[i]) / u_p99[i] * 100
                clr = "green" if pct > 0 else "red"
                sgn = "−" if pct > 0 else "+"
                ax_lat.text(x[i], max(u_p99[i], s_p99[i]) * 1.03,
                            f"stream\n{sgn}{abs(pct):.0f}%",
                            ha="center", fontsize=7, color=clr, fontweight="bold")

        # --- Throughput ---
        ax_thr.bar(x - bar_w / 2, u_rps, bar_w, label="Unary RPS",
                   color="#1f77b4", alpha=0.85)
        ax_thr.bar(x + bar_w / 2, s_rps, bar_w, label="Streaming msgs/s",
                   color="#ff7f0e", alpha=0.85)
        ax_thr.set_xticks(x)
        ax_thr.set_xticklabels(labels, fontsize=8.5, rotation=10)
        ax_thr.set_ylabel("Messages per second")
        ax_thr.set_title("Throughput — higher is better")
        ax_thr.legend(fontsize=9)

        for i in range(n):
            if u_rps[i] > 0 and s_rps[i] > 0:
                pct = (s_rps[i] - u_rps[i]) / u_rps[i] * 100
                clr = "green" if pct > 0 else "red"
                sgn = "+" if pct > 0 else "−"
                ax_thr.text(x[i], max(u_rps[i], s_rps[i]) * 1.03,
                            f"stream\n{sgn}{abs(pct):.0f}%",
                            ha="center", fontsize=7, color=clr, fontweight="bold")

        fig.tight_layout()
        fig.savefig(os.path.join(outdir, f"unary_vs_stream_{size}.png"), dpi=150)
        plt.close(fig)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <results-dir>", file=sys.stderr)
        sys.exit(1)
    results_dir = sys.argv[1]
    rows = collect(results_dir)
    write_csv(rows, os.path.join(results_dir, "summary.csv"))
    chart_tax_breakdown(rows, results_dir)
    chart_latency(rows, results_dir)
    chart_throughput(rows, results_dir)
    chart_cpu_split(rows, results_dir)
    chart_unary_vs_stream(rows, results_dir)
    print(f"wrote {len(rows)} rows to {results_dir}/summary.csv")
    if plt is None:
        print("[note] matplotlib not installed; charts were skipped.")
        print(f"       pip install -r {os.path.dirname(__file__)}/requirements.txt")


if __name__ == "__main__":
    main()
