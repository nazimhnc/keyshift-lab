"""Turn results/*.csv into a summary table and three charts.  Run: .venv/bin/python -m keyshift.charts"""
import csv
from collections import defaultdict
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
CH = RES / "charts"
INK, MUTED, GRID = "#1f2328", "#6e7781", "#d8dee4"
ACCENT, WARN = "#0969da", "#cf222e"


def load(name):
    with open(RES / name) as f:
        return list(csv.DictReader(f))


def style(ax):
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color(GRID)
    ax.tick_params(colors=MUTED)
    ax.set_axisbelow(True)
    ax.grid(axis="x" if ax.get_label() == "h" else "y", color=GRID, linewidth=0.8)


def main():
    CH.mkdir(parents=True, exist_ok=True)
    rows = load("results.csv")
    groups = defaultdict(list)
    for r in rows:
        groups[r["strategy"]].append(r)
    order = list(groups)
    summary = []
    for name in order:
        g = groups[name]
        f = lambda k: np.array([float(x[k]) for x in g])
        summary.append({"strategy": name, "exposed_mean": f("exposed").mean(), "exposed_max": f("exposed").max(),
                        "before": f("exposed_before").mean(), "after": f("exposed_after").mean(),
                        "rekeys": f("rekeys").mean(), "us": f("us_per_message").mean(),
                        "bytes": f("bytes_per_message").mean()})
    n = int(float(rows[0]["exposed"])) if rows[0]["strategy"] == "Static key" else 5000

    lines = ["| Strategy | Messages exposed (mean of %d) | Worst case | Exposed before theft | Exposed after theft | Key changes | µs per message | Bytes per message |" % len(groups[order[0]]),
             "|---|---|---|---|---|---|---|---|"]
    for s in summary:
        lines.append(f"| {s['strategy']} | {s['exposed_mean']:.0f} ({100 * s['exposed_mean'] / n:.1f}%) | {s['exposed_max']:.0f} | "
                     f"{s['before']:.0f} | {s['after']:.0f} | {s['rekeys']:.0f} | {s['us']:.1f} | {s['bytes']:.0f} |")
    stealth = defaultdict(list)
    for r in load("stealth.csv"):
        stealth[float(r["shift"])].append(r)
    lines += ["", "| Thief visibility (shift) | Messages exposed (mean) | Worst case | Alarm delay (messages, mean) | Key changes |", "|---|---|---|---|---|"]
    stealth_rows = []
    for shift in sorted(stealth):
        g = stealth[shift]
        exp = np.array([float(x["exposed"]) for x in g])
        delays = [float(x["detect_delay"]) for x in g if x["detect_delay"] not in ("", "None")]
        rk = np.mean([float(x["rekeys"]) for x in g])
        stealth_rows.append((shift, exp.mean(), exp.max()))
        lines.append(f"| {shift} | {exp.mean():.0f} | {exp.max():.0f} | {np.mean(delays) if delays else float('nan'):.0f} | {rk:.0f} |")
    layers = load("layers.csv")
    lines += ["", "| Layers | µs per message | Bytes per message |", "|---|---|---|"]
    lines += [f"| {r['layers']} | {float(r['us_per_message']):.1f} | {r['bytes_per_message']} |" for r in layers]
    (RES / "summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))

    # Chart 1: messages a thief can read, per strategy (log scale)
    fig, ax = plt.subplots(figsize=(8, 4.2))
    ax.set_label("h")
    vals = [s["exposed_mean"] for s in summary]
    colors = [WARN if v > 0.5 * n else (ACCENT if "AI" in s["strategy"] else MUTED) for v, s in zip(vals, summary)]
    y = np.arange(len(summary))[::-1]
    ax.barh(y, vals, color=colors, height=0.6)
    ax.set_xscale("log"); ax.set_xlim(1, n * 4)
    ax.set_yticks(y, [s["strategy"] for s in summary], color=INK)
    for yi, v in zip(y, vals):
        ax.text(v * 1.15, yi, f"{v:,.0f}", va="center", color=INK, fontsize=9)
    ax.set_xlabel("Messages the thief can read (log scale, out of %s)" % f"{n:,}", color=MUTED)
    ax.set_title("One stolen key: how much can the thief read?", loc="left", color=INK, fontsize=12)
    style(ax); fig.tight_layout(); fig.savefig(CH / "1_exposure.png", dpi=200); plt.close(fig)

    # Chart 2: AI trigger vs how visible the thief is
    fig, ax = plt.subplots(figsize=(7, 4))
    xs = [r[0] for r in stealth_rows]; ms = [r[1] for r in stealth_rows]
    ax.plot(xs, ms, marker="o", color=ACCENT, linewidth=2)
    timed = next(s["exposed_mean"] for s in summary if s["strategy"].startswith("Timed"))
    ax.axhline(timed, color=MUTED, linestyle="--", linewidth=1)
    ax.text(xs[-1], timed * 1.04, "timed rotation", ha="right", va="bottom", color=MUTED, fontsize=9)
    for x, m in zip(xs, ms):
        ax.text(x, m + max(ms + [timed]) * 0.05, f"{m:.0f}", ha="center", color=INK, fontsize=9)
    ax.set_xlabel("How unusual the thief's traffic looks (shift)", color=MUTED)
    ax.set_ylabel("Messages exposed", color=MUTED)
    ax.set_ylim(0, max(ms + [timed]) * 1.25)
    ax.set_title("The AI trigger: the louder the thief, the sooner the keys change", loc="left", color=INK, fontsize=11)
    style(ax); fig.tight_layout(); fig.savefig(CH / "2_ai_trigger.png", dpi=200); plt.close(fig)

    # Chart 3: cost of stacking layers
    fig, ax = plt.subplots(figsize=(7, 4))
    L = [int(r["layers"]) for r in layers]; us = [float(r["us_per_message"]) for r in layers]
    ax.bar([str(l) for l in L], us, color=MUTED, width=0.6)
    for i, u in enumerate(us):
        ax.text(i, u * 1.02, f"{u:.0f} µs", ha="center", va="bottom", color=INK, fontsize=9)
    ax.set_xlabel("Layers of encryption stacked", color=MUTED)
    ax.set_ylabel("Time to encrypt one message (µs)", color=MUTED)
    ax.set_ylim(0, max(us) * 1.18)
    ax.set_title("More layers cost more time, and a thief who steals the keys still reads everything",
                 loc="left", color=INK, fontsize=10)
    style(ax); fig.tight_layout(); fig.savefig(CH / "3_layers_cost.png", dpi=200); plt.close(fig)
    print(f"  charts in {CH}")


if __name__ == "__main__":
    main()
