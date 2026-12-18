"""Draw the report's graphs from the run logs and the scorecard.

Reads logs/llm_runs.csv, logs/pipeline_runs.csv, output/scorecard_auto.csv and, when they
exist, logs/context_budget.csv, logs/context_sweep.csv, the newest output/blind_results_*.csv
(scripts/blind_set.py) and the newest output/flag_test_*.csv. Only captures explained by both
models are drawn, using the newest run of each. Graphs go to output/graphs/ as PNG, plus a CSV
of the numbers behind each one. The PNGs group captures by day. The CSVs list every capture.

Usage: python3 scripts/graphs.py
"""
import csv
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

import config  # noqa: E402

GRAPHS_DIR = config.OUTPUT_DIR / "graphs"
# Reference palette (light mode). Each model keeps its colour in every graph.
MODEL_COLORS = {"qwen3:14b": "#257de0", "phi4:14b": "#f47230"}
EXTRA_COLORS = ["#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
TEXT, TEXT_2, GRID, AXIS, NEUTRAL = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#b5b5b5"
SURFACE = "#ffffff"
OUTSIDE = dict(loc="upper left", bbox_to_anchor=(1.01, 1.0), fontsize=8)

plt.rcParams.update({
    "font.size": 10, "axes.edgecolor": AXIS, "axes.labelcolor": TEXT_2, "axes.titlesize": 12,
    "axes.titleweight": "bold", "axes.titlecolor": TEXT, "axes.titlelocation": "left",
    "xtick.color": TEXT_2, "ytick.color": TEXT_2, "axes.spines.top": False,
    "axes.spines.right": False, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.axisbelow": True, "figure.facecolor": SURFACE, "axes.facecolor": SURFACE,
    "legend.frameon": False, "savefig.dpi": 200,
})


def model_color(model: str, _seen: dict = {}) -> str:
    if model not in MODEL_COLORS:
        MODEL_COLORS[model] = EXTRA_COLORS[len(_seen) % len(EXTRA_COLORS)]
        _seen[model] = True
    return MODEL_COLORS[model]


def label(name: str) -> str:
    """Short capture label: 'pi_00001_20261116222337.pcap' -> 'Pi 11-16 22:23'."""
    stem = re.sub(r"^(digest_|explain_)|\.(json|pcap|pcapng)$", "", name)
    if stem.startswith("synthetic"):
        return "Synthetic test"
    m = re.search(r"(\d{4})(\d{2})(\d{2})_?(\d{2})(\d{2})", stem)
    when = f"{m[2]}-{m[3]} {m[4]}:{m[5]}" if m else stem
    return ("Pi " if stem.startswith("pi_") else "PC ") + when


def group(name: str) -> str:
    """Capture group used as a row in the graphs: the Pi's recording days, or the PC captures."""
    if "synthetic" in name:
        return "Synthetic test"
    m = re.search(r"pi_\d+_\d{4}(\d{2})(\d{2})", name)
    if not m:
        return "Project PC only"
    return f"Pi, {'Nov' if m[1] == '11' else 'Dec' if m[1] == '12' else m[1]} {int(m[2])}"


def group_order(name: str) -> tuple:
    g = group(name)
    return ({"Project PC only": 0, "Synthetic test": 2}.get(g, 1), re.sub(r"^.*pi_\d+_", "", name))


def both_models(rows: list[dict], key: str) -> list[dict]:
    """Keep only captures that every model explained, so the models are compared on the same input."""
    models = {r["model"] for r in rows}
    seen = defaultdict(set)
    for r in rows:
        seen[r[key]].add(r["model"])
    return [r for r in rows if seen[r[key]] == models]


def read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def newest(rows: list[dict], *keys: str) -> list[dict]:
    latest = {}
    for row in rows:  # logs are in time order, so the last one wins
        latest[tuple(row[k] for k in keys)] = row
    return list(latest.values())


def write_table(name: str, header: list[str], rows: list[list]) -> None:
    with (GRAPHS_DIR / f"{name}.csv").open("w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)


def save(fig, name: str, source: str) -> None:
    fig.text(0.01, -0.03, f"Source: {source}", fontsize=8, color=TEXT_2, va="top")
    fig.savefig(GRAPHS_DIR / f"{name}.png", bbox_inches="tight")
    plt.close(fig)
    print(f"  {name}.png")


def _grouped_hbars(ax, captures: list[str], models: list[str], value, fmt: str) -> None:
    """One row per capture, one thin bar per model, value labels at the bar ends."""
    height = 0.8 / len(models)
    for i, model in enumerate(models):
        ys = [c + (i - (len(models) - 1) / 2) * height for c in range(len(captures))]
        vals = [value(cap, model) for cap in captures]
        bars = ax.barh(ys, [v or 0 for v in vals], height=height - 0.06, color=model_color(model),
                       label=model, edgecolor=SURFACE, linewidth=1)
        for bar, v in zip(bars, vals):
            if v is not None:
                ax.text(bar.get_width(), bar.get_y() + bar.get_height() / 2, " " + fmt.format(v),
                        va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(captures)), [label(c) for c in captures])
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)


def _dots_by_group(ax, runs: list[dict], value, fmt: str) -> None:
    """One row per capture group and model: a dot per capture, and a line at the median."""
    groups = list(dict.fromkeys(group(r["digest"]) for r in sorted(runs, key=lambda r: group_order(r["digest"]))))
    models = [m for m in MODEL_COLORS if any(r["model"] == m for r in runs)]
    for i, m in enumerate(models):
        for g, name in enumerate(groups):
            vals = [value(r) for r in runs if r["model"] == m and group(r["digest"]) == name]
            y = g + (i - (len(models) - 1) / 2) * 0.36
            ax.scatter(vals, [y] * len(vals), s=30, color=model_color(m), alpha=0.55, linewidth=0,
                       label=m if g == 0 else None, zorder=3)
            mid = median(vals)
            ax.plot([mid, mid], [y - 0.15, y + 0.15], color=TEXT, linewidth=1.8, zorder=4)
            ax.annotate("median " + fmt.format(mid), (max(vals), y), xytext=(7, 0), textcoords="offset points",
                        va="center", fontsize=8, color=TEXT)
    counts = {name: len({r["digest"] for r in runs if group(r["digest"]) == name}) for name in groups}
    ax.set_yticks(range(len(groups)), [f"{n} ({counts[n]})" for n in groups])
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)


def speed(llm: list[dict]) -> None:
    runs = both_models(newest(llm, "digest", "model"), "digest")
    fig, ax = plt.subplots(figsize=(7, 4.2))
    _dots_by_group(ax, runs, lambda r: float(r["tokens_per_second"]), "{:.1f}")
    ax.set_xlim(0, 58)
    ax.set_xlabel("Output tokens per second (higher is faster)")
    ax.set_title("Generation speed per model")
    ax.legend(**OUTSIDE)
    save(fig, "llm_speed", "logs/llm_runs.csv. One dot per capture, line = median. "
                           "Number of captures in brackets.")
    write_table("llm_speed", ["capture", "model", "tokens_per_second", "total_seconds", "gpu_percent"],
                [[label(r["digest"]), r["model"], r["tokens_per_second"], r["total_seconds"], r["gpu_percent"]]
                 for r in runs])


def context_use(llm: list[dict]) -> None:
    runs = both_models(newest(llm, "digest", "model"), "digest")
    limit = max(int(r["context_length"]) for r in runs)
    fig, ax = plt.subplots(figsize=(7, 4.2))
    _dots_by_group(ax, runs, lambda r: 100 * (int(r["prompt_tokens"]) + int(r["output_tokens"])) / limit, "{:.0f}%")
    ax.axvline(100, color=TEXT, linewidth=1.2, linestyle=(0, (4, 3)))
    ax.text(99, 0.01, f"limit {limit:,} tokens", ha="right", va="bottom", fontsize=8, color=TEXT,
            transform=ax.get_xaxis_transform())
    ax.set_xlim(0, 108)
    ax.set_xlabel("Prompt + reply, % of the context window")
    ax.set_title("How full the context window was")
    ax.legend(**OUTSIDE)
    save(fig, "context_use", "logs/llm_runs.csv. One dot per capture, line = median. "
                             "Number of captures in brackets.")
    write_table("context_use", ["capture", "model", "prompt_tokens", "output_tokens", "context_length", "truncated"],
                [[label(r["digest"]), r["model"], r["prompt_tokens"], r["output_tokens"], r["context_length"],
                  r["truncated"]] for r in runs])


def stage_time(pipeline: list[dict]) -> None:
    runs = [r for r in newest(pipeline, "capture") if float(r["llm_seconds"]) > 0]
    runs.sort(key=lambda r: group_order(r["capture"]))
    if not runs:
        return
    code = {r["capture"]: sum(float(r[k]) for k in ("parse_seconds", "flag_seconds", "digest_seconds")) for r in runs}
    groups = list(dict.fromkeys(group(r["capture"]) for r in runs))
    fig, ax = plt.subplots(figsize=(7, 0.5 * len(groups) + 1.5))
    for y, name in enumerate(groups):
        mine = [r for r in runs if group(r["capture"]) == name]
        c, l = median(code[r["capture"]] for r in mine), median(float(r["llm_seconds"]) for r in mine)
        ax.barh(y, c, height=0.55, color="#6a4ce2", edgecolor=SURFACE, linewidth=1,
                label="Parse + flags + digest (code)" if y == 0 else None)
        ax.barh(y, l, left=c, height=0.55, color=NEUTRAL, edgecolor=SURFACE, linewidth=1,
                label="LLM explanation (both models)" if y == 0 else None)
        ax.text(c + l, y, f" {c:.2f} s code, {l:.0f} s LLM", va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(groups)), [f"{n} ({sum(group(r['capture']) == n for r in runs)})" for n in groups])
    ax.invert_yaxis()
    ax.grid(axis="y", visible=False)
    ax.set_xlim(0, ax.get_xlim()[1] * 1.35)
    ax.set_xlabel("Seconds per capture (median)")
    ax.set_title("Where pipeline time goes")
    ax.legend(**OUTSIDE)
    save(fig, "pipeline_stages", "logs/pipeline_runs.csv, newest run per capture. Number of captures in brackets.")
    write_table("pipeline_stages", ["capture", "packets", "parse_s", "flags_s", "digest_s", "llm_s"],
                [[label(r["capture"]), r["packets"], r["parse_seconds"], r["flag_seconds"],
                  r["digest_seconds"], r["llm_seconds"]] for r in runs])


def scorecard(rows: list[dict]) -> None:
    if not rows:
        return
    rows = both_models(rows, "capture")
    models = [m for m in MODEL_COLORS if any(r["model"] == m for r in rows)]
    totals = {m: defaultdict(int) for m in models}
    for r in rows:
        t = totals[r["model"]]
        t["explanations"] += 1
        t["numbers"] += int(r["numbers_checked"])
        t["unsupported"] += int(r["numbers_unsupported"])
        t["filters"] += int(r["filters_copied_exactly"])
        t["flags"] += int(r["flags_in_digest"])
        t["addresses"] += len(r["addresses_not_in_digest"].split())
        t["headings"] += r["headings_ok"] == "True"
    checks = [("Filters copied exactly", "filters", "flags"),
              ("Required headings present", "headings", "explanations"),
              ("Numbers backed by the digest", None, "numbers")]
    fig, ax = plt.subplots(figsize=(7, 2.8))
    height = 0.8 / len(models)
    for i, m in enumerate(models):
        t = totals[m]
        vals = [100 * t[a] / t[b] if a else 100 * (t[b] - t["unsupported"]) / t[b] for _, a, b in checks]
        texts = [f"{t[a]} of {t[b]}" if a else f"{t[b] - t['unsupported']} of {t[b]}" for _, a, b in checks]
        ys = [c + (i - (len(models) - 1) / 2) * height for c in range(len(checks))]
        ax.barh(ys, vals, height=height - 0.06, color=model_color(m), label=m, edgecolor=SURFACE, linewidth=1)
        for y, v, text in zip(ys, vals, texts):
            ax.text(v, y, f" {text}", va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(checks)), [c[0] for c in checks])
    ax.invert_yaxis()
    ax.set_xlim(0, 118)
    ax.set_xticks([0, 25, 50, 75, 100], ["0%", "25%", "50%", "75%", "100%"])
    ax.grid(axis="y", visible=False)
    ax.set_title(f"Automatic checks, {len(rows) // len(models)} captures per model")
    ax.legend(**OUTSIDE)
    save(fig, "scorecard_auto", "output/scorecard_auto.csv (a person must still grade meaning)")
    write_table("scorecard_auto", ["model", "explanations", "filters_exact", "flags", "numbers_checked",
                                   "numbers_unsupported", "unknown_addresses"],
                [[m, t["explanations"], t["filters"], t["flags"], t["numbers"], t["unsupported"], t["addresses"]]
                 for m, t in totals.items()])


def budget(rows: list[dict]) -> None:
    """Token cost per digest section for the busiest digest, per model."""
    if not rows:
        return
    biggest = max(rows, key=lambda r: int(r["prompt_tokens"]))["digest"]
    rows = [r for r in rows if r["digest"] == biggest]
    models = [m for m in MODEL_COLORS if any(r["model"] == m for r in rows)]
    by = {(r["section"], r["model"]): int(r["tokens"]) for r in rows}
    sections = sorted({r["section"] for r in rows}, key=lambda s: -max(by.get((s, m), 0) for m in models))
    sections = [s for s in sections if max(by.get((s, m), 0) for m in models) >= 20]
    fig, ax = plt.subplots(figsize=(7, 0.42 * len(sections) + 1.5))
    _grouped_hbars(ax, sections, models, lambda s, m: by.get((s, m)), "{:,}")
    ax.set_yticks(range(len(sections)), sections)
    ax.set_xlabel("Prompt tokens")
    ax.set_title(f"What fills the prompt: {label(biggest)}")
    ax.legend(**OUTSIDE)
    save(fig, "context_budget", "logs/context_budget.csv; sections under 20 tokens left out")
    write_table("context_budget", ["digest", "section", "model", "tokens", "share_of_prompt"],
                [[label(r["digest"]), r["section"], r["model"], r["tokens"], r["share_of_prompt"]] for r in rows])


def sweep(rows: list[dict]) -> None:
    """Speed and GPU share at each context size."""
    if not rows:
        return
    models = [m for m in MODEL_COLORS if any(r["model"] == m for r in rows)]
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 3.4))
    fig.subplots_adjust(wspace=0.45)
    for n, m in enumerate(models):
        pts = sorted((int(r["num_ctx"]), float(r["tokens_per_second"]), float(r["gpu_percent"]))
                     for r in rows if r["model"] == m)
        xs = [p[0] for p in pts]
        for ax, ys in zip(axes, ([p[1] for p in pts], [p[2] for p in pts])):
            ax.plot(xs, ys, color=model_color(m), linewidth=2, marker="o", markersize=6,
                    markeredgecolor=SURFACE, markeredgewidth=2, label=m)
            # Nudge the end labels apart: the lines often finish close together.
            ax.annotate(m, (xs[-1], ys[-1]), xytext=(6, 6 if n == 0 else -6), textcoords="offset points",
                        va="center", fontsize=8, color=TEXT)
    axes[0].set_title("Speed")
    axes[0].set_ylabel("Output tokens per second")
    axes[1].set_title("Share of the model on the GPU")
    axes[1].set_ylabel("% of model in VRAM")
    axes[1].set_ylim(0, 105)
    for ax in axes:
        ax.set_xlabel("Context size (tokens)")
        ax.set_ylim(bottom=0)
        xs = sorted({int(r["num_ctx"]) for r in rows})
        ax.set_xticks(xs, [f"{x:,}" for x in xs])
        ax.margins(x=0.15)

    save(fig, "context_sweep", "logs/context_sweep.csv, one digest at each context size")
    write_table("context_sweep", list(rows[0].keys()), [list(r.values()) for r in rows])


def flags_vs_prompt(llm: list[dict], pipeline: list[dict]) -> None:
    """Prompt plus reply size against the number of flags, with a straight-line fit per model.

    Shows how many flags fit before the context fills, which is what the flag-cap
    decision (docs/context_limits.md, options B, C, F) depends on.
    """
    limit = max((int(r["context_length"]) for r in llm), default=0)
    runs = [r for r in both_models(newest(llm, "digest", "model"), "digest") if int(r["context_length"]) == limit]
    flags = {f"digest_{Path(r['capture']).stem}.json": int(r["flags"]) for r in newest(pipeline, "capture")}
    runs = [r for r in runs if r["digest"] in flags]
    if not runs:
        return
    models = [m for m in MODEL_COLORS if any(r["model"] == m for r in runs)]
    fig, ax = plt.subplots(figsize=(7, 3.8))
    table = []
    for n, m in enumerate(models):
        pts = [(flags[r["digest"]], int(r["prompt_tokens"]) + int(r["output_tokens"]), r)
               for r in runs if r["model"] == m]
        xs, ys = [p[0] for p in pts], [p[1] for p in pts]
        ax.scatter(xs, ys, s=36, color=model_color(m), edgecolor=SURFACE, linewidth=1.5, label=m, zorder=3)
        if len(set(xs)) > 1:
            mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
            slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum((x - mx) ** 2 for x in xs)
            base = my - slope * mx
            fit_max = (limit - base) / slope if slope > 0 else float("inf")
            end = max(max(xs), min(fit_max, max(xs) * 2 + 2))
            ax.plot([0, end], [base, base + slope * end], color=model_color(m), linewidth=1.2,
                    linestyle=(0, (2, 2)))
            ax.annotate(f"{m}: ~{slope:.0f} tokens per flag, about {fit_max:.0f} flags fit",
                        (0.99, 0.05 + 0.07 * (len(models) - 1 - n)), xycoords="axes fraction", fontsize=8,
                        color=model_color(m), ha="right", va="bottom", fontweight="bold")
        table += [[label(r["digest"]), m, x, int(r["prompt_tokens"]), int(r["output_tokens"]), y]
                  for x, y, r in pts]
    ax.axhline(limit, color=TEXT, linewidth=1.2, linestyle=(0, (4, 3)))
    ax.text(ax.get_xlim()[1], limit, f"limit {limit:,} ", ha="right", va="bottom", fontsize=8, color=TEXT)
    ax.set_ylim(0, limit * 1.12)
    ax.set_xlim(left=-0.3)
    ax.xaxis.get_major_locator().set_params(integer=True)
    ax.set_xlabel("Flags in the digest")
    ax.set_ylabel("Prompt + reply tokens")
    ax.set_title("Context use grows with the number of flags")
    ax.legend(**OUTSIDE)
    save(fig, "flags_vs_prompt", f"logs/llm_runs.csv and logs/pipeline_runs.csv, runs at {limit:,} context")
    write_table("flags_vs_prompt", ["capture", "model", "flags", "prompt_tokens", "output_tokens", "total"], table)


def blind(rows: list[dict], source: str) -> None:
    """Blind grading: replies with each kind of contradiction, and the overall rates."""
    if not rows:
        return
    models = [m for m in MODEL_COLORS if any(r["model"] == m for r in rows)]
    size = {m: sum(r["model"] == m for r in rows) for m in models}
    n = max(size.values())
    equal = len(set(size.values())) == 1
    names = {"wrong_figure": "Wrong or garbled figure", "total_as_sent_or_packets": "Total given as sent",
             "ranking": "Wrong ranking", "reversed": "Sent and received reversed",
             "flag_misdescribed": "Flag misdescribed", "flag_count": "Wrong number of flags",
             "gigabytes": "Megabytes written as gigabytes", "other": "Other"}
    count = {(t, m): sum(t in re.split(r"[;\s]+", r["error_types"]) for r in rows if r["model"] == m)
             for t in names for m in models}
    any_error = {m: sum(int(r["A_intrinsic_errors"]) > 0 for r in rows if r["model"] == m) for m in models}
    shown = [t for t in names if any(count[(t, m)] for m in models)]
    labels = ["Any error"] + [names[t] for t in shown]
    height = 0.8 / len(models)
    fig, ax = plt.subplots(figsize=(7, 0.55 * len(labels) + 1.3))
    for i, m in enumerate(models):
        vals = [any_error[m]] + [count[(t, m)] for t in shown]
        ys = [y + (i - (len(models) - 1) / 2) * height for y in range(len(labels))]
        ax.barh(ys, vals, height=height - 0.06, color=model_color(m),
                label=m if equal else f"{m} ({size[m]} replies)", edgecolor=SURFACE, linewidth=1)
        for y, v in zip(ys, vals):
            ax.text(v, y, f" {v}", va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(labels)), labels)
    ax.invert_yaxis()
    ax.set_xlim(0, n)
    ax.xaxis.get_major_locator().set_params(integer=True)
    ax.grid(axis="y", visible=False)
    ax.set_xlabel(f"Replies with this error, out of {n} per model" if equal else "Replies with this error")
    n = n if equal else " / ".join(str(size[m]) for m in models)
    ax.set_title("Errors found by blind grading")
    ax.legend(**OUTSIDE)
    save(fig, "blind_errors", f"output/{source}. Graded blind: the grader did not know which model wrote each reply. A reply can have several errors.")
    write_table("blind_errors", ["error_type", *models, "replies_per_model"],
                [["any_error", *(any_error[m] for m in models), n]]
                + [[t, *(count[(t, m)] for m in models), n] for t in names])


def flag_test(rows: list[dict], source: str) -> None:
    """Planned events on the live network: how many the rules flagged."""
    if not rows:
        return
    fig, ax = plt.subplots(figsize=(7, 0.45 * len(rows) + 1.2))
    for y, r in enumerate(rows):
        seen, hit = int(r["events_seen"]), int(r["events_flagged"])
        ax.barh(y, seen, height=0.55, color=GRID, label="Events seen" if y == 0 else None)
        ax.barh(y, hit, height=0.55, color="#6a4ce2", label="Events flagged" if y == 0 else None)
        note = " (correct: should not be flagged)" if r["expected_flag"] == "none" and hit == 0 else ""
        ax.text(seen, y, f" {hit} of {seen} flagged{note}", va="center", fontsize=8, color=TEXT)
    ax.set_yticks(range(len(rows)), [r["event"] for r in rows])
    ax.invert_yaxis()
    ax.set_xlim(0, max(int(r["events_seen"]) for r in rows) * 1.75)
    ax.set_xticks(range(max(int(r["events_seen"]) for r in rows) + 1))
    ax.grid(axis="y", visible=False)
    ax.set_xlabel("Planned events seen in the captures")
    ax.set_title("Live test of the flag rules")
    ax.legend(**OUTSIDE)
    save(fig, "flag_test", f"output/{source}. Events were counted from the captured traffic.")
    write_table("flag_test", list(rows[0]), [list(r.values()) for r in rows])


def newest_file(pattern: str) -> Path:
    return max(config.OUTPUT_DIR.glob(pattern), default=config.OUTPUT_DIR / "none.csv")


if __name__ == "__main__":
    GRAPHS_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Graphs -> {GRAPHS_DIR}")
    llm = read_csv(config.LOGS_DIR / "llm_runs.csv")
    if llm:
        speed(llm)
        context_use(llm)
    pipeline = read_csv(config.LOGS_DIR / "pipeline_runs.csv")
    stage_time(pipeline)
    flags_vs_prompt(llm, pipeline)
    scorecard(read_csv(config.OUTPUT_DIR / "scorecard_auto.csv"))
    budget(read_csv(config.LOGS_DIR / "context_budget.csv"))
    sweep(read_csv(config.LOGS_DIR / "context_sweep.csv"))
    graded = newest_file("blind_results_*.csv")
    blind(read_csv(graded), graded.name)
    tested = newest_file("flag_test_*.csv")
    flag_test(read_csv(tested), tested.name)
