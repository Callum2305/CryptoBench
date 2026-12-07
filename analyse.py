"""
Cryptography Year 3, Project: Cryptobench
C00306572 Callum Matthews

Last updated: 01/12/26

Makes the tables and plots for the report from the raw.csv that
my_project.py writes.

Usage: python analyse.py results/run-1 --label "usual machine"

Everything is written next to raw.csv: one CSV file per table, and each
plot as PNG and PDF.  Times are in milliseconds.


AI assistance in writing code in Visual Studio Code.
"""

import argparse
import csv
import math
import os
import statistics

import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter, LogLocator, NullLocator

PART_TITLES = {
    "kem": "Key establishment",
    "signature": "Digital signatures",
    "aead": "Authenticated encryption",
}
OPERATIONS = {
    "kem": ["keygen", "encapsulate", "decapsulate"],
    "signature": ["keygen", "sign", "verify"],
    "aead": ["encrypt", "decrypt"],
}

# Colours from a colour-blind-safe palette, checked against a white page.
# Aqua and yellow are light on white, so every plot keeps a legend and the
# lines also differ by marker shape.
COLOURS = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100"]
MARKERS = ["o", "s", "^", "D"]
INK = "#0b0b0b"
SECONDARY_INK = "#52514e"
GRID = "#e1e0d9"
AXIS = "#c3c2b7"


# Statistics


def read_runs(path):
    """Collects the times of each measurement from raw.csv, leaving out the
    warm-up (run 0).  Measurements keep the order they were made in."""
    runs = {}
    with open(path, newline="") as file:
        for row in csv.DictReader(file):
            key = (row["part"], row["algorithm"], row["operation"], int(row["message_bytes"]))
            times = runs.setdefault(key, [])
            if int(row["run"]) > 0:
                times.append(int(row["nanoseconds"]))
    return runs


def summarise(runs):
    """Returns the median and interquartile range (IQR) of each measurement,
    in milliseconds."""
    stats = {}
    for key, times in runs.items():
        _, algorithm, operation, _ = key
        expected = 20 if operation == "keygen" and algorithm.startswith("RSA") else 100
        if len(times) != expected:
            print(f"Warning: {algorithm} {operation} has {len(times)} runs, expected {expected}")
        # Quartiles from statistics.quantiles with n=4; the IQR is Q3 - Q1.
        q1, _, q3 = statistics.quantiles(times, n=4)
        stats[key] = (statistics.median(times) / 1e6, (q3 - q1) / 1e6)
    return stats


def algorithms(stats, part):
    """The algorithms of one part, in the order they were measured."""
    return list(dict.fromkeys(key[1] for key in stats if key[0] == part))


def message_lengths(stats):
    return sorted({key[3] for key in stats if key[0] == "aead"})


# Tables


def sig_figs(value, figures=3):
    """Formats a time to three significant figures, without scientific notation."""
    if value == 0:
        return "0"
    decimals = figures - 1 - math.floor(math.log10(abs(value)))
    value = round(value, decimals)
    # Rounding can carry into the next power of ten, as when 9.996 becomes 10.0.
    decimals = figures - 1 - math.floor(math.log10(abs(value)))
    return f"{value:.{max(decimals, 0)}f}"


def operation_table(stats, part):
    """One row per algorithm, with the median and IQR of each operation
    (the tables of Parts 2 and 3)."""
    header = ["Algorithm"]
    for operation in OPERATIONS[part]:
        header += [f"{operation} median", f"{operation} IQR"]
    rows = []
    for algorithm in algorithms(stats, part):
        row = [algorithm]
        for operation in OPERATIONS[part]:
            median, iqr = stats[(part, algorithm, operation, 0)]
            row += [sig_figs(median), sig_figs(iqr)]
        rows.append(row)
    return header, rows


def aead_table(stats):
    """One row per algorithm and message length (the table of Part 4)."""
    header = ["Algorithm", "Message (B)"]
    for operation in OPERATIONS["aead"]:
        header += [f"{operation} median", f"{operation} IQR"]
    rows = []
    for algorithm in algorithms(stats, "aead"):
        for length in message_lengths(stats):
            row = [algorithm, f"{length:,}"]
            for operation in OPERATIONS["aead"]:
                median, iqr = stats[("aead", algorithm, operation, length)]
                row += [sig_figs(median), sig_figs(iqr)]
            rows.append(row)
    return header, rows


def write_tables(directory, tables):
    """Writes each table to its own CSV file."""
    for part, (header, rows) in tables.items():
        with open(os.path.join(directory, f"{part}_table.csv"), "w", newline="") as file:
            writer = csv.writer(file, lineterminator="\n")
            writer.writerow(header)
            writer.writerows(rows)


# Plots


def plain_number(value, _position=None):
    """Labels log-axis ticks 0.01, 0.1, 1, 10, 1,000 rather than as powers of ten."""
    if value <= 0:
        return ""
    if value >= 1:
        return f"{value:,.0f}"
    return f"{value:.{-math.floor(math.log10(value))}f}"


def decade_limits(values):
    """Log-axis limits at whole powers of ten, leaving room under the smallest value."""
    low = 10 ** math.floor(math.log10(min(values) / 2))
    high = 10 ** math.ceil(math.log10(max(values) * 1.5))
    return low, high


def style_axes(ax, title, legend_columns):
    """A hairline grid behind the data, light axes, and the legend in one row
    under the title."""
    ax.set_title(title, loc="left", color=INK, fontsize=12, pad=30)
    ax.legend(
        loc="lower left",
        bbox_to_anchor=(0, 1.0),
        ncols=legend_columns,
        frameon=False,
        fontsize=9,
        labelcolor=INK,
    )
    ax.set_axisbelow(True)
    ax.grid(axis="y", which="major", color=GRID, linewidth=0.8)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(AXIS)
    ax.tick_params(which="both", color=AXIS, labelcolor=SECONDARY_INK, labelsize=9)
    ax.yaxis.set_major_locator(LogLocator(base=10))
    ax.yaxis.set_major_formatter(FuncFormatter(plain_number))


def save(fig, directory, name):
    fig.tight_layout()
    for extension in ("png", "pdf"):
        fig.savefig(os.path.join(directory, f"{name}.{extension}"), dpi=200, facecolor="white")
    plt.close(fig)


def plot_operations(stats, part, label, directory):
    """A group of bars per algorithm, one bar per operation, on a logarithmic
    time axis (the plots of Parts 2 and 3)."""
    names = algorithms(stats, part)
    operations = OPERATIONS[part]
    width, gap = 0.22, 0.03
    fig, ax = plt.subplots(figsize=(8, 4.8))

    all_medians = []
    for i, operation in enumerate(operations):
        # Centre each group of bars on its algorithm, with a small gap between bars.
        offset = (i - (len(operations) - 1) / 2) * (width + gap)
        medians = [stats[(part, name, operation, 0)][0] for name in names]
        all_medians += medians
        positions = [x + offset for x in range(len(names))]
        ax.bar(positions, medians, width, color=COLOURS[i], label=operation)

    ax.set_yscale("log")
    ax.set_ylim(*decade_limits(all_medians))
    ax.set_xticks(range(len(names)), names, rotation=30, ha="right", rotation_mode="anchor")
    ax.set_ylabel("Median time (ms, log scale)", color=INK)
    style_axes(ax, f"{PART_TITLES[part]}: median time of each operation ({label})", len(operations))
    save(fig, directory, part)


def plot_aead(stats, label, directory):
    """Median encrypt time against message length, one line per algorithm,
    with both axes logarithmic (the plot of Part 4)."""
    lengths = message_lengths(stats)
    names = algorithms(stats, "aead")
    fig, ax = plt.subplots(figsize=(8, 4.8))

    all_medians = []
    for i, name in enumerate(names):
        medians = [stats[("aead", name, "encrypt", length)][0] for length in lengths]
        all_medians += medians
        ax.plot(
            lengths,
            medians,
            color=COLOURS[i],
            marker=MARKERS[i],
            label=name,
            linewidth=1.5,
            markersize=7,
            markeredgecolor="white",
            markeredgewidth=1.5,
            solid_joinstyle="round",
            solid_capstyle="round",
        )

    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(lengths[0] / 1.6, lengths[-1] * 1.6)
    ax.set_ylim(*decade_limits(all_medians))
    ax.set_xticks(lengths, [f"{length:,}" for length in lengths])
    ax.xaxis.set_minor_locator(NullLocator())
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_xlabel("Message length (bytes, log scale)", color=INK)
    ax.set_ylabel("Median encrypt time (ms, log scale)", color=INK)
    style_axes(ax, f"{PART_TITLES['aead']}: median encrypt time ({label})", len(names))
    save(fig, directory, "aead")


def main():
    parser = argparse.ArgumentParser(description="Makes the report's tables and plots from raw.csv.")
    parser.add_argument("directory", help="the directory holding raw.csv, such as results/run-1")
    parser.add_argument("--label", help="names the environment in the titles, such as 'usual machine'")
    args = parser.parse_args()
    label = args.label or os.path.basename(os.path.normpath(args.directory))

    stats = summarise(read_runs(os.path.join(args.directory, "raw.csv")))
    tables = {
        "kem": operation_table(stats, "kem"),
        "signature": operation_table(stats, "signature"),
        "aead": aead_table(stats),
    }
    write_tables(args.directory, tables)
    plot_operations(stats, "kem", label, args.directory)
    plot_operations(stats, "signature", label, args.directory)
    plot_aead(stats, label, args.directory)
    print(f"Wrote the table CSV files and the plots to {args.directory}")


if __name__ == "__main__":
    main()
