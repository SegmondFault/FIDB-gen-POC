#!/usr/bin/env python3
"""Build the repeatability study figures and executed presentation notebook.

The notebook deliberately consumes only the compact canonical release files. Its
cached outputs make the notebook readable without executing code, while its code
cells remain rerunnable from anywhere inside this repository.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import os
import tempfile
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = ROOT / "data" / "canonical"
COHORT_CSV = CANONICAL / "cohort_summary.csv"
RESULT_JSON = CANONICAL / "result.json"
FIGURES = ROOT / "figures"
NOTEBOOK = ROOT / "notebook" / "FID_Production_Repeatability_Study.ipynb"

COHORT_ORDER = [
    "mips_negative_control",
    "expat_fresh_analysis_default_pool",
    "xmltok_fresh_analysis_default_pool",
    "expat_frozen_project_population",
    "xmltok_fresh_analysis_pool2",
]

COHORT_LABELS = {
    "mips_negative_control": "MIPS control\nfresh analysis",
    "expat_fresh_analysis_default_pool": "Expat (8 objects)\nfresh analysis, pool 10",
    "xmltok_fresh_analysis_default_pool": "xmltok.o\nfresh analysis, pool 10",
    "expat_frozen_project_population": "Expat frozen project\npopulation only",
    "xmltok_fresh_analysis_pool2": "xmltok.o\nfresh analysis, pool 2",
}


def _int(value: str | None) -> int | None:
    if value is None or value.strip() == "":
        return None
    return int(value)


def _float(value: str | None) -> float | None:
    if value is None or value.strip() == "":
        return None
    return float(value)


def _read_inputs() -> tuple[list[dict[str, str]], dict[str, Any]]:
    with COHORT_CSV.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    with RESULT_JSON.open(encoding="utf-8") as handle:
        result = json.load(handle)

    required = {
        "cohort_id",
        "runs",
        "distinct_tuple_sets",
        "distinct_fidb",
        "distinct_fidbf",
        "all_run_tuple_intersection",
        "all_run_tuple_union",
        "all_run_tuple_jaccard",
        "mean_wall_seconds",
        "l3_signature_population",
        "l4_native_fid_semantics",
        "l5_storage_container",
        "l6_detector_outcome",
        "l7_truth_quality",
    }
    actual = set(rows[0]) if rows else set()
    missing = sorted(required - actual)
    if missing:
        raise ValueError(f"cohort_summary.csv is missing columns: {missing}")

    indexed = {row["cohort_id"]: row for row in rows}
    absent = [cohort_id for cohort_id in COHORT_ORDER if cohort_id not in indexed]
    if absent:
        raise ValueError(f"cohort_summary.csv is missing cohorts: {absent}")
    if not isinstance(result, dict):
        raise ValueError("result.json must contain a JSON object")
    return [indexed[cohort_id] for cohort_id in COHORT_ORDER], result


def _all_run_ratio(row: dict[str, str]) -> float:
    value = _float(row.get("all_run_tuple_jaccard"))
    if value is None:
        intersection = _int(row.get("all_run_tuple_intersection"))
        union = _int(row.get("all_run_tuple_union"))
        if intersection is not None and union:
            value = intersection / union
    if value is None or not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError(f"invalid L3 all-run Jaccard for {row['cohort_id']}: {value}")
    return value


def _configure_matplotlib() -> Any:
    os.environ.setdefault(
        "MPLCONFIGDIR", str(Path(tempfile.gettempdir()) / "fid-repeatability-mpl-cache")
    )
    import matplotlib as mpl

    mpl.use("Agg")
    mpl.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titlesize": 15,
            "axes.labelsize": 11,
            "axes.edgecolor": "#4b5563",
            "axes.linewidth": 0.8,
            "xtick.color": "#374151",
            "ytick.color": "#111827",
            "text.color": "#111827",
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "svg.fonttype": "none",
            "svg.hashsalt": "fid-production-repeatability-study-v1",
        }
    )
    return mpl


def _save_figure(figure: Any, stem: Path) -> None:
    stem.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(
        stem.with_suffix(".png"),
        dpi=180,
        bbox_inches="tight",
        metadata={"Software": "FID production repeatability study"},
    )
    svg_path = stem.with_suffix(".svg")
    figure.savefig(
        svg_path,
        bbox_inches="tight",
        metadata={"Date": None, "Creator": "FID production repeatability study"},
    )
    # Matplotlib emits a space before some SVG newlines.  Normalize those
    # machine-generated lines so the release remains clean under Git's
    # whitespace gate as well as byte-for-byte reproducible.
    svg_path.write_text(
        "\n".join(line.rstrip() for line in svg_path.read_text().splitlines())
        + "\n",
        encoding="utf-8",
    )


def _plot_l3(rows: list[dict[str, str]], output_dir: Path) -> None:
    _configure_matplotlib()
    import matplotlib.pyplot as plt
    from matplotlib.patches import Patch
    from matplotlib.ticker import PercentFormatter

    exact_color = "#2563a6"
    changed_color = "#c45113"
    grid_color = "#d1d5db"

    values = [_all_run_ratio(row) for row in rows]
    exact = [_int(row.get("distinct_tuple_sets")) == 1 for row in rows]
    colors = [exact_color if is_exact else changed_color for is_exact in exact]
    hatches = ["" if is_exact else "///" for is_exact in exact]
    y = list(range(len(rows)))

    fig, ax = plt.subplots(figsize=(10.4, 6.3), constrained_layout=True)
    bars = ax.barh(y, values, color=colors, height=0.62)
    for bar, hatch in zip(bars, hatches, strict=True):
        bar.set_hatch(hatch)
    ax.set_yticks(y, [COHORT_LABELS[row["cohort_id"]] for row in rows])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.08)
    ax.xaxis.set_major_formatter(PercentFormatter(1.0))
    ax.set_xlabel("Tuples present in every run / tuples present in any run")
    ax.set_title(
        "Fresh analysis changed exported L3 signature populations",
        loc="left",
        pad=18,
        fontweight="bold",
    )
    ax.text(
        0,
        1.015,
        "Fixed inputs within each cohort; the ratio is a repeatability envelope, not recall.",
        transform=ax.transAxes,
        color="#4b5563",
        va="bottom",
    )
    ax.xaxis.grid(True, color=grid_color, linewidth=0.7)
    ax.set_axisbelow(True)
    ax.spines[["top", "right", "left"]].set_visible(False)
    ax.tick_params(axis="y", length=0, pad=10)

    for bar, row, value, is_exact in zip(bars, rows, values, exact, strict=True):
        intersection = _int(row.get("all_run_tuple_intersection"))
        union = _int(row.get("all_run_tuple_union"))
        counts = (
            f"{intersection}/{union}" if intersection is not None and union else "n/a"
        )
        status = "exact L3 repeat" if is_exact else "different L3 populations"
        ax.text(
            min(value + 0.018, 1.015),
            bar.get_y() + bar.get_height() / 2,
            f"{value:.1%}  ({counts})",
            va="center",
            ha="left",
            fontweight="bold",
        )
        ax.text(
            0.012,
            bar.get_y() + bar.get_height() / 2,
            f"n={row['runs']} · {status}",
            color="white",
            va="center",
            ha="left",
            fontsize=8.5,
            fontweight="bold",
        )

    ax.legend(
        handles=[
            Patch(facecolor=exact_color, label="One exact L3 tuple set across runs"),
            Patch(
                facecolor=changed_color,
                hatch="///",
                label="Different L3 tuple sets across runs",
            ),
        ],
        loc="lower center",
        bbox_to_anchor=(0.5, -0.24),
        ncol=2,
        frameon=False,
    )
    fig.text(
        0.01,
        0.005,
        "L3 = canonical five-field exported signature tuples. Native relationships, query outcomes, precision and recall are outside this metric.",
        color="#4b5563",
        fontsize=8.5,
    )
    _save_figure(fig, output_dir / "l3-repeatability-by-cohort")
    plt.close(fig)


def _plot_viability(output_dir: Path) -> None:
    _configure_matplotlib()
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch

    measured = "#2563a6"
    unknown = "#6b7280"
    caution = "#c45113"
    soft_blue = "#e8f1fa"
    soft_gray = "#f3f4f6"
    soft_orange = "#fdf0e8"
    ink = "#111827"

    fig, ax = plt.subplots(figsize=(12.2, 7.1), constrained_layout=True)
    ax.set_xlim(0, 12.2)
    ax.set_ylim(0, 7.1)
    ax.axis("off")
    ax.text(
        0.15,
        6.82,
        "Project viability is conditional on the claim FID is asked to support",
        fontsize=15,
        fontweight="bold",
        va="top",
    )
    ax.text(
        0.15,
        6.48,
        "This pilot measured repeatability at L3 and storage bytes at L5—not native matches or truth-based coverage.",
        color="#4b5563",
        va="top",
    )

    ax.text(0.2, 5.95, "Evidence boundary", fontsize=11, fontweight="bold")
    levels = [
        (
            "L3",
            "Signature population",
            "Measured",
            "fresh analysis differed; frozen population repeated",
            measured,
            soft_blue,
        ),
        (
            "L4",
            "Native FID semantics",
            "Untested",
            "relationships and scoring are absent from the ledger",
            unknown,
            soft_gray,
        ),
        (
            "L5",
            "Storage container",
            "Measured",
            ".fidb/.fidbf bytes differed across repeated builds",
            measured,
            soft_blue,
        ),
        (
            "L6",
            "Detector outcome",
            "Untested",
            "no fixed native query suite was run against every candidate",
            unknown,
            soft_gray,
        ),
        (
            "L7",
            "Truth quality",
            "Untested",
            "incremental precision and recall were not measured",
            unknown,
            soft_gray,
        ),
    ]
    y = 5.45
    for level, name, state, detail, color, fill in levels:
        box = FancyBboxPatch(
            (0.2, y - 0.48),
            5.55,
            0.72,
            boxstyle="round,pad=0.015,rounding_size=0.035",
            linewidth=0,
            facecolor=fill,
        )
        ax.add_patch(box)
        ax.text(0.38, y - 0.12, level, color=color, fontweight="bold", va="center")
        ax.text(0.88, y - 0.02, name, color=ink, fontweight="bold", va="center")
        ax.text(3.15, y - 0.02, state, color=color, fontweight="bold", va="center")
        ax.text(0.88, y - 0.28, detail, color="#4b5563", fontsize=8.5, va="center")
        y -= 0.9

    ax.text(6.15, 5.95, "Decision framing", fontsize=11, fontweight="bold")
    conditional = FancyBboxPatch(
        (6.15, 3.83),
        5.75,
        1.65,
        boxstyle="round,pad=0.04,rounding_size=0.07",
        linewidth=1.2,
        edgecolor=measured,
        facecolor=soft_blue,
    )
    ax.add_patch(conditional)
    ax.text(6.42, 5.2, "CONDITIONAL GO", color=measured, fontweight="bold", fontsize=12)
    ax.text(
        6.42,
        4.88,
        "FID as versioned positive evidence",
        color=ink,
        fontweight="bold",
    )
    ax.text(
        6.42,
        4.58,
        "• preserve and reuse the exact admitted artifact\n"
        "• allow abstention / no conclusion\n"
        "• admit strata only after native-query and truth gates",
        color=ink,
        va="top",
        linespacing=1.45,
    )

    not_supported = FancyBboxPatch(
        (6.15, 1.7),
        5.75,
        1.65,
        boxstyle="round,pad=0.04,rounding_size=0.07",
        linewidth=1.2,
        edgecolor=caution,
        facecolor=soft_orange,
    )
    ax.add_patch(not_supported)
    ax.text(
        6.42,
        3.07,
        "NOT VIABLE FOR FID ALONE",
        color=caution,
        fontweight="bold",
        fontsize=12,
    )
    ax.text(
        6.42,
        2.75,
        "Claims that require complete or negative evidence",
        color=ink,
        fontweight="bold",
    )
    ax.text(
        6.42,
        2.45,
        "• complete library-code coverage\n"
        "• proof of absence from a no-match\n"
        "• deterministic reconstruction from a recipe",
        color=ink,
        va="top",
        linespacing=1.45,
    )

    conclusion = FancyBboxPatch(
        (0.2, 0.35),
        11.7,
        0.82,
        boxstyle="round,pad=0.03,rounding_size=0.05",
        linewidth=0,
        facecolor=soft_gray,
    )
    ax.add_patch(conclusion)
    ax.text(
        0.45,
        0.9,
        "Can library code be missed?",
        fontweight="bold",
        va="center",
    )
    ax.text(
        2.95,
        0.9,
        "Yes in current truth studies; L3 drift adds an unquantified additional path.",
        va="center",
    )
    ax.text(
        0.45,
        0.58,
        "The next viability gate is a fixed, relationship-complete native query suite with independent all-truth denominators.",
        color="#4b5563",
        fontsize=9,
        va="center",
    )
    _save_figure(fig, output_dir / "project-viability-evidence-boundary")
    plt.close(fig)


def _markdown_table(rows: Iterable[dict[str, str]]) -> str:
    lines = [
        "| Cohort | Runs | L3 intersection / union | Exact L3 repeat? | Distinct `.fidb` | Mean time |",
        "| --- | ---: | ---: | :---: | ---: | ---: |",
    ]
    for row in rows:
        intersection = _int(row.get("all_run_tuple_intersection"))
        union = _int(row.get("all_run_tuple_union"))
        ratio = _all_run_ratio(row)
        exact = "yes" if _int(row.get("distinct_tuple_sets")) == 1 else "no"
        label = COHORT_LABELS[row["cohort_id"]].replace("\n", " — ")
        mean_time = _float(row.get("mean_wall_seconds"))
        lines.append(
            f"| {label} | {row['runs']} | {intersection}/{union} ({ratio:.1%}) | "
            f"{exact} | {row['distinct_fidb']}/{row['runs']} | {mean_time:.3f} s |"
        )
    return "\n".join(lines)


def _markdown_cell(cell_id: str, source: str) -> dict[str, Any]:
    return {
        "cell_type": "markdown",
        "id": cell_id,
        "metadata": {},
        "source": source.strip().splitlines(keepends=True),
    }


def _code_cell(
    cell_id: str,
    source: str,
    execution_count: int,
    outputs: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "cell_type": "code",
        "execution_count": execution_count,
        "id": cell_id,
        "metadata": {},
        "outputs": outputs,
        "source": source.strip().splitlines(keepends=True),
    }


def _build_notebook(
    rows: list[dict[str, str]],
    result: dict[str, Any],
    figure_dir: Path,
    output: Path,
) -> None:
    schema_version = str(result.get("schema_version", "unlabelled"))
    status = str(result.get("status", "bounded study"))
    table = _markdown_table(rows)
    l3_svg = (figure_dir / "l3-repeatability-by-cohort.svg").read_text(encoding="utf-8")
    viability_svg = (figure_dir / "project-viability-evidence-boundary.svg").read_text(
        encoding="utf-8"
    )

    load_source = r"""
from pathlib import Path
import csv
import json


def find_study_root() -> Path:
    for path in [Path.cwd(), *Path.cwd().parents]:
        if (path / "data" / "canonical" / "cohort_summary.csv").is_file():
            return path
        candidate = path / "studies" / "fid-production-repeatability"
        if (candidate / "data" / "canonical" / "cohort_summary.csv").is_file():
            return candidate
    raise FileNotFoundError("Run this notebook from inside the study or repository.")


ROOT = find_study_root()
with (ROOT / "data" / "canonical" / "cohort_summary.csv").open(newline="", encoding="utf-8") as handle:
    cohorts = list(csv.DictReader(handle))
primary_ids = {
    "mips_negative_control",
    "expat_fresh_analysis_default_pool",
    "xmltok_fresh_analysis_default_pool",
    "expat_frozen_project_population",
    "xmltok_fresh_analysis_pool2",
}
cohorts = [row for row in cohorts if row["cohort_id"] in primary_ids]
with (ROOT / "data" / "canonical" / "result.json").open(encoding="utf-8") as handle:
    result = json.load(handle)

print(f"Loaded {len(cohorts)} primary canonical cohorts.")
print(f"Schema: {result.get('schema_version', 'unlabelled')}")
print(f"Status: {result.get('status', 'bounded study')}")
"""
    table_source = r"""
from IPython.display import Markdown, display

preferred = [
    "mips_negative_control",
    "expat_fresh_analysis_default_pool",
    "xmltok_fresh_analysis_default_pool",
    "expat_frozen_project_population",
    "xmltok_fresh_analysis_pool2",
]
labels = {
    "mips_negative_control": "MIPS control — fresh analysis",
    "expat_fresh_analysis_default_pool": "Expat (8 objects) — fresh analysis, pool 10",
    "xmltok_fresh_analysis_default_pool": "xmltok.o — fresh analysis, pool 10",
    "expat_frozen_project_population": "Expat frozen project — population only",
    "xmltok_fresh_analysis_pool2": "xmltok.o — fresh analysis, pool 2",
}
by_id = {row["cohort_id"]: row for row in cohorts}
lines = [
    "| Cohort | Runs | L3 intersection / union | Exact L3 repeat? | Distinct `.fidb` | Mean time |",
    "| --- | ---: | ---: | :---: | ---: | ---: |",
]
for cohort_id in preferred:
    row = by_id[cohort_id]
    ratio = float(row["all_run_tuple_jaccard"])
    exact = "yes" if int(row["distinct_tuple_sets"]) == 1 else "no"
    lines.append(
        f"| {labels[cohort_id]} | {row['runs']} | "
        f"{row['all_run_tuple_intersection']}/{row['all_run_tuple_union']} ({ratio:.1%}) | "
        f"{exact} | {row['distinct_fidb']}/{row['runs']} | "
        f"{float(row['mean_wall_seconds']):.3f} s |"
    )
display(Markdown("\n".join(lines)))
"""
    figure_one_source = r"""
from IPython.display import SVG, display

display(SVG(filename=str(ROOT / "figures" / "l3-repeatability-by-cohort.svg")))
"""
    figure_two_source = r"""
from IPython.display import SVG, display

display(SVG(filename=str(ROOT / "figures" / "project-viability-evidence-boundary.svg")))
"""

    notebook = {
        "cells": [
            _markdown_cell(
                "title-and-verdict",
                """
# FID production repeatability

**Question:** can fixed inputs reliably regenerate the same FID database, and
what does the answer mean for project viability?

## Bounded verdict

The project remains a **conditional go** if FID is treated as a versioned,
precision-oriented positive signal that may abstain. The current evidence does
not support complete library-code coverage, a sound negative conclusion from a
no-match, or deterministic regeneration from a recipe.

The pilot conclusively demonstrates exported-signature (L3) drift after fresh
analysis on the measured Expat fixture and byte-level storage (L5) drift across
repeated builds. It does **not** measure native FID relationships (L4), detector
decisions (L6), precision, or recall against independent truth (L7).
""",
            ),
            _code_cell(
                "load-canonical-release",
                load_source,
                1,
                [
                    {
                        "name": "stdout",
                        "output_type": "stream",
                        "text": [
                            f"Loaded {len(rows)} primary canonical cohorts.\n",
                            f"Schema: {schema_version}\n",
                            f"Status: {status}\n",
                        ],
                    }
                ],
            ),
            _markdown_cell(
                "canonical-results-heading",
                """
## Canonical cohort results

The L3 ratio is the size of the tuple-set intersection across every run divided
by the tuple-set union. It is a repeatability envelope, not a recall measure.
Pairwise comparisons are correlated; the independent unit is the fresh build.
""",
            ),
            _code_cell(
                "canonical-results-table",
                table_source,
                2,
                [
                    {
                        "data": {
                            "text/markdown": table,
                            "text/plain": table,
                        },
                        "metadata": {},
                        "output_type": "display_data",
                    }
                ],
            ),
            _markdown_cell(
                "l3-figure-heading",
                """
## What repeated at L3

Fresh Expat analysis produced different canonical tuple populations despite
fixed inputs and invariant aggregate counts. Isolating `xmltok.o` reproduced the
effect, while repopulating from one frozen analyzed project repeated the exact
ledger in every run. Reducing the analysis pool to two threads did not cure the
effect.
""",
            ),
            _code_cell(
                "l3-figure",
                figure_one_source,
                3,
                [
                    {
                        "data": {
                            "image/svg+xml": l3_svg,
                            "text/plain": "L3 repeatability by canonical cohort",
                        },
                        "metadata": {},
                        "output_type": "display_data",
                    }
                ],
            ),
            _markdown_cell(
                "viability-heading",
                """
## What this means for viability

Earlier truth-based studies already measured sub-100% recall, so some library
code is missed within those scopes. The observed L3 drift is a plausible
additional route to a missed library function, but the experiment did not run
the same relationship-complete native query suite against every candidate. It
therefore cannot say how often a changed tuple becomes a changed match—or that
every target necessarily loses coverage.
""",
            ),
            _code_cell(
                "viability-figure",
                figure_two_source,
                4,
                [
                    {
                        "data": {
                            "image/svg+xml": viability_svg,
                            "text/plain": "Project viability and evidence boundary",
                        },
                        "metadata": {},
                        "output_type": "display_data",
                    }
                ],
            ),
            _markdown_cell(
                "method-and-next-gate",
                """
## Method boundary and next gate

Each cohort used fresh processes and isolated runtime homes. The primary Expat
arm fixed eight retained objects; the isolation arm fixed one retained
`xmltok.o`. Canonical comparison used the five exported fields `language`,
`full_hash`, `specific_hash`, `specific_hash_additional_size`, and
`code_unit_size`. Raw `.fidb` and `.fidbf` hashes were evaluated separately.

The production-safe containment today is to preserve and reuse the exact sealed
artifact set that passed admission. A frozen analyzed project is a useful L3
regeneration aid for this fixture, not yet a substitute for the admitted
artifact or proof of native semantic equivalence.

The next project-level viability gate is a fixed, relationship-complete native
query suite with independent all-truth denominators. It must report eligibility,
hashability, reference coverage, no-match and ambiguity rates, conditional
returned-match accuracy, end-to-end recall, and negative false-positive rates by
admission stratum. Until then, stability is not a proxy for coverage or quality.
""",
            ),
        ],
        "metadata": {
            "kernelspec": {
                "display_name": "Python 3",
                "language": "python",
                "name": "python3",
            },
            "language_info": {"name": "python", "version": "3"},
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(notebook, indent=1, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def _build(output_root: Path) -> list[Path]:
    rows, result = _read_inputs()
    figure_dir = output_root / "figures"
    notebook_path = output_root / "notebook" / NOTEBOOK.name
    _plot_l3(rows, figure_dir)
    _plot_viability(figure_dir)
    _build_notebook(rows, result, figure_dir, notebook_path)
    return [
        figure_dir / "l3-repeatability-by-cohort.png",
        figure_dir / "l3-repeatability-by-cohort.svg",
        figure_dir / "project-viability-evidence-boundary.png",
        figure_dir / "project-viability-evidence-boundary.svg",
        notebook_path,
    ]


def _check() -> None:
    expected = [
        FIGURES / "l3-repeatability-by-cohort.png",
        FIGURES / "l3-repeatability-by-cohort.svg",
        FIGURES / "project-viability-evidence-boundary.png",
        FIGURES / "project-viability-evidence-boundary.svg",
        NOTEBOOK,
    ]
    with tempfile.TemporaryDirectory(prefix="fid-repeatability-notebook-") as tmp:
        actual = _build(Path(tmp))
        mismatches = [
            target.relative_to(ROOT)
            for target, generated in zip(expected, actual, strict=True)
            if not target.is_file() or target.read_bytes() != generated.read_bytes()
        ]
    if mismatches:
        raise SystemExit(f"generated presentation artifacts differ: {mismatches}")
    print("Presentation artifacts are deterministic and current.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Rebuild in a temporary directory and compare with checked-in outputs.",
    )
    args = parser.parse_args()
    if args.check:
        _check()
        return
    outputs = _build(ROOT)
    for output in outputs:
        print(output.relative_to(ROOT))


if __name__ == "__main__":
    main()
