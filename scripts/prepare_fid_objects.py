#!/usr/bin/env python3
"""Compile one reviewed cell and retain its exact pre-Ghidra object set.

This diagnostic deliberately stops before JVM startup.  It is intended for
process-isolated Ghidra oracles when a production analysis stage times out.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import time

from fidb_poc.adapters import detect_project
from fidb_poc.config import load_configuration, select_configuration
from fidb_poc.c_width import compile_c_width, materialize_width_configuration
from fidb_poc.pipeline import (
    build_library,
    download_library,
    extract_source,
    prepare_build_inputs,
)
from fidb_poc.source_packs import MANAGED_SOURCE_DOWNLOADS
from fidb_poc.toolchain_packs import (
    load_toolchain_pack_catalog,
    resolve_toolchain_profile,
)
from fidb_poc.width_batch import load_width_batch


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compile one exact reviewed cell without starting Ghidra."
    )
    parser.add_argument("--project-root", type=Path, default=Path.cwd())
    parser.add_argument("--library", required=True)
    parser.add_argument("--route", required=True)
    parser.add_argument("--treatment", required=True)
    parser.add_argument(
        "--width-batch",
        type=Path,
        help=(
            "reviewed width batch used to materialize versioned routes; plain "
            "worker.toml routes are used when omitted"
        ),
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build-jobs", type=int, default=4)
    arguments = parser.parse_args()

    root = arguments.project_root.expanduser().resolve()
    output = arguments.output.expanduser().resolve()
    if output.exists() or output.is_symlink():
        raise ValueError(f"diagnostic output already exists: {output}")
    output.mkdir(parents=True)

    if arguments.width_batch is None:
        configuration = load_configuration(
            root / "worker.toml", request_override=(arguments.library,)
        )
    else:
        catalog = load_toolchain_pack_catalog(root)
        batch = load_width_batch(
            root,
            arguments.width_batch,
            _toolchain_catalog=catalog,
        )
        width = compile_c_width(
            root,
            Path(str(batch["authorities"]["width"])).stem,
            _catalog=catalog,
        )
        route_plan = resolve_toolchain_profile(
            root,
            str(width["toolchain_profile"]),
            _catalog=catalog,
        )
        configuration = materialize_width_configuration(
            root,
            arguments.library,
            route_plan,
            _catalog=catalog,
        )
    configuration = select_configuration(
        configuration,
        route_ids=(arguments.route,),
        treatment_ids=(arguments.treatment,),
        profile=None,
    )
    if not (
        len(configuration.libraries)
        == len(configuration.routes)
        == len(configuration.treatments)
        == 1
    ):
        raise ValueError("diagnostic selection must resolve to exactly one cell")
    library = configuration.libraries[0]
    route = configuration.routes[0]
    treatment = configuration.treatments[0]

    work = output / "work"
    sources = work / "sources"
    logs = work / "logs"
    downloads = root / MANAGED_SOURCE_DOWNLOADS
    started_ns = time.monotonic_ns()
    build_inputs = prepare_build_inputs(
        library,
        downloads,
        sources / "build-inputs",
        content_addressed=True,
    )
    archive = download_library(library, downloads, content_addressed=True)
    source = extract_source(library, archive, sources, verified=True)
    detection = detect_project(library, source)
    record, objects = build_library(
        library,
        route,
        treatment,
        detection,
        source,
        work,
        logs,
        build_inputs=build_inputs,
        build_jobs_per_cell=arguments.build_jobs,
    )
    if record.status != "built" or not objects:
        raise RuntimeError(
            f"reviewed cell did not produce analysis objects: {record.status}: "
            f"{record.error}"
        )

    document = {
        "schema_version": "fidb-pre-ghidra-object-set/v1",
        "library": library.identifier,
        "route": route.id,
        "treatment": treatment.id,
        "elapsed_ns": time.monotonic_ns() - started_ns,
        "record": asdict(record),
        "objects": [
            {
                "position": index,
                "path": str(path.relative_to(output)),
                "name": path.name,
                "bytes": path.stat().st_size,
                "sha256": _sha256(path),
            }
            for index, path in enumerate(objects, start=1)
        ],
    }
    manifest = output / "objects.json"
    manifest.write_text(
        json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "elapsed_ns": document["elapsed_ns"],
                "library": document["library"],
                "manifest": str(manifest),
                "object_count": len(objects),
                "record": record.status,
                "route": document["route"],
                "treatment": document["treatment"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
