from __future__ import annotations

from datetime import UTC, datetime, timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import tomllib
import unittest
from unittest.mock import patch

from fidb_poc import bsim_c10_preflight, bsim_queue_cli
from fidb_poc.bsim_c10_preflight import (
    C10PreflightError,
    _connect_sqlite_read_only,
    _fid_status_from_connection,
    _generation_intent,
    _plan_contract,
    _repository_builders,
    _stable_sqlite_status,
    canonical_sha256 as preflight_canonical_sha256,
    read_fid_queue_status,
    run_preflight,
    verify_plan_pins,
    verify_runtime_tree,
    verify_typed_canary,
    validate_preflight_receipt,
    sha256_file,
)
from fidb_poc.bsim_admission import (
    build_typed_canary_admission,
    canonical_sha256 as admission_canonical_sha256,
    ensure_typed_canary_admission,
)
from fidb_poc.coordinator import Coordinator
from fidb_poc.coordinator_config import QueueConfig
from fidb_poc.plan_request import queue_identity_digest
from fidb_poc.bsim_runtime import (
    BSimRuntimeError,
    HOST_OS_TCB_RESIDUAL,
    OUTER_UNSET_ENVIRONMENT,
    isolated_bsim_cli_command,
)
from scripts.plan_bsim_c10 import render_manifest

NOW = datetime(2026, 10, 12, 8, 45, tzinfo=UTC)
SELECTED_SHA = "a" * 64
C53_PLAN_SHA = "c" * 64
C53_MANIFEST_SHA = "d" * 64
C53_POPULATION_SHA = "e" * 64


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


class C10PreflightTests(unittest.TestCase):
    def test_manifest_population_accepts_exact_nine_library_projection(self) -> None:
        libraries = [
            "openssl",
            "sqlite",
            "xz",
            "zstd",
            "pcre2",
            "lz4",
            "gettext",
            "nghttp2",
            "readline",
            "gmp",
        ]
        selected = libraries[1:]
        manifest = {
            "libraries": [
                {
                    "library_id": library,
                    "workload_stratum_id": f"c10-{library}",
                    "cell_count": 222,
                }
                for library in libraries
            ],
            "counts": {
                "libraries": 10,
                "work_items": 2_220,
                "production_cells": 1_998,
                "canary_chunks": 9,
                "production_chunks": 9,
                "chunks": 18,
            },
            "production_scope": {
                "schema_version": "fidb-bsim-production-scope/v1",
                "mode": "ordered-library-subset",
                "selected_libraries": selected,
                "excluded_libraries": ["openssl"],
                "production_cells": 1_998,
            },
            "chunks": {
                "canary_chunks": [
                    {"library_id": library} for library in selected
                ],
                "production_chunks": [
                    {"library_id": library} for library in selected
                ],
            },
        }

        scope = bsim_c10_preflight._validate_manifest_population(manifest)

        self.assertEqual(9, scope["libraries"])
        self.assertEqual(1_998, scope["jobs"])

    def test_manifest_population_rejects_stale_ten_canary_projection(self) -> None:
        manifest = {
            "libraries": [
                {
                    "library_id": library,
                    "workload_stratum_id": f"c10-{library}",
                    "cell_count": 222,
                }
                for library in ("openssl", "sqlite")
            ],
            "counts": {
                "libraries": 10,
                "work_items": 2_220,
                "production_cells": 222,
                "canary_chunks": 10,
                "production_chunks": 1,
                "chunks": 11,
            },
            "production_scope": {
                "schema_version": "fidb-bsim-production-scope/v1",
                "mode": "ordered-library-subset",
                "selected_libraries": ["sqlite"],
                "excluded_libraries": ["openssl"],
                "production_cells": 222,
            },
            "chunks": {
                "canary_chunks": [{"library_id": "sqlite"}],
                "production_chunks": [{"library_id": "sqlite"}],
            },
        }

        with self.assertRaisesRegex(
            C10PreflightError, "production projection differs"
        ):
            bsim_c10_preflight._validate_manifest_population(manifest)

    def test_production_subset_qualification_scope_excludes_predecessor(self) -> None:
        manifest = {
            "libraries": [
                {
                    "library_id": "openssl",
                    "workload_stratum_id": "c10-openssl",
                    "cell_count": 2,
                },
                {
                    "library_id": "sqlite",
                    "workload_stratum_id": "c10-sqlite",
                    "cell_count": 2,
                },
            ],
            "counts": {"work_items": 4},
            "production_scope": {
                "schema_version": "fidb-bsim-production-scope/v1",
                "mode": "ordered-library-subset",
                "selected_libraries": ["sqlite"],
                "excluded_libraries": ["openssl"],
                "production_cells": 2,
            },
            "chunks": {
                "canary_chunks": [{"library_id": "sqlite"}],
                "production_chunks": [{"library_id": "sqlite"}],
            },
        }

        self.assertEqual(
            {
                "pairs": [("sqlite", "c10-sqlite")],
                "libraries": 1,
                "jobs": 2,
                "canary_chunks": 1,
                "production_chunks": 1,
                "chunks": 2,
            },
            bsim_c10_preflight._qualification_scope(manifest),
        )

    def test_successor_qualification_scope_is_only_the_admitted_stratum(self) -> None:
        manifest = {
            "libraries": [
                {"library_id": "openssl", "workload_stratum_id": "c10-openssl"},
                {"library_id": "sqlite", "workload_stratum_id": "c10-sqlite"},
            ],
            "work_items": [
                {
                    "source_cell_id": f"{library}-{ordinal}",
                    "library_id": library,
                    "workload_stratum_id": f"c10-{library}",
                }
                for library in ("openssl", "sqlite")
                for ordinal in (1, 2)
            ],
            "continuation": {
                "schema_version": "fidb-bsim-successor-continuation/v1",
                "selected_cells": 1,
                "source_cell_ids": ["openssl-2"],
            },
        }

        self.assertEqual(
            {
                "pairs": [("openssl", "c10-openssl")],
                "libraries": 1,
                "jobs": 2,
                "canary_chunks": 1,
                "production_chunks": 1,
                "chunks": 2,
            },
            bsim_c10_preflight._qualification_scope(manifest),
        )

    def test_prearm_worker_code_keys_match_the_sealed_worker(self) -> None:
        self.assertEqual(
            set(bsim_queue_cli._WORKER_CODE_PATHS),
            set(bsim_c10_preflight._WORKER_CODE_IDENTITY_KEYS),
        )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.intent = self.root / "bsim/backfill-c10-v1.intent.toml"
        self.intent.parent.mkdir(parents=True)
        self.intent.write_text("intent\n", encoding="utf-8")
        self.dispatch = self.root / "bsim/dispatch.toml"
        self.dispatch.write_text("schema_version = 'test'\n", encoding="utf-8")
        self.runtime = self.root / "var/fidb-bsim/campaign"
        self.report_root = self.root / "var/fidb-bsim/scheduled-c10-20261012"
        self.plan_path = self.root / "bsim/backfill-c10-v1.toml"
        self.manifest_path = self.runtime / "materialized-plan.json"
        self.c10_ledger = self.runtime / "work-ledger.sqlite3"
        self.c53_ledger = self.root / "var/fidb-bsim/c53.sqlite3"
        self.fid_ledger = self.root / "var/fidb-coordinator/ledger.sqlite3"
        self.output = self.report_root / "preflight.json"
        self.c10_ledger.parent.mkdir(parents=True, exist_ok=True)
        self.c10_ledger.write_bytes(b"test C10 ledger")
        self._create_c53_ledger(self.c53_ledger)
        self._create_fid_ledger(self.fid_ledger)

        outputs = {
            "runtime_root": "var/fidb-bsim/campaign",
            "work_ledger": "var/fidb-bsim/campaign/work-ledger.sqlite3",
            "coordinator_database": "var/fidb-bsim/campaign/coordinator.sqlite3",
            "materialized_manifest": "var/fidb-bsim/campaign/materialized-plan.json",
            "typed_canary_queue_authority": "bsim/typed-canary.queue.toml",
            "canary_root": "var/fidb-bsim/campaign/canaries",
            "production_root": "var/fidb-bsim/campaign/production",
            "qualification_root": "var/fidb-bsim/campaign/qualifications",
            "worker_resolution_root": "var/fidb-bsim/campaign/worker-resolutions",
            "report_root": "var/fidb-bsim/scheduled-c10-20261012",
            "object_root": "var/fidb-bsim/campaign/objects/sha256",
            "input_object_root": "var/fidb-bsim/campaign/inputs/sha256",
            "receipt_root": "var/fidb-bsim/campaign/receipts",
            "evidence_catalogue": "var/fidb-bsim/campaign/catalogue.sqlite3",
            "typed_canary_root": "var/fidb-bsim/campaign/typed-canary",
        }
        ordered = [
            "openssl",
            "sqlite",
            "xz",
            "zstd",
            "pcre2",
            "lz4",
            "gettext",
            "nghttp2",
            "readline",
            "gmp",
        ]
        lines = [
            'schema_version = "fidb-bsim-backfill-plan/v2"',
            'id = "c10-test"',
            'state = "approved-disarmed"',
            "portable_signatures_only = true",
            "postgresql_materialization = false",
            "",
            "[generation]",
            'intent = "bsim/backfill-c10-v1.intent.toml"',
            f'intent_sha256 = "{sha256_file(self.intent)}"',
            "",
            "[selection]",
            'source_authority = "sources/c-top10-v1.toml"',
            f'ordered_libraries = [{", ".join(json.dumps(row) for row in ordered)}]',
            "expected_libraries = 10",
            "expected_exact_cells = 2220",
            "expected_cells_per_library = 222",
            "",
            "[dispatch]",
            'path = "bsim/dispatch.toml"',
            f'sha256 = "{sha256_file(self.dispatch)}"',
            "",
            "[execution]",
            "hard_max_workers = 10",
            "production_workers = 10",
            "max_active_chunks = 1",
            "stop_on_first_failure = false",
            "require_idle_fid_ledger_before_arm = true",
            "require_historical_c53_ledger_disarmed = true",
            f'historical_c53_work_ledger = "{self.c53_ledger.relative_to(self.root).as_posix()}"',
            f'historical_c53_work_ledger_sha256 = "{sha256_file(self.c53_ledger)}"',
            'historical_c53_campaign_id = "c53"',
            f'historical_c53_expected_plan_digest = "{C53_PLAN_SHA}"',
            f'historical_c53_expected_manifest_digest = "{C53_MANIFEST_SHA}"',
            f'historical_c53_expected_source_population_digest = "{C53_POPULATION_SHA}"',
            f'main_fid_work_ledger = "{self.fid_ledger.relative_to(self.root).as_posix()}"',
            "",
            "[profile]",
            "",
            "[typed_canary]",
            'mode = "isolated-one-cell-prearm"',
            'selection = "minimum-program-count-among-exact-p95-canary-chunks"',
            'chunk_id = "canary-02-sqlite"',
            'library_id = "sqlite"',
            'workload_stratum_id = "c10-sqlite"',
            "expected_cells = 1",
            "expected_programs = 1",
            "max_workers = 1",
            "require_h2_round_trip = true",
            "required_before_production_arm = true",
            "counts_toward_stratum_qualification = false",
            "require_terminal_evidence = true",
            'systemd_unit = "fidb-bsim-typed-canary-v46.service"',
            "",
            "[catalogue]",
            'live_backend = "disabled-portable-signatures-only"',
            'live_materialization_state = "not-authorized"',
            "",
            "[outputs]",
            *[f"{key} = {json.dumps(value)}" for key, value in outputs.items()],
        ]
        self.plan_text = "\n".join(lines) + "\n"
        self.plan_path.write_text(self.plan_text, encoding="utf-8")

        self.libraries = [
            {
                "library_rank": rank,
                "library_id": library,
                "library_version": "1.0",
                "workload_stratum_id": f"c10-{library}",
                "cell_count": 222,
            }
            for rank, library in enumerate(ordered, start=1)
        ]
        canaries = [
            {
                "chunk_id": f"canary-{rank:02d}-{library}-000{rank}",
                "kind": "canary",
                "library_id": library,
                "workload_stratum_id": f"c10-{library}",
                "source_cell_ids": [f"{library}-canary"],
                "cell_count": 1,
            }
            for rank, library in enumerate(ordered, start=1)
        ]
        productions = [
            {
                "chunk_id": "production-01-openssl-0001",
                "kind": "production",
                "library_id": "openssl",
                "library_version": "1.0",
                "workload_stratum_id": "c10-openssl",
                "source_cell_ids": ["openssl-production"],
                "cell_count": 1,
                "program_count_min": 1,
                "program_count_max": 1,
            },
            {
                "chunk_id": "production-02-sqlite-0002",
                "kind": "production",
                "library_id": "sqlite",
                "library_version": "1.0",
                "workload_stratum_id": "c10-sqlite",
                "source_cell_ids": ["sqlite-production"],
                "cell_count": 1,
                "program_count_min": 1,
                "program_count_max": 1,
            },
        ]
        self.manifest = {
            "schema_version": "fidb-bsim-c10-materialized-work-plan/v1",
            "state": "materialized-disarmed",
            "campaign_id": "c10-test",
            "plan": {
                "path": "bsim/backfill-c10-v1.toml",
                "sha256": sha256_file(self.plan_path),
            },
            "selected_population_sha256": SELECTED_SHA,
            "counts": {
                "libraries": 10,
                "work_items": 2_220,
                "canary_chunks": 10,
                "production_chunks": 2,
                "chunks": 12,
            },
            "libraries": self.libraries,
            "chunks": {
                "canary_chunks": canaries,
                "production_chunks": productions,
            },
            "explicit_chunk_order": [
                *[row["chunk_id"] for row in canaries],
                *[row["chunk_id"] for row in productions],
            ],
        }
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        self.manifest_path.write_text(render_manifest(self.manifest), encoding="utf-8")
        self.qualifications = []
        for ordinal, library in enumerate(ordered, start=1):
            stratum = f"c10-{library}"
            receipt = self.runtime / f"qualifications/{stratum}.json"
            _write_json(receipt, {"stratum": stratum, "status": "pass"})
            self.qualifications.append(
                {
                    "library_id": library,
                    "workload_stratum_id": stratum,
                    "library_ordinal": ordinal,
                    "expected_jobs": 222,
                    "state": "qualified",
                    "receipt_sha256": sha256_file(receipt),
                    "qualified_at": NOW.isoformat(),
                }
            )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_generation_intent_comes_from_digest_bound_plan(self) -> None:
        successor = self.root / "bsim/successor.intent.toml"
        successor.write_text("successor intent\n", encoding="utf-8")
        plan = {
            "generation": {
                "intent": successor.relative_to(self.root).as_posix(),
                "intent_sha256": sha256_file(successor),
            }
        }

        self.assertEqual(successor, _generation_intent(self.root, plan))

        plan["generation"]["intent_sha256"] = "0" * 64
        with self.assertRaisesRegex(C10PreflightError, "intent digest changed"):
            _generation_intent(self.root, plan)

    def test_repository_builders_load_exact_reviewed_files_lazily(self) -> None:
        project_root = Path(__file__).resolve().parents[1]
        authority_path = project_root / "scripts/materialize_bsim_c10_authority.py"
        planner_path = project_root / "scripts/plan_bsim_c10.py"
        plan = {
            "execution": {
                "authority_generator": authority_path.relative_to(
                    project_root
                ).as_posix(),
                "authority_generator_sha256": sha256_file(authority_path),
                "work_materializer": planner_path.relative_to(project_root).as_posix(),
                "work_materializer_sha256": sha256_file(planner_path),
            }
        }
        build_authority, build_manifest, render = _repository_builders(
            project_root, plan
        )

        self.assertEqual(
            authority_path,
            Path(build_authority.__globals__["__file__"]).resolve(),
        )
        self.assertEqual(
            planner_path, Path(build_manifest.__globals__["__file__"]).resolve()
        )
        self.assertEqual(planner_path, Path(render.__globals__["__file__"]).resolve())

        plan["execution"]["work_materializer_sha256"] = "0" * 64
        with self.assertRaisesRegex(C10PreflightError, "materializer digest changed"):
            _repository_builders(project_root, plan)

    def test_repository_builders_verify_every_pin_before_execution(self) -> None:
        scripts = self.root / "scripts"
        scripts.mkdir()
        authority = scripts / "materialize_bsim_c10_authority.py"
        authority.write_text(
            "raise AssertionError('authority executed before all pins passed')\n",
            encoding="utf-8",
        )
        planner = scripts / "plan_bsim_c10.py"
        planner.write_text("# planner\n", encoding="utf-8")
        plan = {
            "execution": {
                "authority_generator": authority.relative_to(self.root).as_posix(),
                "authority_generator_sha256": sha256_file(authority),
                "work_materializer": planner.relative_to(self.root).as_posix(),
                "work_materializer_sha256": "0" * 64,
            }
        }

        with self.assertRaisesRegex(C10PreflightError, "materializer digest changed"):
            _repository_builders(self.root, plan)

    def test_v46_plan_contract_requires_sealed_runtime_boundary(self) -> None:
        plan = tomllib.loads(self.plan_text)
        plan["profile"] = {
            "source_git_commit": "a" * 40,
            "source_git_tree": "b" * 40,
            "source_revision_executable": "/usr/bin/git",
            "source_revision_executable_sha256": "c" * 64,
            "hardware_sensors_executable": "/usr/bin/sensors",
            "hardware_sensors_executable_sha256": "d" * 64,
            "systemctl_executable": "/usr/bin/systemctl",
            "systemctl_executable_sha256": "e" * 64,
            "ghidra_execution_root": "/srv/fidb/ghidra-12.2",
            "ghidra_execution_manifest_symlink_policy": (
                "reject-all-symlinks-and-special-files"
            ),
            "java_home": "/srv/fidb/jdk-25.0.5+8",
            "java_executable": "/srv/fidb/jdk-25.0.5+8/bin/java",
            "java_tool_options": "-Xms256m -Xmx4g -XX:ActiveProcessorCount=4",
            "java_vm_args": [],
            "java_active_processor_count": 4,
            "python_executable": ".venv/bin/python",
            "python_resolved_executable": "/usr/bin/python3.14",
            "python_stdlib_root": "/usr/lib/python3.14",
            "python_stdlib_required_absent_paths": ["/usr/lib/python314.zip"],
            "python_pycache_prefix": "/proc/fidb-bsim-disabled-pycache",
            "python_project_source": "src",
            "python_site_packages": ".venv/lib/python3.14/site-packages",
            "native_runtime_libraries": [
                {"role": role, "path": path, "sha256": "a" * 64}
                for role, path in (
                    ("libpython", "/usr/lib/libpython3.14.so.1.0"),
                    ("libsqlite3", "/usr/lib/libsqlite3.so.3.54.0"),
                    ("libcrypto", "/usr/lib/libcrypto.so.3"),
                    ("libzstd", "/usr/lib/libzstd.so.1.5.7"),
                )
            ],
            "zstd_executable": "/usr/bin/zstd",
            "zstd_shared_library_soname": "/usr/lib/libzstd.so.1",
            "host_os_tcb_residual": list(HOST_OS_TCB_RESIDUAL),
            "require_worker_cgroup_evidence": True,
        }

        _plan_contract(plan)

        plan["profile"]["java_tool_options"] = "-Xmx8g"
        with self.assertRaisesRegex(C10PreflightError, "sealed runtime boundary"):
            _plan_contract(plan)

        plan["profile"][
            "java_tool_options"
        ] = "-Xms256m -Xmx4g -XX:ActiveProcessorCount=4"
        plan["profile"]["java_executable"] = "/srv/fidb/other-jdk/bin/java"
        with self.assertRaisesRegex(C10PreflightError, "sealed runtime boundary"):
            _plan_contract(plan)

    def test_v46_plan_pins_bind_full_manifest_java_python_and_zstd(self) -> None:
        pins = self.root / "pins"
        pins.mkdir()
        common = pins / "common.bin"
        common.write_bytes(b"common pinned file\n")
        common_sha256 = sha256_file(common)
        execution_manifest = pins / "ghidra-execution.manifest"
        execution_manifest.write_bytes(b"manifest pinned file\n")
        execution_manifest_sha256 = sha256_file(execution_manifest)
        dispatch = self.root / "dispatch-pins.toml"
        dispatch.write_text("benchmark = []\n", encoding="utf-8")
        catalogue_builder = self.root / "scripts/build_bsim_capture_catalogue.py"
        catalogue_builder.parent.mkdir()
        catalogue_builder.write_bytes(b"catalogue builder\n")

        relative_common = common.relative_to(self.root).as_posix()
        plan = {
            "source_population": {
                "authority": relative_common,
                "authority_sha256": common_sha256,
                "safeguard_receipt": relative_common,
                "safeguard_receipt_sha256": common_sha256,
                "ledger_snapshot": relative_common,
                "ledger_snapshot_sha256": common_sha256,
                "population_sha256": "0" * 64,
            },
            "generation": {
                "intent": relative_common,
                "intent_sha256": common_sha256,
            },
            "selection": {
                "source_authority": relative_common,
                "source_authority_sha256": common_sha256,
            },
            "continuation": {
                "population_manifest": relative_common,
                "population_manifest_sha256": common_sha256,
                "population_sha256": "9" * 64,
            },
            "analysis_policy_bridge": {
                "path": relative_common,
                "sha256": common_sha256,
            },
            "dispatch": {
                "path": dispatch.relative_to(self.root).as_posix(),
                "sha256": sha256_file(dispatch),
            },
            "profile": {
                "ghidra_application_properties": relative_common,
                "ghidra_application_properties_sha256": common_sha256,
                "ghidra_runtime_manifest_object_key": relative_common,
                "ghidra_runtime_manifest_sha256": common_sha256,
                "bsim_jar": relative_common,
                "bsim_jar_sha256": common_sha256,
                "generic_jar": relative_common,
                "generic_jar_sha256": common_sha256,
                "decompiler_jar": relative_common,
                "decompiler_jar_sha256": common_sha256,
                "software_modeling_jar": relative_common,
                "software_modeling_jar_sha256": common_sha256,
                "base_jar": relative_common,
                "base_jar_sha256": common_sha256,
                "native_decompiler": relative_common,
                "native_decompiler_sha256": common_sha256,
                "configuration_path": relative_common,
                "configuration_sha256": common_sha256,
                "weights_path": relative_common,
                "weights_sha256": common_sha256,
                "bsim_launcher": relative_common,
                "bsim_launcher_sha256": common_sha256,
                "ghidra_execution_manifest_object_key": (
                    execution_manifest.relative_to(self.root).as_posix()
                ),
                "ghidra_execution_manifest_sha256": execution_manifest_sha256,
                "java_executable": relative_common,
                "java_executable_sha256": common_sha256,
                "python_venv_config": relative_common,
                "python_venv_config_sha256": common_sha256,
                "python_resolved_executable": relative_common,
                "python_executable_sha256": common_sha256,
                "java_home_manifest_object_key": relative_common,
                "java_home_manifest_sha256": common_sha256,
                "python_stdlib_manifest_object_key": relative_common,
                "python_stdlib_manifest_sha256": common_sha256,
                "python_site_packages_manifest_object_key": relative_common,
                "python_site_packages_manifest_sha256": common_sha256,
                "python_project_source_manifest_object_key": relative_common,
                "python_project_source_manifest_sha256": common_sha256,
                "source_revision_executable": relative_common,
                "source_revision_executable_sha256": common_sha256,
                "hardware_sensors_executable": relative_common,
                "hardware_sensors_executable_sha256": common_sha256,
                "systemctl_executable": relative_common,
                "systemctl_executable_sha256": common_sha256,
                "native_runtime_libraries": [
                    {
                        "role": role,
                        "path": relative_common,
                        "sha256": common_sha256,
                    }
                    for role in ("libpython", "libsqlite3", "libcrypto", "libzstd")
                ],
                "zstd_executable": relative_common,
                "zstd_executable_sha256": common_sha256,
                "exporter_sha256": common_sha256,
                "semantic_normalizer_sha256": common_sha256,
                "inventory_reconciler_sha256": common_sha256,
                "program_inventory_exporter_sha256": common_sha256,
                "capture_driver_sha256": common_sha256,
                "sealed_import_driver_sha256": common_sha256,
                "sealed_object_module_sha256": common_sha256,
                "capture_verifier_sha256": common_sha256,
                "catalogue_builder_sha256": sha256_file(catalogue_builder),
            },
            "execution": {
                key: relative_common
                for key in (
                    "evidence_module",
                    "program_inventory_exporter",
                    "capture_driver",
                    "catalogue_builder",
                    "sealed_import_driver",
                    "sealed_object_module",
                    "capture_verifier",
                )
            },
            "catalogue": {
                "evidence_schema": relative_common,
                "evidence_schema_sha256": common_sha256,
                "database_generation_schema": relative_common,
                "database_generation_schema_sha256": common_sha256,
            },
        }
        plan["execution"]["catalogue_builder"] = catalogue_builder.relative_to(
            self.root
        ).as_posix()
        for key in tuple(plan["execution"]):
            plan["execution"][f"{key}_sha256"] = sha256_file(
                self.root / plan["execution"][key]
            )

        result = verify_plan_pins(self.root, plan)

        binding_names = {row["name"] for row in result["bindings"]}
        self.assertTrue(
            {
                "profile.ghidra_execution_manifest_sha256",
                "profile.java_executable_sha256",
                "profile.python_venv_config_sha256",
                "profile.python_executable_sha256",
                "profile.java_home_manifest_sha256",
                "profile.python_stdlib_manifest_sha256",
                "profile.python_site_packages_manifest_sha256",
                "profile.python_project_source_manifest_sha256",
                "profile.source_revision_executable_sha256",
                "profile.hardware_sensors_executable_sha256",
                "profile.systemctl_executable_sha256",
                "profile.native_runtime_libraries[0]",
                "profile.zstd_executable_sha256",
                "profile.catalogue_builder_sha256",
                "execution.catalogue_builder_sha256",
                "continuation.population_manifest_sha256",
            }.issubset(binding_names)
        )
        for digest_key in (
            "exporter_sha256",
            "semantic_normalizer_sha256",
            "inventory_reconciler_sha256",
            "program_inventory_exporter_sha256",
            "capture_driver_sha256",
            "catalogue_builder_sha256",
            "sealed_import_driver_sha256",
            "sealed_object_module_sha256",
            "capture_verifier_sha256",
            "source_revision_executable_sha256",
            "hardware_sensors_executable_sha256",
            "systemctl_executable_sha256",
        ):
            with self.subTest(digest_key=digest_key):
                original_digest = plan["profile"][digest_key]
                plan["profile"][digest_key] = "0" * 64
                try:
                    with self.assertRaisesRegex(
                        C10PreflightError,
                        rf"profile\.{digest_key}",
                    ):
                        verify_plan_pins(self.root, plan)
                finally:
                    plan["profile"][digest_key] = original_digest
        execution_manifest.write_bytes(b"manifest drift\n")
        with self.assertRaisesRegex(
            C10PreflightError,
            "profile.ghidra_execution_manifest_sha256",
        ):
            verify_plan_pins(self.root, plan)

    def test_v46_runtime_rehash_uses_full_ghidra_execution_root(self) -> None:
        execution_root = self.root / "opt/ghidra"
        execution_root.mkdir(parents=True)
        expected = "a" * 64
        plan = {
            "profile": {
                "ghidra_execution_root": str(execution_root),
                "ghidra_execution_manifest_sha256": expected,
            }
        }
        observed = {"schema_version": "fidb-bsim-sealed-runtime/v1"}
        with patch(
            "fidb_poc.bsim_c10_preflight.validate_sealed_runtime_profile",
            return_value=observed,
        ) as validate:
            result = verify_runtime_tree(self.root, plan)

        self.assertEqual(observed, result)
        self.assertEqual(plan["profile"], validate.call_args.args[0])
        self.assertEqual(self.root, validate.call_args.args[1])
        with (
            patch(
                "fidb_poc.bsim_c10_preflight.validate_sealed_runtime_profile",
                side_effect=BSimRuntimeError("live Ghidra execution root changed"),
            ),
            self.assertRaisesRegex(C10PreflightError, "live Ghidra execution root"),
        ):
            verify_runtime_tree(self.root, plan)

    @staticmethod
    def _create_c53_ledger(path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            connection.executescript("""
                CREATE TABLE campaign (
                  campaign_id TEXT PRIMARY KEY,
                  schema_version TEXT NOT NULL,
                  plan_sha256 TEXT NOT NULL,
                  manifest_sha256 TEXT NOT NULL,
                  source_population_sha256 TEXT NOT NULL,
                  state TEXT NOT NULL,
                  created_at TEXT NOT NULL
                );
                CREATE TABLE chunk (chunk_id TEXT PRIMARY KEY, state TEXT NOT NULL);
                CREATE TABLE job (source_cell_id TEXT PRIMARY KEY, state TEXT NOT NULL);
                """)
            connection.execute(
                "INSERT INTO campaign VALUES (?,?,?,?,?,?,?)",
                (
                    "c53",
                    "fidb-bsim-work-ledger/v1",
                    C53_PLAN_SHA,
                    C53_MANIFEST_SHA,
                    C53_POPULATION_SHA,
                    "disarmed",
                    NOW.isoformat(),
                ),
            )
            connection.execute("INSERT INTO chunk VALUES ('done','complete')")
            connection.execute("INSERT INTO job VALUES ('done','complete')")
            connection.commit()
        finally:
            connection.close()

    @staticmethod
    def _create_fid_ledger(path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(path)
        try:
            connection.executescript("""
                CREATE TABLE coordinator_state (
                  singleton INTEGER PRIMARY KEY,
                  armed INTEGER NOT NULL,
                  paused INTEGER NOT NULL
                );
                CREATE TABLE batches (
                  batch_id TEXT PRIMARY KEY,
                  active INTEGER NOT NULL
                );
                CREATE TABLE jobs (
                  job_id TEXT PRIMARY KEY,
                  batch_id TEXT NOT NULL,
                  state TEXT NOT NULL,
                  active INTEGER NOT NULL
                );
                CREATE TABLE plans (plan_digest TEXT PRIMARY KEY);
                CREATE TABLE resolved_cells (
                  plan_digest TEXT NOT NULL,
                  cell_id TEXT NOT NULL,
                  cell_json TEXT NOT NULL,
                  PRIMARY KEY (plan_digest,cell_id)
                );
                CREATE TABLE coordinator_workload_identity (
                  singleton INTEGER PRIMARY KEY,
                  workload TEXT NOT NULL
                );
                INSERT INTO coordinator_state VALUES (1,0,1);
                INSERT INTO coordinator_workload_identity VALUES (1,'fid');
                """)
            connection.commit()
        finally:
            connection.close()

    def _c10_status(self) -> dict[str, object]:
        return {
            "schema_version": "fidb-bsim-c10-work-ledger-status/v2",
            "campaign": {
                "campaign_id": "c10-test",
                "state": "disarmed",
                "plan_sha256": sha256_file(self.plan_path),
                "manifest_sha256": sha256_file(self.manifest_path),
                "selected_population_sha256": SELECTED_SHA,
                "dispatch_sha256": sha256_file(self.dispatch),
                "expected_libraries": 10,
                "expected_jobs": 2_220,
                "expected_canary_chunks": 10,
                "expected_production_chunks": 2,
                "expected_chunks": 12,
                "preflight_receipt_sha256": None,
            },
            "chunks": {"complete": 10, "planned": 2},
            "jobs": {"complete": 10, "planned": 2_210},
            "qualifications": self.qualifications,
            "running_chunks": [],
            "next_chunk": {
                "chunk_id": "production-01-openssl-0001",
                "kind": "production",
                "library_id": "openssl",
                "workload_stratum_id": "c10-openssl",
                "state": "planned",
            },
        }

    @staticmethod
    def _c53_status() -> dict[str, object]:
        return {
            "schema_version": "fidb-bsim-work-ledger-status/v1",
            "campaign": {
                "campaign_id": "c53",
                "state": "disarmed",
                "plan_sha256": C53_PLAN_SHA,
                "manifest_sha256": C53_MANIFEST_SHA,
                "source_population_sha256": C53_POPULATION_SHA,
            },
            "chunks": {"complete": 1, "planned": 468},
            "jobs": {"complete": 5, "planned": 9_745},
            "running_chunks": [],
        }

    def _worker_receipt(self, *, sensor: bool = True) -> dict[str, object]:
        valid_until = NOW + timedelta(seconds=300)
        return {
            "schema_version": "fidb-bsim-c10-worker-resolution/v2",
            "status": "pass" if sensor else "blocked",
            "created_at": NOW.isoformat(),
            "valid_until": valid_until.isoformat(),
            "qualification": {
                "path": "var/fidb-bsim/campaign/qualifications/c10-openssl.json",
                "sha256": self.qualifications[0]["receipt_sha256"],
            },
            "resolved_workers": 1 if sensor else 0,
            "live_snapshot": {
                "logical_cpus": 64,
                "physical_cores": 32,
                "memory_available_bytes": 256 * 1024**3,
                "disk_free_bytes": 2 * 1024**4,
                "load1": 0.5,
                "cpu_temperature_c": 45.0 if sensor else None,
            },
            "limits": {"hard_max_workers": 10},
            "blockers": [] if sensor else ["cpu-temperature-unavailable"],
        }

    def _fid_status(self) -> dict[str, object]:
        return {
            "path": self.fid_ledger.relative_to(self.root).as_posix(),
            "sha256": sha256_file(self.fid_ledger),
            "status_sha256": "b" * 64,
            "status": {
                "status": "disarmed",
                "armed": False,
                "paused": True,
                "counts": {"queued": 0, "leased": 0, "running": 0, "failed": 0},
            },
        }

    def _run(
        self,
        *,
        output: Path | None = None,
        worker: dict | None = None,
        c53_ledger: Path | None = None,
        fid_ledger: Path | None = None,
        c53_status: dict[str, object] | None = None,
    ):
        with (
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_plan",
                return_value=self.plan_text,
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_manifest",
                return_value=render_manifest(self.manifest),
            ),
            patch("fidb_poc.bsim_c10_preflight.require_git_ignored"),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_plan_pins",
                return_value={"binding_count": 1, "bindings": []},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_runtime_tree",
                return_value={"manifest_sha256": "c" * 64, "files": 100},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_source_cache",
                return_value={
                    "summary": {
                        "selected_sources": 10,
                        "verified_cached_sources": 10,
                        "missing_or_broken_sources": 0,
                        "ready": True,
                    }
                },
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_typed_canary",
                return_value={"status": "pass", "production_admission_effect": "none"},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.c10_ledger_status",
                return_value=self._c10_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
                return_value=c53_status or self._c53_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.read_fid_queue_status",
                return_value=self._fid_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.resolve_from_files",
                return_value=worker or self._worker_receipt(),
            ),
        ):
            return run_preflight(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=c53_ledger or self.c53_ledger,
                fid_ledger=fid_ledger or self.fid_ledger,
                output=output or self.output,
                now=NOW,
            )

    def test_pass_receipt_binds_every_gate_and_is_create_only(self) -> None:
        receipt = self._run()

        self.assertEqual("pass", receipt["status"])
        self.assertEqual(300, receipt["validity_seconds"])
        self.assertEqual(
            [
                "generated-plan-recompute",
                "ignored-runtime-roots",
                "materialized-manifest-recompute",
                "plan-pinned-files",
                "full-runtime-rehash",
                "source-cache-10-of-10",
                "typed-coordinator-canary-pass",
                "c10-ledger-post-canary-state",
                "historical-c53-ledger-idle",
                "main-fid-queue-idle",
                "live-hardware-and-first-production-chunk",
            ],
            [row["gate"] for row in receipt["checks"]],
        )
        self.assertTrue(all(row["status"] == "pass" for row in receipt["checks"]))
        self.assertEqual(
            SELECTED_SHA, receipt["bindings"]["selected_population"]["sha256"]
        )
        self.assertEqual(
            self.c53_ledger.relative_to(self.root).as_posix(),
            receipt["bindings"]["historical_c53_ledger"]["path"],
        )
        self.assertEqual(
            self.fid_ledger.relative_to(self.root).as_posix(),
            receipt["bindings"]["fid_queue"]["path"],
        )
        worker_path = (
            self.root / receipt["bindings"]["worker_resolution"]["receipt"]["path"]
        )
        self.assertTrue(worker_path.is_file())
        self.assertEqual(receipt, json.loads(self.output.read_text(encoding="utf-8")))
        with self.assertRaisesRegex(C10PreflightError, "already exists"):
            self._run()

    def test_passing_receipt_is_recomputed_before_arm(self) -> None:
        receipt = self._run()
        worker_path = (
            self.root / receipt["bindings"]["worker_resolution"]["receipt"]["path"]
        )
        with (
            _PatchStack(self._base_patches()),
            patch(
                "fidb_poc.bsim_c10_preflight.c10_ledger_status",
                return_value=self._c10_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
                return_value=self._c53_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.validate_resolution_receipt",
                return_value={"resolved_workers": 10},
            ),
        ):
            validated = validate_preflight_receipt(
                project_root=self.root,
                receipt_path=self.output,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=self.c53_ledger,
                fid_ledger=self.fid_ledger,
                now=NOW,
            )
        self.assertEqual(receipt, validated["receipt"])
        self.assertEqual(worker_path, validated["worker_receipt"])

    def test_v46_qualification_terminal_gate_is_recomputed_before_arm(self) -> None:
        section = "\n".join(
            (
                "[qualification_execution]",
                'qualification_service_template = "operations/fidb-bsim-qualification-v46.service"',
                f'qualification_service_template_sha256 = "{"a" * 64}"',
                'qualification_systemd_unit = "fidb-bsim-qualification-v46.service"',
                'qualification_terminal_recorder = "scripts/record_bsim_qualification_terminal.py"',
                f'qualification_terminal_recorder_sha256 = "{"b" * 64}"',
                "",
            )
        )
        self.plan_text = self.plan_text.replace("[profile]\n", section + "[profile]\n")
        self.plan_path.write_text(self.plan_text, encoding="utf-8")
        self.manifest["plan"] = {
            "path": self.plan_path.relative_to(self.root).as_posix(),
            "sha256": sha256_file(self.plan_path),
        }
        self.manifest_path.write_text(render_manifest(self.manifest), encoding="utf-8")
        qualification_binding = {
            "systemd_unit": "fidb-bsim-qualification-v46.service",
            "invocation_id": "a" * 32,
            "service_result": "success",
        }
        with patch(
            "fidb_poc.bsim_c10_preflight.verify_qualification_terminal_evidence",
            return_value=qualification_binding,
        ) as qualification_verifier:
            receipt = self._run()

        self.assertEqual("pass", receipt["status"])
        self.assertIn(
            {"gate": "qualification-systemd-terminal-pass", "status": "pass"},
            receipt["checks"],
        )
        self.assertEqual(
            qualification_binding, receipt["bindings"]["qualification_terminal"]
        )
        qualification_verifier.assert_called_once()

        with (
            _PatchStack(self._base_patches()),
            patch(
                "fidb_poc.bsim_c10_preflight.c10_ledger_status",
                return_value=self._c10_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
                return_value=self._c53_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.validate_resolution_receipt",
                return_value={"resolved_workers": 10},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_qualification_terminal_evidence",
                return_value=qualification_binding,
            ) as qualification_verifier,
        ):
            validated = validate_preflight_receipt(
                project_root=self.root,
                receipt_path=self.output,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=self.c53_ledger,
                fid_ledger=self.fid_ledger,
                now=NOW,
            )

        self.assertEqual(receipt, validated["receipt"])
        qualification_verifier.assert_called_once()

    def test_stale_generated_plan_writes_blocked_receipt(self) -> None:
        with patch(
            "fidb_poc.bsim_c10_preflight._recompute_plan",
            return_value=self.plan_text + "# drift\n",
        ):
            receipt = run_preflight(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=self.c53_ledger,
                fid_ledger=self.fid_ledger,
                output=self.output,
                now=NOW,
            )

        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("generated-plan-recompute", receipt["blockers"][0]["gate"])
        self.assertTrue(self.output.is_file())

    def test_manifest_drift_is_blocked_before_ledger_or_hardware(self) -> None:
        changed = {**self.manifest, "campaign_id": "wrong"}
        with (
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_plan",
                return_value=self.plan_text,
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_manifest",
                return_value=render_manifest(changed),
            ),
            patch("fidb_poc.bsim_c10_preflight.require_git_ignored"),
        ):
            receipt = run_preflight(
                project_root=self.root,
                plan_path=self.plan_path,
                manifest_path=self.manifest_path,
                c10_ledger=self.c10_ledger,
                c53_ledger=self.c53_ledger,
                fid_ledger=self.fid_ledger,
                output=self.output,
                now=NOW,
            )

        self.assertEqual("blocked", receipt["status"])
        self.assertEqual(
            "materialized-manifest-recompute", receipt["blockers"][0]["gate"]
        )

    def test_existing_production_root_blocks_preflight(self) -> None:
        (self.runtime / "production").mkdir(parents=True)
        receipt = self._run()
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("ignored-runtime-roots", receipt["blockers"][0]["gate"])

    def test_c10_ledger_running_or_failed_state_is_blocked(self) -> None:
        bad = self._c10_status()
        bad["chunks"] = {"complete": 10, "planned": 1, "running": 1}
        with patch("fidb_poc.bsim_c10_preflight.c10_ledger_status", return_value=bad):
            with self._patched_except_c10():
                receipt = self._direct_run(self.output)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("c10-ledger-post-canary-state", receipt["blockers"][0]["gate"])

    def test_historical_c53_running_work_is_blocked(self) -> None:
        bad = self._c53_status()
        bad["jobs"] = {"running": 1}
        with patch(
            "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
            return_value=bad,
        ):
            with self._patched_except_c53():
                receipt = self._direct_run(self.output)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])

    def test_historical_c53_path_digest_and_campaign_authority_are_bound(self) -> None:
        alternate = self.root / "var/fidb-bsim/alternate-c53.sqlite3"
        alternate.write_bytes(b"alternate")
        receipt = self._run(c53_ledger=alternate)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])
        self.assertIn(
            "differs from the generated plan", receipt["blockers"][0]["message"]
        )

        self.output.unlink()
        self.c53_ledger.write_bytes(b"historical ledger drift")
        receipt = self._run()
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])
        self.assertIn("ledger digest", receipt["blockers"][0]["message"])

    def test_historical_c53_campaign_authority_drift_is_blocked(self) -> None:
        bad = self._c53_status()
        bad["campaign"] = {
            **bad["campaign"],
            "manifest_sha256": "f" * 64,
        }
        receipt = self._run(c53_status=bad)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("historical-c53-ledger-idle", receipt["blockers"][0]["gate"])
        self.assertIn("manifest_sha256", receipt["blockers"][0]["message"])

    def test_main_fid_ledger_path_is_bound_but_not_static_file_digest(self) -> None:
        alternate = self.root / "var/fidb-coordinator/alternate.sqlite3"
        alternate.write_bytes(b"alternate")
        receipt = self._run(fid_ledger=alternate)
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual("main-fid-queue-idle", receipt["blockers"][0]["gate"])
        self.assertIn(
            "differs from the generated plan", receipt["blockers"][0]["message"]
        )

    def test_missing_temperature_sensor_preserves_blocked_worker_receipt(self) -> None:
        receipt = self._run(worker=self._worker_receipt(sensor=False))
        self.assertEqual("blocked", receipt["status"])
        self.assertEqual(
            "live-hardware-and-first-production-chunk",
            receipt["blockers"][0]["gate"],
        )
        worker = receipt["bindings"]["worker_resolution"]
        self.assertEqual("blocked", worker["status"])
        self.assertIsNone(worker["live_snapshot"]["cpu_temperature_c"])
        self.assertTrue((self.root / worker["receipt"]["path"]).is_file())

    def test_fid_queue_uses_uri_read_only_query_only_without_cli(self) -> None:
        original_connect = sqlite3.connect
        before = self.fid_ledger.read_bytes()
        with (
            patch(
                "fidb_poc.bsim_c10_preflight.sqlite3.connect",
                wraps=original_connect,
            ) as connect,
            patch("fidb_poc.bsim_c10_preflight.subprocess.run") as run,
        ):
            result = read_fid_queue_status(self.root, self.fid_ledger)
        self.assertEqual("disarmed", result["status"]["status"])
        self.assertEqual(before, self.fid_ledger.read_bytes())
        run.assert_not_called()
        self.assertIn("mode=ro&immutable=1", connect.call_args.args[0])
        self.assertIs(connect.call_args.kwargs["uri"], True)
        self.assertEqual({"main", "wal", "shm"}, set(result["sqlite_files"]))

        connection = _connect_sqlite_read_only(self.fid_ledger, "test ledger")
        try:
            self.assertEqual(1, connection.execute("PRAGMA query_only").fetchone()[0])
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute(
                    "UPDATE coordinator_state SET paused=0 WHERE singleton=1"
                )
        finally:
            connection.close()

        writer = sqlite3.connect(self.fid_ledger)
        try:
            writer.execute("UPDATE coordinator_state SET paused=0 WHERE singleton=1")
            writer.commit()
        finally:
            writer.close()
        with (self.assertRaisesRegex(C10PreflightError, "disarmed, paused, and idle"),):
            read_fid_queue_status(self.root, self.fid_ledger)

    def test_fid_queue_rejects_bsim_typed_coordinator_in_same_snapshot(self) -> None:
        connection = sqlite3.connect(self.fid_ledger)
        try:
            connection.execute(
                "UPDATE coordinator_workload_identity SET workload='bsim' "
                "WHERE singleton=1"
            )
            connection.commit()
        finally:
            connection.close()

        with self.assertRaisesRegex(C10PreflightError, "workload is not FID"):
            read_fid_queue_status(self.root, self.fid_ledger)

    def test_sqlite_sidecar_identity_drift_is_blocking(self) -> None:
        sidecar = Path(f"{self.fid_ledger}-wal")

        def create_sidecar(connection: sqlite3.Connection) -> dict[str, object]:
            status = _fid_status_from_connection(connection)
            sidecar.write_bytes(b"unexpected concurrent WAL")
            return status

        with self.assertRaisesRegex(C10PreflightError, "main/WAL/SHM identity"):
            _stable_sqlite_status(
                self.fid_ledger,
                create_sidecar,
                "main FID ledger",
            )

    def test_clean_wal_mode_inspection_creates_no_sidecars(self) -> None:
        ledger = self.root / "wal-mode/ledger.sqlite3"
        self._create_fid_ledger(ledger)
        writer = sqlite3.connect(ledger)
        try:
            mode = writer.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            writer.execute("UPDATE coordinator_state SET paused=1 WHERE singleton=1")
            writer.commit()
        finally:
            writer.close()
        self.assertEqual("wal", mode)
        wal = Path(f"{ledger}-wal")
        shm = Path(f"{ledger}-shm")
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())

        result = read_fid_queue_status(self.root, ledger)

        self.assertEqual("disarmed", result["status"]["status"])
        self.assertFalse(wal.exists())
        self.assertFalse(shm.exists())

    def test_nonempty_wal_blocks_but_zero_wal_and_stable_shm_are_accepted(self) -> None:
        wal = Path(f"{self.fid_ledger}-wal")
        shm = Path(f"{self.fid_ledger}-shm")
        wal.write_bytes(b"")
        shm.write_bytes(b"\0" * 32768)
        shm_before = shm.read_bytes()

        result = read_fid_queue_status(self.root, self.fid_ledger)

        self.assertEqual(0, result["sqlite_files"]["wal"]["bytes"])
        self.assertEqual(shm_before, shm.read_bytes())
        wal.write_bytes(b"uncheckpointed WAL content")
        with self.assertRaisesRegex(C10PreflightError, "non-empty WAL"):
            read_fid_queue_status(self.root, self.fid_ledger)

    def _direct_run(self, output: Path):
        return run_preflight(
            project_root=self.root,
            plan_path=self.plan_path,
            manifest_path=self.manifest_path,
            c10_ledger=self.c10_ledger,
            c53_ledger=self.c53_ledger,
            fid_ledger=self.fid_ledger,
            output=output,
            now=NOW,
        )

    def _base_patches(self):
        return (
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_plan",
                return_value=self.plan_text,
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._recompute_manifest",
                return_value=render_manifest(self.manifest),
            ),
            patch("fidb_poc.bsim_c10_preflight.require_git_ignored"),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_plan_pins",
                return_value={"binding_count": 1, "bindings": []},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_runtime_tree",
                return_value={"manifest_sha256": "c" * 64, "files": 100},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_source_cache",
                return_value={
                    "summary": {
                        "selected_sources": 10,
                        "verified_cached_sources": 10,
                        "missing_or_broken_sources": 0,
                        "ready": True,
                    }
                },
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.verify_typed_canary",
                return_value={"status": "pass", "production_admission_effect": "none"},
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.read_fid_queue_status",
                return_value=self._fid_status(),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.resolve_from_files",
                return_value=self._worker_receipt(),
            ),
        )

    def _patched_except_c10(self):
        patches = [
            *self._base_patches(),
            patch(
                "fidb_poc.bsim_c10_preflight._historical_status_from_connection",
                return_value=self._c53_status(),
            ),
        ]
        return _PatchStack(patches)

    def _patched_except_c53(self):
        patches = [
            *self._base_patches(),
            patch(
                "fidb_poc.bsim_c10_preflight.c10_ledger_status",
                return_value=self._c10_status(),
            ),
        ]
        return _PatchStack(patches)


class TypedCanaryVerificationTests(unittest.TestCase):
    """Directly exercise the retained typed-canary production gate."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.fixture = self._write_typed_canary_fixture()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _reference(self, path: Path) -> dict[str, object]:
        return {
            "path": path.resolve().relative_to(self.root).as_posix(),
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        }

    def _write_typed_canary_fixture(self) -> dict[str, object]:
        typed_root = self.root / "var/fidb-bsim/c10-test/typed-canary"
        typed_root.mkdir(parents=True)
        queue_path = self.root / "bsim/backfill-c10-fresh-v46.typed-canary.queue.toml"
        queue_path.parent.mkdir(parents=True)
        plan_path = self.root / "bsim/backfill-c10-fresh-v46.toml"
        manifest_path = self.root / "var/fidb-bsim/c10-test/materialized-plan.json"
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        service_source = self.root / "operations/fidb-bsim-typed-canary-v46.service"
        installed_service = self.root / "user-units/fidb-bsim-typed-canary-v46.service"
        terminal_recorder = self.root / "scripts/record_bsim_typed_terminal_v46.py"
        source_seal = self.root / "source/cell-seal.json"
        for path in (service_source, installed_service, terminal_recorder, source_seal):
            path.parent.mkdir(parents=True, exist_ok=True)
        service_body = "[Service]\nProtectSystem=strict\n"
        service_source.write_text(service_body, encoding="utf-8")
        installed_service.write_text(service_body, encoding="utf-8")
        terminal_recorder.write_text("# reviewed recorder\n", encoding="utf-8")
        _write_json(source_seal, {"schema_version": "source-cell-seal/v1"})

        plan_typed = {
            "mode": "isolated-one-cell-prearm",
            "selection": "minimum-program-count-among-exact-p95-canary-chunks",
            "chunk_id": "canary-02-sqlite",
            "library_id": "sqlite",
            "workload_stratum_id": "c10-sqlite",
            "expected_cells": 1,
            "expected_programs": 1,
            "max_workers": 1,
            "require_h2_round_trip": True,
            "required_before_production_arm": True,
            "counts_toward_stratum_qualification": False,
            "require_terminal_evidence": True,
            "systemd_unit": "fidb-bsim-typed-canary-v46.service",
        }
        exact_identity = "sqlite@3.53.4:linux-mips32-be-gcc-12:optimization_o3"
        descriptor = {
            **plan_typed,
            "schema_version": "fidb-bsim-c10-typed-canary/v1",
            "source_cell_id": "sealed-cell-sqlite",
            "exact_identity": exact_identity,
            "sealed_object_inventory_sha256": "a" * 64,
            "chunk_sha256": "b" * 64,
            "production_admission_effect": "none",
        }
        plan = {
            "typed_canary": plan_typed,
            "outputs": {
                "typed_canary_root": typed_root.relative_to(self.root).as_posix(),
                "typed_canary_queue_authority": queue_path.relative_to(
                    self.root
                ).as_posix(),
                "coordinator_database": "var/fidb-bsim/c10-test/coordinator.sqlite3",
                "production_root": "var/fidb-bsim/c10-test/production",
            },
            "execution": {
                "typed_canary_service_template": service_source.relative_to(
                    self.root
                ).as_posix(),
                "typed_canary_service_template_sha256": sha256_file(service_source),
                "typed_terminal_recorder": terminal_recorder.relative_to(
                    self.root
                ).as_posix(),
                "typed_terminal_recorder_sha256": sha256_file(terminal_recorder),
            },
        }
        manifest = {"typed_canary": descriptor}
        _write_json(plan_path, plan)
        _write_json(manifest_path, manifest)

        queue_row = {
            "position": 1,
            "base_cell": descriptor["source_cell_id"],
            "factor_variants": [],
            "state": "planned",
            "blockers": [],
        }
        queue_digest = queue_identity_digest([queue_row])
        queue_path.write_text(
            "\n".join(
                (
                    'schema_version = "fidb-queue/v1"',
                    'name = "c10-test"',
                    "",
                    "[queue]",
                    "armed = true",
                    "max_workers = 1",
                    'batch_order = ["typed-canary-sqlite"]',
                    "poll_seconds = 5",
                    "lease_seconds = 7200",
                    "max_attempts = 1",
                    "retry_backoff_seconds = 60",
                    "retry_backoff_max_seconds = 300",
                    "authority_failure_threshold = 1",
                    "",
                    "[schedule]",
                    "enabled = false",
                    'timezone = "Europe/Luxembourg"',
                    'days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]',
                    'start = "00:00"',
                    'stop_claiming = "23:59"',
                    "finish_started_batch = true",
                    "chain_batches = false",
                    "",
                    "[schedule.tail_fill]",
                    "enabled = false",
                    "max_active_blocks = 1",
                    "minimum_idle_slots = 1",
                    "conservative_block_minutes = 60",
                    "require_estimated_fit_before_cutoff = true",
                    "",
                    "[[batch]]",
                    'id = "typed-canary-sqlite"',
                    'name = "C10 fresh BSim · isolated SQLite typed canary"',
                    f'plan = "{manifest_path.relative_to(self.root).as_posix()}"',
                    f'plan_sha256 = "{sha256_file(manifest_path)}"',
                    'matrices = ["c10-sqlite"]',
                    f'queue_digest = "{queue_digest}"',
                    "executions = 1",
                )
            )
            + "\n",
            encoding="utf-8",
        )
        config = QueueConfig.load(queue_path, self.root)
        resolved_bsim = {
            "source_cell_id": descriptor["source_cell_id"],
            "exact_identity": exact_identity,
            "cell_seal": source_seal.relative_to(self.root).as_posix(),
            "cell_seal_sha256": sha256_file(source_seal),
            "sealed_object_inventory": {
                "schema_version": "fidb-bsim-sealed-object-inventory/v1",
                "inventory_sha256": descriptor["sealed_object_inventory_sha256"],
                "object_count": 1,
                "object_bytes": 1,
            },
        }
        resolved_cell = {
            "id": descriptor["source_cell_id"],
            "kind": "bsim-sealed",
            "matrix": descriptor["workload_stratum_id"],
            "status": "planned",
            "blockers": [],
            "library": {
                "id": descriptor["library_id"],
                "workload_stratum_id": descriptor["workload_stratum_id"],
            },
            "routing": {"executor": "bsim-local", "worker_pool": "bsim-local"},
            "bsim": resolved_bsim,
        }
        resolved = {
            "schema_version": "fidb-resolved-plan/v1",
            "name": "c10-test-typed-canary",
            "plan_digest": "c" * 64,
            "matrices": [
                {
                    "id": descriptor["workload_stratum_id"],
                    "kind": "bsim-sealed",
                    "library_id": descriptor["library_id"],
                    "position": 1,
                }
            ],
            "cells": [resolved_cell],
            "queue_preview": [queue_row],
            "queue_digest": queue_digest,
        }
        state_path = typed_root / "coordinator.sqlite3"
        admission = build_typed_canary_admission(
            root=self.root,
            state=state_path,
            queue=queue_path,
            plan=plan_path,
            manifest=manifest_path,
            config=config,
            descriptor=descriptor,
        )
        admission_path = typed_root / "admissions" / f"{admission['admission_id']}.json"
        ensure_typed_canary_admission(admission_path, admission)

        allocation = {
            "schema_version": "fidb-bsim-c10-worker-resolution/v2",
            "status": "pass",
            "created_at": NOW.isoformat(),
            "resolved_workers": 1,
            "chunk": {
                "kind": "canary",
                "chunk_id": descriptor["chunk_id"],
                "library_id": descriptor["library_id"],
                "workload_stratum_id": descriptor["workload_stratum_id"],
                "source_cell_ids": [descriptor["source_cell_id"]],
                "cell_count": 1,
            },
        }
        allocation_id = preflight_canonical_sha256(
            {
                "domain": "fidb-bsim-c10-typed-canary-worker-allocation-v1",
                "receipt": allocation,
            }
        )
        allocation_path = typed_root / "allocations" / f"{allocation_id}.json"
        _write_json(allocation_path, allocation)

        generation_core = {
            "schema_version": "fidb-bsim-c10-allocation-generation/v1",
            "admission_id": admission["admission_id"],
            "batch_id": admission["batch_id"],
            "chunk_id": admission["chunk_id"],
            "sync_generation": admission["sync_generation"],
            "queue_sha256": sha256_file(queue_path),
            "plan_sha256": sha256_file(plan_path),
            "manifest_sha256": sha256_file(manifest_path),
            "resolved_workers": 1,
            "hard_max_workers": 10,
        }
        generation_identity = {
            key: value
            for key, value in generation_core.items()
            if key not in {"resolved_workers", "hard_max_workers"}
        }
        generation_id = admission_canonical_sha256(
            "fidb-bsim-c10-allocation-generation-v1", generation_identity
        )
        generation = {**generation_core, "generation_id": generation_id}
        generation_path = (
            typed_root / "allocation-generations" / f"{generation_id}.json"
        )
        _write_json(generation_path, generation)

        cgroup_path = (
            "/user.slice/user-1000.slice/user@1000.service/app.slice/"
            "fidb-bsim-typed-canary-v46.service"
        )
        expected_pre = [
            f"/usr/bin/install -d -m 0700 {typed_root / name}"
            for name in ("tmp", "home", "xdg-cache", "xdg-config", "xdg-data")
        ]
        expected_command = " ".join(
            isolated_bsim_cli_command(
                self.root,
                "bsim-queue",
                "typed-canary",
                "--project-root",
                self.root,
                "--queue",
                queue_path,
                "--execute",
            )
        )
        with patch.object(
            bsim_c10_preflight,
            "TYPED_CANARY_UNIT_ROOT",
            installed_service.parent,
        ):
            expected_stop = " ".join(
                bsim_c10_preflight._typed_terminal_recorder_command(
                    project_root=self.root,
                    typed_root=typed_root,
                    unit=str(descriptor["systemd_unit"]),
                )
            )
        properties = {
            "FragmentPath": str(installed_service),
            "DropInPaths": "",
            "ExecStartPre": " ".join(f"argv[]={value} ;" for value in expected_pre),
            "ExecStart": f"argv[]={expected_command} ;",
            "ExecStartPost": "",
            "ExecStopPost": f"argv[]={expected_stop} ;",
            "Environment": " ".join(
                f"{name}={value}"
                for name, value in {
                    "PATH": "/usr/bin:/bin",
                    "LANG": "C",
                    "LC_ALL": "C",
                    "TZ": "UTC",
                    "TMPDIR": str(typed_root / "tmp"),
                    "TMP": str(typed_root / "tmp"),
                    "TEMP": str(typed_root / "tmp"),
                    "HOME": str(typed_root / "home"),
                    "XDG_CACHE_HOME": str(typed_root / "xdg-cache"),
                    "XDG_CONFIG_HOME": str(typed_root / "xdg-config"),
                    "XDG_DATA_HOME": str(typed_root / "xdg-data"),
                }.items()
            ),
            "UnsetEnvironment": " ".join(OUTER_UNSET_ENVIRONMENT),
            "ControlGroup": cgroup_path,
            "MainPID": "4242",
            "ProtectSystem": "strict",
            "ProtectHome": "read-only",
            "ReadWritePaths": str(typed_root),
            "ReadOnlyPaths": "/tmp /var/tmp /dev/shm /sys/fs/cgroup",
            "PrivateTmp": "no",
            "PrivateDevices": "yes",
            "PrivateUsers": "yes",
            "ProtectKernelTunables": "yes",
            "NoNewPrivileges": "yes",
            "SystemCallFilter": "~mount umount2",
            "RestrictNamespaces": "yes",
            "LimitCORE": "0",
        }
        target_paths = {
            "typed_root": typed_root,
            "project_root": self.root,
            "home": Path("/home/grayadmin"),
            "tmp": Path("/tmp"),
            "var_tmp": Path("/var/tmp"),
            "dev_shm": Path("/dev/shm"),
            "cgroup": Path("/sys/fs/cgroup"),
        }
        mount_targets = {}
        for ordinal, (name, target_path) in enumerate(target_paths.items(), start=1):
            writable = name == "typed_root"
            mount_targets[name] = {
                "path": str(target_path.resolve()),
                "mount_id": str(ordinal),
                "mount_point": str(
                    typed_root.resolve() if writable else target_path.resolve()
                ),
                "options": ["rw" if writable else "ro"],
                "filesystem": "ext4",
                "source": "/dev/test",
                "writable": writable,
            }
        runtime_document = {
            "schema_version": "fidb-bsim-worker-runtime/v1",
            "status": "pass",
            "worker_id": "typed-canary-v46",
            "worker_ordinal": 1,
            "unit": descriptor["systemd_unit"],
            "invocation_id": "a" * 32,
            "cgroup_path": cgroup_path,
            "limits": {
                "cpu_max": "400000 100000",
                "cpu_quota_ratio": 4,
                "memory_high": 6 * 1024**3,
                "memory_max": 8 * 1024**3,
                "pids_max": 2048,
            },
            "sandbox": {
                "schema_version": "fidb-bsim-typed-canary-systemd-sandbox/v1",
                "status": "pass",
                "unit": descriptor["systemd_unit"],
                "fragment": {
                    "path": str(installed_service),
                    "bytes": installed_service.stat().st_size,
                    "sha256": sha256_file(installed_service),
                },
                "reviewed_fragment": self._reference(service_source),
                "properties": properties,
                "mount_namespace": {
                    "schema_version": "fidb-bsim-typed-canary-mount-sandbox/v1",
                    "status": "pass",
                    "targets": mount_targets,
                    "only_typed_root_writable_below_project": True,
                },
            },
            "observed_at": NOW.isoformat(),
        }
        runtime_id = preflight_canonical_sha256(
            {
                "domain": "fidb-bsim-worker-runtime-evidence-v1",
                "document": runtime_document,
            }
        )
        runtime_path = typed_root / "worker-runtime" / f"{runtime_id}.json"
        _write_json(runtime_path, runtime_document)

        code_identity = {
            "bsim_queue_cli_module": {
                "path": "src/fidb_poc/bsim_queue_cli.py",
                "bytes": 1,
                "sha256": "d" * 64,
            }
        }
        with Coordinator(
            state_path, self.root, expected_workload="bsim"
        ) as coordinator:
            coordinator.sync_queue(
                config,
                actor="operator:bsim-typed-canary",
                plan_resolver=lambda *_args, **_kwargs: resolved,
                expected_current_sync_generation=0,
                expected_current_armed=False,
                expected_current_config_sha256=None,
                expected_current_arm_authority_id=None,
                new_config_sha256=sha256_file(queue_path),
                arm_authority_id=str(admission["admission_id"]),
                require_virgin_state=True,
            )
            block = coordinator.start_next_block(
                str(admission["admission_id"]),
                scheduled=False,
                expected_batch_id="typed-canary-sqlite",
                actor="operator:bsim-typed-canary",
            )
            self.assertIsNotNone(block)
            lease = coordinator.claim(
                "typed-canary-v46",
                pool="bsim-local",
                workload="bsim",
                batch_id="typed-canary-sqlite",
                expected_admission_id=str(admission["admission_id"]),
            )
            self.assertIsNotNone(lease)
            assert lease is not None

            capture_output = (
                typed_root
                / "coordinator-evidence"
                / str(lease["job_id"])
                / "attempt-1/capture"
            )
            capture_result = {
                "schema_version": "fidb-bsim-project-capture-result/v1",
                "capture_method": "fresh-sealed-object-import/v1",
                "status": "pass",
                "source_cell": {
                    "source_cell_id": descriptor["source_cell_id"],
                    "exact_identity": exact_identity,
                },
                "normalized": {
                    "program_count": 1,
                    "vector_hash_collision_count": 0,
                },
                "h2_round_trip": {"status": "pass"},
            }
            retained_capture_result = capture_output / "capture-result.json"
            _write_json(retained_capture_result, capture_result)
            final = (
                typed_root
                / "publication"
                / descriptor["chunk_id"]
                / "coordinator-cells"
                / str(lease["job_id"])
                / "attempt-1"
            )
            final.mkdir(parents=True)
            verification = {
                "schema_version": "fidb-bsim-independent-capture-verification/v1",
                "status": "pass",
                "program_count": 1,
                "content_sha256": "e" * 64,
                "semantic_sha256": "f" * 64,
            }
            output_names = (
                "bundle",
                "provenance_receipt",
                "capture_result",
                "content_manifest",
                "semantic_summary",
                "vector_index",
                "reconciliation",
                "program_mapping",
                "fresh_import_receipt",
                "program_inventory",
                "sealed_object_inventory",
                "staged_object_inventory",
                "logs_manifest",
                "independent_verification",
                "vector_corpus_admission",
                "catalogue_entry",
            )
            output_paths = {name: final / f"{name}.json" for name in output_names}
            for name, path in output_paths.items():
                if name == "capture_result":
                    path.write_bytes(retained_capture_result.read_bytes())
                elif name == "independent_verification":
                    _write_json(path, verification)
                else:
                    _write_json(path, {"name": name})
            output_references = {
                name: self._reference(path) for name, path in output_paths.items()
            }
            seal = {
                "schema_version": "fidb-bsim-cell-seal/v1",
                "status": "pass",
                "created_at": NOW.isoformat(),
                "job": {
                    "job_id": lease["job_id"],
                    "batch_id": lease["batch_id"],
                    "base_cell": lease["base_cell"],
                    "attempt_number": lease["attempt_number"],
                    "lease_generation": lease["lease_generation"],
                    "plan_digest": lease["plan_digest"],
                },
                "authority": {
                    "queue": self._reference(queue_path),
                    "materialized_manifest": self._reference(manifest_path),
                    "generated_plan": self._reference(plan_path),
                    "source_cell_seal": self._reference(source_seal),
                    "sealed_object_inventory": resolved_bsim["sealed_object_inventory"],
                    "worker_allocation": {
                        **self._reference(allocation_path),
                        "schema_version": allocation["schema_version"],
                        "resolved_workers": 1,
                        "worker_ordinal": 1,
                        "chunk_id": descriptor["chunk_id"],
                        "library_id": descriptor["library_id"],
                        "workload_stratum_id": descriptor["workload_stratum_id"],
                    },
                    "library_admission": self._reference(admission_path),
                    "allocation_generation": self._reference(generation_path),
                    "worker_runtime_evidence": self._reference(runtime_path),
                    "worker_execution_code": code_identity,
                },
                "capture": {
                    "method": "fresh-sealed-object-import/v1",
                    "output": capture_output.relative_to(self.root).as_posix(),
                    "source_cell_id": descriptor["source_cell_id"],
                    "exact_identity": exact_identity,
                    "capture_result_sha256": sha256_file(retained_capture_result),
                },
                "publication": {
                    "state": "atomically-published",
                    "method": "same-filesystem-directory-rename",
                    "final_directory": final.relative_to(self.root).as_posix(),
                    "outputs_sha256": preflight_canonical_sha256(output_references),
                    "capture_attempt_work": "retained",
                    "capture_work_pruned": False,
                },
                "outputs": output_references,
                "relationships": {
                    "independent_verification_sha256": preflight_canonical_sha256(
                        verification
                    ),
                    "program_count": 1,
                    "vector_hash_collision_count": 0,
                    "h2_round_trip_status": "pass",
                    "h2_round_trip_sha256": preflight_canonical_sha256(
                        capture_result["h2_round_trip"]
                    ),
                },
            }
            seal_path = final / "cell-seal.json"
            _write_json(seal_path, seal)
            job_result = {
                "schema_version": "fidb-bsim-coordinator-job-result/v1",
                "status": "pass",
                "cell_seal": self._reference(seal_path),
                "bundle": output_references["bundle"],
                "provenance_receipt": output_references["provenance_receipt"],
                "independent_verification": output_references[
                    "independent_verification"
                ],
                "capture_evidence": capture_output.relative_to(self.root).as_posix(),
                "worker_allocation_sha256": sha256_file(allocation_path),
                "worker_runtime_evidence": self._reference(runtime_path),
                "content_sha256": verification["content_sha256"],
                "semantic_sha256": verification["semantic_sha256"],
            }
            coordinator.complete(
                str(lease["job_id"]),
                str(lease["lease_token"]),
                int(lease["lease_generation"]),
                result=job_result,
            )
            self.assertTrue(
                coordinator.finish_active_block_if_drained(
                    actor="operator:bsim-typed-canary", expected_complete=1
                )
            )
            queue_status = coordinator.status()
            execution_block = coordinator.execution_block()

        production_absence = {
            "schema_version": "fidb-bsim-typed-canary-production-absence/v1",
            "status": "absent",
            "coordinator_state": plan["outputs"]["coordinator_database"],
            "production_root": plan["outputs"]["production_root"],
        }
        result_core = {
            "schema_version": "fidb-bsim-c10-typed-canary-result/v1",
            "status": "pass",
            "completed_at": NOW.isoformat(),
            "queue": self._reference(queue_path),
            "plan": self._reference(plan_path),
            "manifest": self._reference(manifest_path),
            "typed_canary": descriptor,
            "coordinator_state": state_path.relative_to(self.root).as_posix(),
            "queue_status": queue_status,
            "execution_block": execution_block,
            "admission": self._reference(admission_path),
            "worker_allocation": self._reference(allocation_path),
            "allocation_generation": self._reference(generation_path),
            "worker_runtime_evidence": self._reference(runtime_path),
            "cell_seal": self._reference(seal_path),
            "production_state_invariant": {
                "before": production_absence,
                "after": production_absence,
            },
            "production_admission_effect": "none",
            "counts_toward_stratum_qualification": False,
        }
        result = {
            **result_core,
            "result_id": preflight_canonical_sha256(
                {
                    "domain": "fidb-bsim-c10-typed-canary-result-v1",
                    "result": result_core,
                }
            ),
        }
        result_path = typed_root / "typed-canary-result.json"
        _write_json(result_path, result)
        terminal_core = {
            "schema_version": bsim_c10_preflight.TYPED_CANARY_TERMINAL_SCHEMA,
            "status": "pass",
            "recorded_at": (NOW + timedelta(seconds=1)).isoformat(),
            "systemd_unit": descriptor["systemd_unit"],
            "invocation_id": runtime_document["invocation_id"],
            "service_result": "success",
            "exit_code": "exited",
            "exit_status": "0",
            "typed_canary_result": self._reference(result_path),
            "recorder": self._reference(terminal_recorder),
            "unit_fragment": {
                "path": str(installed_service),
                "bytes": installed_service.stat().st_size,
                "sha256": sha256_file(installed_service),
            },
            "failures": [],
        }
        terminal = {
            **terminal_core,
            "evidence_id": preflight_canonical_sha256(
                {
                    "domain": bsim_c10_preflight.TYPED_CANARY_TERMINAL_DOMAIN,
                    "evidence": terminal_core,
                }
            ),
        }
        terminal_path = typed_root / "terminal-evidence.json"
        _write_json(terminal_path, terminal)
        return {
            "typed_root": typed_root,
            "queue_path": queue_path,
            "plan_path": plan_path,
            "manifest_path": manifest_path,
            "state_path": state_path,
            "admission_path": admission_path,
            "allocation_path": allocation_path,
            "generation_path": generation_path,
            "runtime_path": runtime_path,
            "seal_path": seal_path,
            "result_path": result_path,
            "terminal_path": terminal_path,
            "installed_service": installed_service,
            "plan": plan,
            "manifest": manifest,
            "config": config,
            "resolved": resolved,
            "validated_allocation": allocation,
            "code_identity": code_identity,
            "job_id": lease["job_id"],
        }

    def _verify(self) -> dict[str, object]:
        with (
            patch(
                "fidb_poc.bsim_c10_preflight._typed_queue_authority",
                return_value=(self.fixture["config"], self.fixture["resolved"]),
            ),
            patch(
                "fidb_poc.bsim_c10_preflight.validate_resolution_receipt",
                return_value=self.fixture["validated_allocation"],
            ),
            patch(
                "fidb_poc.bsim_c10_preflight._expected_worker_code_identity",
                return_value=self.fixture["code_identity"],
            ),
            patch.object(
                bsim_c10_preflight,
                "TYPED_CANARY_UNIT_ROOT",
                self.fixture["installed_service"].parent,
            ),
        ):
            return verify_typed_canary(
                self.root,
                self.fixture["plan"],
                self.fixture["manifest"],
                self.fixture["plan_path"],
                self.fixture["manifest_path"],
            )

    def _write_result(self, result: dict[str, object]) -> None:
        core = {key: value for key, value in result.items() if key != "result_id"}
        result["result_id"] = preflight_canonical_sha256(
            {
                "domain": "fidb-bsim-c10-typed-canary-result-v1",
                "result": core,
            }
        )
        _write_json(self.fixture["result_path"], result)
        terminal = json.loads(self.fixture["terminal_path"].read_text(encoding="utf-8"))
        terminal["typed_canary_result"] = self._reference(self.fixture["result_path"])
        core = {key: value for key, value in terminal.items() if key != "evidence_id"}
        terminal["evidence_id"] = preflight_canonical_sha256(
            {
                "domain": bsim_c10_preflight.TYPED_CANARY_TERMINAL_DOMAIN,
                "evidence": core,
            }
        )
        _write_json(self.fixture["terminal_path"], terminal)

    def _mutate_job_result(self, mutation) -> None:
        connection = sqlite3.connect(self.fixture["state_path"])
        try:
            row = connection.execute(
                "SELECT result_json FROM jobs WHERE job_id=?",
                (self.fixture["job_id"],),
            ).fetchone()
            self.assertIsNotNone(row)
            document = json.loads(row[0])
            mutation(document)
            connection.execute(
                "UPDATE jobs SET result_json=? WHERE job_id=?",
                (
                    json.dumps(
                        document,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    self.fixture["job_id"],
                ),
            )
            connection.commit()
        finally:
            connection.close()

    def _rebind_cell_seal(self, result: dict[str, object]) -> None:
        seal_reference = self._reference(self.fixture["seal_path"])
        result["cell_seal"] = seal_reference
        self._mutate_job_result(
            lambda document: document.__setitem__("cell_seal", seal_reference)
        )

    def _rebind_seal_authority(
        self,
        *,
        result_key: str,
        authority_key: str,
        path: Path,
    ) -> None:
        result = json.loads(self.fixture["result_path"].read_text(encoding="utf-8"))
        seal = json.loads(self.fixture["seal_path"].read_text(encoding="utf-8"))
        reference = self._reference(path)
        result[result_key] = reference
        seal["authority"][authority_key] = reference
        _write_json(self.fixture["seal_path"], seal)
        self._rebind_cell_seal(result)
        self._write_result(result)

    def test_verify_typed_canary_accepts_real_retained_fixture(self) -> None:
        verified = self._verify()
        self.assertEqual("none", verified["production_admission_effect"])
        self.assertEqual(1, verified["status"]["counts"]["complete"])
        self.assertEqual(
            self._reference(self.fixture["terminal_path"]),
            verified["terminal_evidence"],
        )

    def test_verify_typed_canary_rejects_structured_exact_identity(self) -> None:
        self.fixture["manifest"]["typed_canary"]["exact_identity"] = {
            "library_id": "sqlite",
            "language_id": "MIPS:BE:32:default",
            "compiler_spec_id": "gcc",
        }
        with self.assertRaisesRegex(
            C10PreflightError, "descriptor differs from generated plan"
        ):
            self._verify()

    def test_verify_typed_canary_rejects_nonpass_terminal_receipt(self) -> None:
        terminal = json.loads(self.fixture["terminal_path"].read_text(encoding="utf-8"))
        terminal["status"] = "fail"
        terminal["failures"] = ["exit-status"]
        core = {key: value for key, value in terminal.items() if key != "evidence_id"}
        terminal["evidence_id"] = preflight_canonical_sha256(
            {
                "domain": bsim_c10_preflight.TYPED_CANARY_TERMINAL_DOMAIN,
                "evidence": core,
            }
        )
        _write_json(self.fixture["terminal_path"], terminal)
        with self.assertRaisesRegex(C10PreflightError, "exited/0 pass"):
            self._verify()
        self.assertTrue(self.fixture["terminal_path"].is_file())

    def test_verify_typed_canary_rejects_terminal_invocation_mismatch(self) -> None:
        terminal = json.loads(self.fixture["terminal_path"].read_text(encoding="utf-8"))
        terminal["invocation_id"] = "b" * 32
        core = {key: value for key, value in terminal.items() if key != "evidence_id"}
        terminal["evidence_id"] = preflight_canonical_sha256(
            {
                "domain": bsim_c10_preflight.TYPED_CANARY_TERMINAL_DOMAIN,
                "evidence": core,
            }
        )
        _write_json(self.fixture["terminal_path"], terminal)
        with self.assertRaisesRegex(C10PreflightError, "runtime invocation"):
            self._verify()

    def test_verify_typed_canary_rejects_admission_parent_tamper(self) -> None:
        misplaced = (
            self.fixture["typed_root"]
            / "misplaced-admission"
            / self.fixture["admission_path"].name
        )
        misplaced.parent.mkdir()
        misplaced.write_bytes(self.fixture["admission_path"].read_bytes())
        self._rebind_seal_authority(
            result_key="admission",
            authority_key="library_admission",
            path=misplaced,
        )
        with self.assertRaisesRegex(C10PreflightError, "admission is invalid"):
            self._verify()

    def test_verify_typed_canary_rejects_admission_content_tamper(self) -> None:
        admission = json.loads(
            self.fixture["admission_path"].read_text(encoding="utf-8")
        )
        admission["max_workers"] = 2
        _write_json(self.fixture["admission_path"], admission)
        self._rebind_seal_authority(
            result_key="admission",
            authority_key="library_admission",
            path=self.fixture["admission_path"],
        )
        with self.assertRaisesRegex(C10PreflightError, "admission is invalid"):
            self._verify()

    def test_verify_typed_canary_rejects_allocation_generation_tamper(self) -> None:
        generation = json.loads(
            self.fixture["generation_path"].read_text(encoding="utf-8")
        )
        generation["resolved_workers"] = 2
        _write_json(self.fixture["generation_path"], generation)
        self._rebind_seal_authority(
            result_key="allocation_generation",
            authority_key="allocation_generation",
            path=self.fixture["generation_path"],
        )
        with self.assertRaisesRegex(C10PreflightError, "allocation generation"):
            self._verify()

    def test_verify_typed_canary_rejects_runtime_sandbox_tamper(self) -> None:
        runtime = json.loads(self.fixture["runtime_path"].read_text(encoding="utf-8"))
        runtime["sandbox"]["properties"]["ProtectSystem"] = "full"
        runtime_id = preflight_canonical_sha256(
            {
                "domain": "fidb-bsim-worker-runtime-evidence-v1",
                "document": runtime,
            }
        )
        runtime_path = (
            self.fixture["typed_root"] / "worker-runtime" / f"{runtime_id}.json"
        )
        _write_json(runtime_path, runtime)
        result = json.loads(self.fixture["result_path"].read_text(encoding="utf-8"))
        runtime_reference = self._reference(runtime_path)
        result["worker_runtime_evidence"] = runtime_reference
        self._mutate_job_result(
            lambda document: document.__setitem__(
                "worker_runtime_evidence", runtime_reference
            )
        )
        self._write_result(result)
        with self.assertRaisesRegex(C10PreflightError, "systemd sandbox"):
            self._verify()

    def test_verify_typed_canary_rejects_cell_seal_tamper(self) -> None:
        seal = json.loads(self.fixture["seal_path"].read_text(encoding="utf-8"))
        seal["relationships"]["program_count"] = 2
        _write_json(self.fixture["seal_path"], seal)
        result = json.loads(self.fixture["result_path"].read_text(encoding="utf-8"))
        self._rebind_cell_seal(result)
        self._write_result(result)
        with self.assertRaisesRegex(C10PreflightError, "verification relationships"):
            self._verify()

    def test_verify_typed_canary_rejects_coordinator_plan_tamper(self) -> None:
        connection = sqlite3.connect(self.fixture["state_path"])
        try:
            connection.execute(
                "UPDATE jobs SET plan_digest=? WHERE job_id=?",
                ("0" * 64, self.fixture["job_id"]),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(C10PreflightError, "one drained pass"):
            self._verify()

    def test_verify_typed_canary_rejects_coordinator_queue_tamper(self) -> None:
        connection = sqlite3.connect(self.fixture["state_path"])
        try:
            connection.execute(
                "UPDATE jobs SET queue_row_json=? WHERE job_id=?",
                (json.dumps({"base_cell": "wrong"}), self.fixture["job_id"]),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(C10PreflightError, "one drained pass"):
            self._verify()

    def test_verify_typed_canary_rejects_coordinator_result_tamper(self) -> None:
        self._mutate_job_result(
            lambda document: document.__setitem__("status", "failed")
        )
        with self.assertRaisesRegex(C10PreflightError, "coordinator result"):
            self._verify()

    def test_verify_typed_canary_rejects_coordinator_attempt_identity_tamper(
        self,
    ) -> None:
        connection = sqlite3.connect(self.fixture["state_path"])
        try:
            connection.execute(
                "UPDATE attempts SET worker_id='other-worker' WHERE job_id=?",
                (self.fixture["job_id"],),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(C10PreflightError, "one drained pass"):
            self._verify()


class _PatchStack:
    def __init__(self, patches):
        self.patches = patches

    def __enter__(self):
        for item in self.patches:
            item.start()
        return self

    def __exit__(self, exc_type, exc, traceback):
        for item in reversed(self.patches):
            item.stop()
        return False


if __name__ == "__main__":
    unittest.main()
