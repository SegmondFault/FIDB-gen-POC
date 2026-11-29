from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fidb_poc.bsim_evidence import project_tree_snapshot
from fidb_poc.bsim_c10_preflight import verify_plan_pins
from fidb_poc.bsim_queue_cli import (
    DEFAULT_QUEUE as CLI_DEFAULT_QUEUE,
    DEFAULT_STATE as CLI_DEFAULT_STATE,
)
from fidb_poc.coordinator_config import QueueConfig
from scripts import materialize_bsim_c10_authority as authority_materializer
from scripts.plan_bsim_c10 import (
    C10PlanError,
    C10_LIBRARY_IDS,
    _successor_population_sha256,
    build_manifest,
    render_armed_queue,
    render_disarmed_queue,
    render_manifest,
    render_typed_canary_queue,
    sha256_file,
    write_closed_outputs,
    write_or_check,
)
from scripts.materialize_bsim_c10_authority import (
    CURRENT_CAMPAIGN_ID,
    DEFAULT_ARMED_QUEUE,
    DEFAULT_INTENT,
    DEFAULT_MANIFEST,
    DEFAULT_PLAN,
    DEFAULT_QUEUE,
    DEFAULT_TYPED_CANARY_QUEUE,
    PROJECT_ROOT as REPOSITORY_ROOT,
    REVIEWED_INTENT_STATE,
    _require_cli_source_authority,
    build_authority,
)

VERSIONS = {
    "openssl": "3.5.8",
    "sqlite": "3.53.4",
    "xz": "5.8.3",
    "zstd": "1.5.7",
    "pcre2": "10.48",
    "lz4": "1.10.0",
    "gettext": "1.0",
    "nghttp2": "1.70.0",
    "readline": "8.3",
    "gmp": "6.3.0",
}

V13_TRACKED_AUTHORITY_SHA256 = {
    "bsim/backfill-c10-fresh-v13.intent.toml": (
        "7008b7a44e45f510d2fc760d329cc6760f5c3ca444f746d783bdbe5f33662ce9"
    ),
    "operations/fidb-bsim-typed-canary-v13.service": (
        "4283755ae35fe06281be4c63c8887b38c382164a2b85352750b11fce9da92144"
    ),
    "scripts/supervise_bsim_c10_v13.py": (
        "5cd13d9f23fd5065d202cd5c687c56bcb5177536c0b711ceb6ee15b1445f97cd"
    ),
    "scripts/bsim_c10_work_v13.py": (
        "bb0a954f575e0524e5fddef046f33e0eb592cce8496dd63c35a9ee93247ce910"
    ),
}

V14_TRACKED_AUTHORITY_SHA256 = {
    "bsim/backfill-c10-fresh-v14.intent.toml": (
        "0413d4467f651fda40da9d1a0e838997cb578c5e2234fe01457b768fb30206f2"
    ),
    "operations/fidb-bsim-typed-canary-v14.service": (
        "15b7ce2490bd2bcb1213e0bf640680031eae5b6be5758c5025b7ffb637837cbd"
    ),
    "scripts/supervise_bsim_c10_v14.py": (
        "5141145fd9d1f6d5f2cb3bf8b74319974fc7664ebd4214f317a5085ea841f3fd"
    ),
    "scripts/bsim_c10_work_v14.py": (
        "b2f791695e0713c8e8504813b06f98b81b45b1d777db4c96aa2442071c0c8d44"
    ),
}

V15_TRACKED_AUTHORITY_SHA256 = {
    "bsim/backfill-c10-fresh-v15.intent.toml": (
        "47a5a77cf28bee21ecbc35784c1a3f8a6d3cc8bceedc0ebc465aa611741e55a3"
    ),
    "operations/fidb-bsim-typed-canary-v15.service": (
        "7a533e5fe6a1650e7b148ccd9713a844bc753171c5ee7d375810c7b7f2adf0cb"
    ),
    "scripts/supervise_bsim_c10_v15.py": (
        "87061e7401edcc75856f9b4043cac1c66982db1a72ede3b5987ec94325e549e8"
    ),
    "scripts/bsim_c10_work_v15.py": (
        "4ea6b9290380ae86a6bc8fa4be8c3f510ded6000b56d6f33f7a1ea10a35ea9cc"
    ),
}

V16_TRACKED_AUTHORITY_SHA256 = {
    "bsim/backfill-c10-fresh-v16.intent.toml": (
        "ca4109cb235de837969207f547d23c9830b7d5788f2de9cae4ded586e0f62ab5"
    ),
    "operations/fidb-bsim-typed-canary-v16.service": (
        "fe8c4d287fc30320bfbce6b8a02a5f5b670baa7000c139a990dd6ca18895887f"
    ),
    "scripts/supervise_bsim_c10_v16.py": (
        "75f828c30772282a9268e6631b72efdd3db55f7f53218dd7d93aad28a709a7c6"
    ),
    "scripts/bsim_c10_work_v16.py": (
        "b9692842da5c0e587b17f560735e06c495457546ee8a1a3b1b7f94765d0ecfaa"
    ),
}

V17_TRACKED_AUTHORITY_SHA256 = {
    "bsim/backfill-c10-fresh-v17.intent.toml": (
        "003f1f9ea128631afb037a84e492b461837c5355fe5b087f8dbef47fa11e4671"
    ),
    "operations/fidb-bsim-typed-canary-v17.service": (
        "8e4e746ca86317e86f411eced0226ef423b3f8b274ab34cd0f926c8ea1221b37"
    ),
    "scripts/supervise_bsim_c10_v17.py": (
        "03af2de1184223921686c2169c0a84cbee6cbbd16c40d0a9009aa3c30237cf1a"
    ),
    "scripts/bsim_c10_work_v17.py": (
        "8e26fd36d03c5a1618744fa51d3d40fac814733e1c2e66f30acf9cd364a8cc5c"
    ),
    "scripts/record_bsim_typed_terminal.py": (
        "5ef324b9698d9e39a791ac90d5dd1cc6c27afcdd542c1fe0c2d4de37e7c56042"
    ),
}

V18_TRACKED_AUTHORITY_SHA256 = {
    "bsim/backfill-c10-fresh-v18.intent.toml": (
        "43997d67d5bf9107e463f1f93c740dfc0319efce6c11241dd11c792fdf3ee884"
    ),
    "operations/fidb-bsim-typed-canary-v18.service": (
        "187fe1511015267cc080f879175a5995203fbbf8a1068d481d2dbe0a92d0d892"
    ),
    "operations/fidb-bsim-qualification-v18.service": (
        "dc55a1b444307022ccf847f7c061afc74bfba21881ab7ef748312b3c3cec9add"
    ),
    "scripts/supervise_bsim_c10_v18.py": (
        "1f500b1c492910568eecdab0d643cbbbaeb1bc195d6f8ff65064c8a95efa9af2"
    ),
    "scripts/bsim_c10_work_v18.py": (
        "c46429083a3619aca15531903f85a9b3917ef94bb296da70fd59e81278ce2b99"
    ),
    "scripts/probe_bsim_qualification_v18.py": (
        "880b83a32b242ee61d2dde0252dae08b48e0b8254a6744d540fbc353aba6a88d"
    ),
    "scripts/record_bsim_typed_terminal_v18.py": (
        "49fa456c6fb3396f1631cbe5f5df0db0cd8fbe684dbb69952a063d7184ff07cd"
    ),
    "scripts/record_bsim_qualification_terminal.py": (
        "774d87aa5939cab4842bba326e6b2f093e632a63edf92c15b289af7441cac989"
    ),
}

V19_TRACKED_AUTHORITY_SHA256 = {
    "bsim/backfill-c10-fresh-v19.intent.toml": (
        "88c0141a62236a4104039e77851635c383f7464befe3679c22ebb9eac969ab1f"
    ),
    "operations/fidb-bsim-typed-canary-v19.service": (
        "2c1f9d4726c9cd317167aa401ad38bcded2c81a825db1f1794960cd5e8c694fa"
    ),
    "operations/fidb-bsim-qualification-v19.service": (
        "62ca12fc561d94895b7ffceab7ce9091c726e3535af78d408e879d9bbeb1e7c8"
    ),
    "scripts/supervise_bsim_c10_v19.py": (
        "212f40d66597d9535e9f3a0042b8bd6257c08049285226a535b1a3411ece8edb"
    ),
    "scripts/bsim_c10_work_v19.py": (
        "051eb1631a90b5b2ce28b3928b27a5d3f0eac386f9bf71cf6d1e1a237e9bd7bb"
    ),
    "scripts/probe_bsim_qualification_v19.py": (
        "66efd8dbc4872333f2136402463a86d623568ddb5c28d52fd83b84323e56b6c5"
    ),
    "scripts/record_bsim_typed_terminal_v19.py": (
        "5a79fa3676559ab21dd57c57d5f71134cb1ce7fe706cb33d588432e95af398e3"
    ),
    "scripts/record_bsim_qualification_terminal_v19.py": (
        "c76d71c989cf8c411aeadaa164aa52337a81f26588704e2976ecc00cbadec397"
    ),
}


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


class BSimC10PlanTests(unittest.TestCase):
    def test_c10_materializer_entry_requires_isolated_python(self) -> None:
        isolated = SimpleNamespace(
            isolated=1,
            no_site=1,
            ignore_environment=1,
            dont_write_bytecode=1,
            optimize=0,
        )
        ambient = SimpleNamespace(
            isolated=0,
            no_site=0,
            ignore_environment=0,
            dont_write_bytecode=0,
            optimize=0,
        )
        with (
            patch.object(authority_materializer.sys, "flags", ambient),
            self.assertRaisesRegex(SystemExit, "requires exact .venv Python"),
        ):
            authority_materializer._require_isolated_entry()
        with (
            patch.object(authority_materializer.sys, "flags", isolated),
            patch.object(
                authority_materializer.sys,
                "executable",
                str(authority_materializer.PROJECT_ROOT / ".venv/bin/python"),
            ),
            patch.object(
                authority_materializer.sys,
                "pycache_prefix",
                authority_materializer.PYCACHE_PREFIX,
            ),
            patch.dict(os.environ, {"PYTHONPATH": "/hostile"}, clear=True),
        ):
            authority_materializer._require_isolated_entry()
            self.assertNotIn("PYTHONPATH", os.environ)
            self.assertEqual(os.environ["PATH"], "/usr/bin:/bin")
        with (
            patch.object(
                authority_materializer.sys,
                "flags",
                SimpleNamespace(
                    isolated=1,
                    no_site=1,
                    ignore_environment=1,
                    dont_write_bytecode=1,
                    optimize=2,
                ),
            ),
            patch.object(
                authority_materializer.sys,
                "executable",
                str(authority_materializer.PROJECT_ROOT / ".venv/bin/python"),
            ),
            patch.object(
                authority_materializer.sys,
                "pycache_prefix",
                authority_materializer.PYCACHE_PREFIX,
            ),
            self.assertRaisesRegex(SystemExit, "no optimization"),
        ):
            authority_materializer._require_isolated_entry()

    def test_cli_source_gate_rejects_dirty_or_revision_mismatched_intent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            intent = Path(temporary) / "intent.toml"
            intent.write_text(
                '[runtime]\nsource_git_tree = "' + "b" * 40 + '"\n',
                encoding="utf-8",
            )
            clean_gate = Mock(return_value={})
            with patch(
                "scripts.materialize_bsim_c10_authority._load_verified_module",
                return_value=SimpleNamespace(require_clean_source_authority=clean_gate),
            ):
                _require_cli_source_authority(intent)
            clean_gate.assert_called_once()
            dirty_gate = Mock(side_effect=ValueError("dirty source"))
            with patch(
                "scripts.materialize_bsim_c10_authority._load_verified_module",
                return_value=SimpleNamespace(require_clean_source_authority=dirty_gate),
            ):
                with self.assertRaisesRegex(SystemExit, "source-authority gate failed"):
                    _require_cli_source_authority(intent)

    def test_closed_set_import_path_is_exact_and_rejects_ambient_paths(self) -> None:
        profile = tomllib.loads(
            (REPOSITORY_ROOT / DEFAULT_INTENT).read_text(encoding="utf-8")
        )["runtime"]
        standard = [
            "/usr/lib/python314.zip",
            "/usr/lib/python3.14",
            "/usr/lib/python3.14/lib-dynload",
        ]
        source = str(REPOSITORY_ROOT / "src")
        site = str(REPOSITORY_ROOT / ".venv/lib/python3.14/site-packages")

        def seal_import_path(_source: Path, _site: Path) -> None:
            authority_materializer.sys.path[:] = [*standard[1:], source, site]

        isolated = SimpleNamespace(
            _seal_import_path=Mock(side_effect=seal_import_path),
            _verify_tree_authority=Mock(),
        )
        with (
            patch.object(authority_materializer, "_require_isolated_entry"),
            patch.object(
                authority_materializer,
                "_load_verified_module",
                return_value=isolated,
            ),
            patch.object(authority_materializer.sys, "path", [*standard, source]),
        ):
            authority_materializer._seal_closed_set_import_path(profile)
            self.assertEqual(
                authority_materializer.sys.path,
                [*standard[1:], source, site],
            )
            isolated._seal_import_path.assert_called_once_with(
                REPOSITORY_ROOT / "src",
                REPOSITORY_ROOT / ".venv/lib/python3.14/site-packages",
            )
            isolated._verify_tree_authority.assert_called_once()

        with (
            patch.object(authority_materializer, "_require_isolated_entry"),
            patch.object(
                authority_materializer.sys,
                "path",
                [*standard, source, "/hostile/site-packages"],
            ),
            self.assertRaisesRegex(ValueError, "unexpected import path"),
        ):
            authority_materializer._seal_closed_set_import_path(profile)

        changed = dict(profile)
        changed["python_site_packages"] = "/hostile/site-packages"
        with (
            patch.object(authority_materializer, "_require_isolated_entry"),
            self.assertRaisesRegex(ValueError, "python_site_packages"),
        ):
            authority_materializer._seal_closed_set_import_path(changed)

    def test_closed_set_planner_loads_reviewed_site_under_exact_isolation(
        self,
    ) -> None:
        executable = REPOSITORY_ROOT / ".venv/bin/python"
        materializer = REPOSITORY_ROOT / "scripts/materialize_bsim_c10_authority.py"
        code = f"""
import os
from pathlib import Path
import sys
import tomllib

root = Path({str(REPOSITORY_ROOT)!r})
materializer = Path({str(materializer)!r})
namespace = {{"__file__": str(materializer), "__name__": "_isolated_test"}}
payload = materializer.read_bytes()
exec(compile(payload, str(materializer), "exec"), namespace)
namespace["_require_isolated_entry"]()
sys.path.append(str(root / "src"))
profile = tomllib.loads(
    (root / "bsim/backfill-c10-fresh-v47.intent.toml").read_text()
)["runtime"]
api = namespace["_closed_set_api"](profile)
assert len(api) == 6
import pyghidra
site = (root / ".venv/lib/python3.14/site-packages").resolve()
Path(pyghidra.__file__).resolve().relative_to(site)
assert sys.path == [
    "/usr/lib/python3.14",
    "/usr/lib/python3.14/lib-dynload",
    str(root / "src"),
    str(site),
]
assert "PYTHONPATH" not in os.environ
"""
        result = subprocess.run(
            [
                str(executable),
                "-I",
                "-S",
                "-B",
                "-X",
                f"pycache_prefix={authority_materializer.PYCACHE_PREFIX}",
                "-c",
                code,
            ],
            cwd=REPOSITORY_ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
            env={
                "HOME": "/nonexistent",
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "/usr/bin:/bin",
                "PYTHONPATH": "/hostile",
                "TZ": "UTC",
            },
        )
        self.assertEqual(0, result.returncode, result.stderr or result.stdout)

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name)
        cls.source_path = cls.root / "sources/c-top10-v1.toml"
        cls.bridge_path = cls.root / "bsim/c10-analysis-policy-bridge-v1.json"
        cls.dispatch_path = cls.root / "bsim/workload-dispatch-c10-v1.toml"
        cls.receipt_path = (
            cls.root
            / "artifacts/exports/safeguards/fidb-c53-fidbf-v1-source-receipt.json"
        )
        cls.plan_path = cls.root / "bsim/backfill-c10-v1.toml"
        cls.fresh_plan_path = cls.root / "bsim/backfill-c10-fresh-v1.toml"

        source_lines = [
            'schema_version = "fidb-source-pack/v1"',
            'id = "c-top10-v1"',
            'label = "test C10"',
        ]
        source_sha256: dict[str, str] = {}
        for rank, library_id in enumerate(C10_LIBRARY_IDS, start=1):
            source_sha256[library_id] = _digest(f"source:{library_id}")
            source_lines.extend(
                [
                    "",
                    "[[source]]",
                    f"rank = {rank}",
                    f'id = "{library_id}"',
                    f'version = "{VERSIONS[library_id]}"',
                    f'sha256 = "{source_sha256[library_id]}"',
                ]
            )
        cls.source_path.parent.mkdir(parents=True, exist_ok=True)
        cls.source_path.write_text("\n".join(source_lines) + "\n", encoding="utf-8")

        selected_artifacts: list[dict[str, object]] = []
        bridge_entries: list[dict[str, object]] = []
        cls.first_pipeline: Path | None = None
        cls.first_project_parent: Path | None = None
        cls.first_object: Path | None = None
        for rank, library_id in enumerate(C10_LIBRARY_IDS, start=1):
            for cell_index in range(222):
                route_index, treatment_index = divmod(cell_index, 6)
                route_id = f"route-{route_index:02d}"
                treatment_id = f"treatment-{treatment_index}"
                identity = (
                    f"{library_id}@{VERSIONS[library_id]}:" f"{route_id}:{treatment_id}"
                )
                job_id = f"job-{rank:02d}-{cell_index:03d}"
                attempt = cls.root / f"artifacts/runs/{job_id}/attempt-1"
                seal_path = attempt / "artifacts/cell-seal.json"
                pipeline_path = attempt / "artifacts/libs/fidb_manifest.csv"
                pipeline_path.parent.mkdir(parents=True, exist_ok=True)
                pipeline_path.write_text(f"pipeline,{identity}\n", encoding="utf-8")
                projects = attempt / "work/ghidra/projects"
                projects.mkdir(parents=True, exist_ok=True)
                project_name = f"project-{rank:02d}-{cell_index:03d}"
                (projects / f"{project_name}.gpr").write_bytes(b"gpr")
                repository = projects / f"{project_name}.rep"
                repository.mkdir()
                (repository / "project.prp").write_bytes(b"x" * (cell_index + 1))
                references = attempt / "work/ghidra/references"
                references.mkdir(parents=True)
                (references / "input.o").write_bytes(
                    f"input:{identity}".encode("utf-8")
                )
                object_root = attempt / f"work/builds/{library_id}/objects"
                object_root.mkdir(parents=True)
                first_object = object_root / "first.o"
                second_object = object_root / "second.o"
                typed_canary_fixture = library_id == "lz4" and cell_index == 210
                first_object.write_bytes(b"x" * (cell_index + 1))
                second_object.write_bytes(b"y")
                objects = [first_object]
                if cell_index == 210:
                    canary_programs = 5 if typed_canary_fixture else rank + 10
                    for ordinal in range(2, canary_programs + 1):
                        extra_object = object_root / f"extra-{ordinal}.o"
                        extra_object.write_bytes(b"y" if ordinal == 2 else b"")
                        objects.append(extra_object)
                else:
                    objects.append(second_object)
                object_paths = [
                    path.relative_to(attempt).as_posix() for path in objects
                ]
                object_sha256 = [sha256_file(path) for path in objects]
                analysis = {
                    "analysis_profile": "fid-safe-default",
                    "ghidra_language": f"language-{rank}",
                    "ghidra_compiler_spec": "default",
                }
                sealed_timing = library_id == "openssl" and cell_index < 174
                seal: dict[str, object] = {
                    "schema_version": "fidb-cell-seal/v1",
                    "cell": {"resolved_cell_sha256": _digest(f"cell:{identity}")},
                    "pins": {
                        "recipe": {
                            "name": library_id,
                            "version": VERSIONS[library_id],
                            "sha256": source_sha256[library_id],
                        },
                        "toolchain": {"route": route_id},
                        "build": {"treatment": treatment_id},
                        "analysis": analysis,
                    },
                    "evidence": {
                        "analysis_artifact_kind": "archive_members",
                        "analysis_artifact_path": ";".join(object_paths),
                        "analysis_artifact_sha256": ";".join(object_sha256),
                        "object_count": len(objects),
                        "pipeline_manifest": {
                            "path": "artifacts/libs/fidb_manifest.csv",
                            "sha256": sha256_file(pipeline_path),
                            "bytes": pipeline_path.stat().st_size,
                        },
                    },
                    "counts": {
                        "programs": len(objects),
                        "attempted": 100 + cell_index,
                        "added": 90 + cell_index,
                    },
                    "timing": {
                        "spans": (
                            [
                                {
                                    "stage": "ghidra-import-analysis",
                                    "metrics": {
                                        "analysis_policy": "ghidra-fid-safe-analysis-v1"
                                    },
                                }
                            ]
                            if sealed_timing
                            else []
                        )
                    },
                }
                _write_json(seal_path, seal)
                seal_sha256 = sha256_file(seal_path)
                relative_seal = seal_path.relative_to(cls.root).as_posix()
                selected_artifacts.append(
                    {
                        "identity": identity,
                        "job_id": job_id,
                        "seal_path": relative_seal,
                        "seal_sha256": seal_sha256,
                    }
                )
                if not sealed_timing:
                    bridge_entries.append(
                        {
                            "source_cell_id": f"{job_id}/attempt-1",
                            "exact_identity": identity,
                            "cell_seal_sha256": seal_sha256,
                            "language_id": analysis["ghidra_language"],
                            "compiler_spec_id": analysis["ghidra_compiler_spec"],
                            "analysis_profile": analysis["analysis_profile"],
                            "analysis_policy_id": "ghidra-fid-safe-analysis-v1",
                            "admission_basis": (
                                "sealed-profile-plus-current-default-policy-authority"
                            ),
                        }
                    )
                if rank == 1 and cell_index == 0:
                    cls.first_pipeline = pipeline_path
                    cls.first_project_parent = projects
                    cls.first_object = first_object

        cls.bridge = {
            "schema_version": "fidb-bsim-analysis-policy-bridge/v1",
            "entry_count": len(bridge_entries),
            "entries": bridge_entries,
        }
        if len(bridge_entries) != 2_046:
            raise AssertionError("fixture must contain exactly 2,046 bridge rows")
        _write_json(cls.bridge_path, cls.bridge)
        cls.dispatch_path.write_text(
            'schema_version = "fidb-bsim-workload-dispatch/v1"\n',
            encoding="utf-8",
        )

        other_artifacts: list[dict[str, object]] = []
        remaining = 7_530
        for library_index in range(43):
            count = 180 if library_index == 42 else 175
            remaining -= count
            library_id = f"other-{library_index + 1:02d}"
            for cell_index in range(count):
                other_artifacts.append(
                    {
                        "identity": (
                            f"{library_id}@1.0:route-{cell_index:04d}:treatment-0"
                        )
                    }
                )
        if remaining != 0:
            raise AssertionError("fixture must contain exactly 7,530 excluded cells")
        artifacts = list(reversed([*selected_artifacts, *other_artifacts]))
        cls.receipt = {
            "schema_version": "fidb-export-safeguard/v1",
            "artifact_count": 9_750,
            "population_sha256": "a" * 64,
            "ledger_snapshot": {
                "path": "artifacts/exports/safeguards/fidb-c53-ledger.sqlite3",
                "sha256": "b" * 64,
                "bytes": 123,
            },
            "artifacts": artifacts,
        }
        _write_json(cls.receipt_path, cls.receipt)
        cls._write_plan()
        cls._write_fresh_plan()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    @classmethod
    def _write_plan(cls) -> None:
        ordered = ", ".join(f'"{value}"' for value in C10_LIBRARY_IDS)
        cls.plan_text = f"""schema_version = "fidb-bsim-backfill-plan/v2"
id = "c10-bsim-portable-generation-v1"
state = "approved-disarmed"

[source_population]
safeguard_receipt = "artifacts/exports/safeguards/fidb-c53-fidbf-v1-source-receipt.json"
safeguard_receipt_sha256 = "{sha256_file(cls.receipt_path)}"
population_sha256 = "{'a' * 64}"
ledger_snapshot = "artifacts/exports/safeguards/fidb-c53-ledger.sqlite3"
ledger_snapshot_sha256 = "{'b' * 64}"
expected_source_cells = 9750

[selection]
source_authority = "sources/c-top10-v1.toml"
source_authority_sha256 = "{sha256_file(cls.source_path)}"
ordered_libraries = [{ordered}]
expected_libraries = 10
expected_exact_cells = 2220
expected_cells_per_library = 222

[analysis_policy_bridge]
schema_version = "fidb-bsim-analysis-policy-bridge/v1"
path = "bsim/c10-analysis-policy-bridge-v1.json"
sha256 = "{sha256_file(cls.bridge_path)}"
entry_count = 2046

[dispatch]
path = "bsim/workload-dispatch-c10-v1.toml"
sha256 = "{sha256_file(cls.dispatch_path)}"

[outputs]
runtime_root = "var/fidb-bsim/c10-bsim-portable-generation-v1"
work_ledger = "var/fidb-bsim/c10-bsim-portable-generation-v1/work-ledger.sqlite3"
canary_root = "var/fidb-bsim/c10-bsim-portable-generation-v1/canaries"
production_root = "var/fidb-bsim/c10-bsim-portable-generation-v1/production"
qualification_root = "var/fidb-bsim/c10-bsim-portable-generation-v1/qualifications"
worker_resolution_root = "var/fidb-bsim/c10-bsim-portable-generation-v1/worker-resolutions"
report_root = "var/fidb-bsim/scheduled-c10-20261012"
typed_canary_root = "var/fidb-bsim/c10-bsim-portable-generation-v1/typed-canary"

[chunking]
canary_max_cells_per_chunk = 1
canary_max_project_apparent_bytes_per_chunk = 1000000
canary_max_fid_attempted_functions_per_chunk = 1000000
production_max_cells_per_chunk = 50
production_max_project_apparent_bytes_per_chunk = 1000000
production_max_fid_attempted_functions_per_chunk = 1000000
"""
        cls.plan_path.parent.mkdir(parents=True, exist_ok=True)
        cls.plan_path.write_text(cls.plan_text, encoding="utf-8")

    @classmethod
    def _write_fresh_plan(cls) -> None:
        legacy_chunking = """[chunking]
canary_max_cells_per_chunk = 1
canary_max_project_apparent_bytes_per_chunk = 1000000
canary_max_fid_attempted_functions_per_chunk = 1000000
production_max_cells_per_chunk = 50
production_max_project_apparent_bytes_per_chunk = 1000000
production_max_fid_attempted_functions_per_chunk = 1000000
"""
        fresh_chunking = """[chunking]
mode = "library-granular"
canary_max_cells_per_chunk = 1
production_cells_per_library = 222
expected_canary_chunks = 10
expected_production_chunks = 10
canaries_are_scratch_qualifications = true
canary_cells_excluded_from_production = false
homogeneous_library_required = true
oversized_single_cell_allowed = false
"""
        sealed_inputs = """[sealed_inputs]
mode = "fresh-sealed-object-import"
authority = "cell-seal-evidence-analysis-artifacts"
inventory_order = "cell-seal-semicolon-order"
digest_algorithm = "sha256"
rehash_before_import = true
require_one_program_per_object = true
retained_project_role = "comparison-only-optional"
project_creation = "isolated-clean-create"

"""
        typed_canary = """[typed_canary]
mode = "isolated-one-cell-prearm"
selection = "minimum-program-count-among-exact-p95-canary-chunks"
chunk_id = "canary-06-lz4"
library_id = "lz4"
workload_stratum_id = "c10-lz4"
expected_cells = 1
expected_programs = 5
max_workers = 1
require_h2_round_trip = true
required_before_production_arm = true
counts_toward_stratum_qualification = false
require_terminal_evidence = true
systemd_unit = "fidb-bsim-typed-canary-v47.service"

"""
        qualification = """[qualification]
canary_selection = "p95-sealed-object-bytes-per-exact-library-stratum"
expected_canary_chunks = 10
require_h2_round_trip = true
require_exact_scheduled_path = true
require_all_strata_before_arm = true
systemd_unit = "fidb-bsim-qualification-v47.service"

"""
        fresh_text = (
            cls.plan_text.replace(
                "[outputs]\n",
                sealed_inputs + typed_canary + qualification + "[outputs]\n",
            )
            .replace(legacy_chunking, fresh_chunking)
            .replace(
                'work_ledger = "var/fidb-bsim/c10-bsim-portable-generation-v1/work-ledger.sqlite3"',
                'work_ledger = "var/fidb-bsim/c10-bsim-portable-generation-v1/qualification-ledger.sqlite3"\n'
                'coordinator_database = "var/fidb-bsim/c10-bsim-portable-generation-v1/coordinator.sqlite3"',
            )
        )
        if fresh_text == cls.plan_text:
            raise AssertionError("fresh fixture did not change the legacy plan")
        cls.fresh_plan_path.write_text(fresh_text, encoding="utf-8")

    def test_materializes_exact_ranked_homogeneous_population(self) -> None:
        manifest = build_manifest(self.root, self.plan_path)
        self.assertEqual(
            manifest["schema_version"], "fidb-bsim-c10-materialized-work-plan/v1"
        )
        self.assertEqual(9_750, manifest["counts"]["source_cells"])
        self.assertEqual(53, manifest["counts"]["source_libraries"])
        self.assertEqual(2_220, manifest["counts"]["selected_cells"])
        self.assertEqual(10, manifest["counts"]["selected_libraries"])
        self.assertEqual(2_046, manifest["counts"]["bridge_cells"])
        self.assertEqual(174, manifest["counts"]["sealed_timing_policy_cells"])
        self.assertEqual(10, manifest["counts"]["canary_cells"])
        self.assertEqual(2_210, manifest["counts"]["production_cells"])
        self.assertEqual(10, manifest["counts"]["canary_chunks"])
        self.assertEqual(50, manifest["counts"]["production_chunks"])
        self.assertEqual(
            list(C10_LIBRARY_IDS),
            [row["id"] for row in manifest["selection"]["ordered_libraries"]],
        )
        self.assertEqual(
            manifest["selected_population_sha256"],
            manifest["selection"]["selected_population_sha256"],
        )
        self.assertEqual(64, len(manifest["selected_population_sha256"]))
        self.assertEqual(manifest["supervisor_order"], manifest["explicit_chunk_order"])
        self.assertEqual(
            [row["chunk_id"] for row in manifest["chunks"]["canary_chunks"]],
            manifest["supervisor_order"][:10],
        )

        chunks = [
            *manifest["chunks"]["canary_chunks"],
            *manifest["chunks"]["production_chunks"],
        ]
        selected_ids = {row["source_cell_id"] for row in manifest["work_items"]}
        chunked_ids = [
            source_cell_id
            for chunk in chunks
            for source_cell_id in chunk["source_cell_ids"]
        ]
        self.assertEqual(2_220, len(chunked_ids))
        self.assertEqual(selected_ids, set(chunked_ids))
        self.assertEqual(len(chunked_ids), len(set(chunked_ids)))
        for chunk in chunks:
            self.assertEqual(
                {chunk["library_id"]},
                {identity.split("@", 1)[0] for identity in chunk["exact_identities"]},
            )
            self.assertIn(chunk["library_id"], chunk["chunk_id"])
            self.assertEqual(f"c10-{chunk['library_id']}", chunk["workload_stratum_id"])
            self.assertLessEqual(chunk["cell_count"], 50)
        self.assertTrue(
            all(
                row["requires_h2_round_trip"] and row["cell_count"] == 1
                for row in manifest["chunks"]["canary_chunks"]
            )
        )
        self.assertTrue(
            all(
                not row["requires_h2_round_trip"]
                for row in manifest["chunks"]["production_chunks"]
            )
        )

        expected_p95_index = math.ceil(222 * 0.95) - 1
        self.assertEqual(210, expected_p95_index)
        for canary in manifest["canaries"]:
            self.assertTrue(canary["exact_identity"].endswith("route-35:treatment-0"))

        first = manifest["work_items"][0]
        self.assertEqual(
            project_tree_snapshot(self.first_project_parent, "project-01-000"),
            first["project_tree_snapshot"],
        )
        rendered = render_manifest(manifest)
        self.assertNotIn(str(self.root), rendered)
        self.assertEqual(
            rendered,
            render_manifest(build_manifest(self.root, self.plan_path)),
        )

    def test_write_refuses_overwrite_and_check_is_byte_exact(self) -> None:
        manifest = build_manifest(self.root, self.plan_path)
        rendered = render_manifest(manifest)
        output = self.root / "output/c10.json"
        write_or_check(output, rendered, check=False)
        with self.assertRaisesRegex(C10PlanError, "refusing to overwrite"):
            write_or_check(output, rendered, check=False)
        write_or_check(output, rendered, check=True)
        with self.assertRaisesRegex(C10PlanError, "stale"):
            write_or_check(output, rendered + " ", check=True)

    def test_fresh_mode_rehashes_sealed_objects_and_builds_ten_library_chunks(
        self,
    ) -> None:
        manifest = build_manifest(self.root, self.fresh_plan_path)
        self.assertEqual(
            "fresh-sealed-object-import", manifest["input_capture"]["mode"]
        )
        self.assertEqual(
            "fidb-bsim-c10-selected-population/v2",
            manifest["selection"]["selected_population_schema"],
        )
        self.assertEqual(
            "fidb-bsim-c10-sealed-object-population/v1",
            manifest["sealed_object_population"]["schema_version"],
        )
        self.assertEqual(2_220, manifest["sealed_object_population"]["cell_count"])
        self.assertEqual(4_564, manifest["sealed_object_population"]["object_count"])
        self.assertEqual(249_750, manifest["sealed_object_population"]["bytes"])
        self.assertEqual(64, len(manifest["sealed_object_population"]["sha256"]))
        self.assertEqual(4_564, manifest["counts"]["sealed_object_occurrences"])
        self.assertEqual(249_750, manifest["counts"]["sealed_object_bytes"])
        self.assertEqual(2_220, manifest["counts"]["production_cells"])
        self.assertEqual(10, manifest["counts"]["production_chunks"])
        self.assertEqual(10, manifest["counts"]["canary_cells"])
        self.assertEqual(10, manifest["counts"]["canary_chunks"])
        typed_canary = manifest["typed_canary"]
        self.assertEqual(
            "fidb-bsim-c10-typed-canary/v1", typed_canary["schema_version"]
        )
        self.assertEqual("canary-06-lz4", typed_canary["chunk_id"])
        self.assertEqual("lz4", typed_canary["library_id"])
        self.assertEqual(1, typed_canary["expected_cells"])
        self.assertEqual(5, typed_canary["expected_programs"])
        self.assertEqual("none", typed_canary["production_admission_effect"])

        production = manifest["chunks"]["production_chunks"]
        self.assertEqual(
            list(C10_LIBRARY_IDS), [row["library_id"] for row in production]
        )
        self.assertTrue(all(row["cell_count"] == 222 for row in production))
        self.assertTrue(all(not row["requires_h2_round_trip"] for row in production))
        production_ids = [
            source_cell_id
            for chunk in production
            for source_cell_id in chunk["source_cell_ids"]
        ]
        selected_ids = {row["source_cell_id"] for row in manifest["work_items"]}
        self.assertEqual(2_220, len(production_ids))
        self.assertEqual(2_220, len(set(production_ids)))
        self.assertEqual(selected_ids, set(production_ids))

        canary_ids = {
            chunk["source_cell_ids"][0] for chunk in manifest["chunks"]["canary_chunks"]
        }
        self.assertEqual(10, len(canary_ids))
        self.assertTrue(canary_ids.issubset(set(production_ids)))
        self.assertEqual(
            [row["chunk_id"] for row in manifest["chunks"]["canary_chunks"]],
            manifest["explicit_chunk_order"][:10],
        )
        self.assertEqual(
            [row["chunk_id"] for row in production],
            manifest["explicit_chunk_order"][10:],
        )
        for canary in manifest["canaries"]:
            self.assertEqual("p95-sealed-object-bytes", canary["selection"])
            self.assertTrue(canary["exact_identity"].endswith("route-35:treatment-0"))
            self.assertEqual(212, canary["sealed_object_bytes"])

        first = manifest["work_items"][0]
        self.assertEqual(2, first["sealed_object_count"])
        self.assertEqual(2, first["sealed_object_bytes"])
        self.assertEqual(
            "fidb-bsim-sealed-object-inventory/v1",
            first["sealed_object_inventory"]["schema_version"],
        )
        self.assertEqual(64, len(first["sealed_object_inventory"]["inventory_sha256"]))
        self.assertEqual(
            [1, 2],
            [row["position"] for row in first["sealed_object_inventory"]["objects"]],
        )
        self.assertEqual(
            ["0001-first.o", "0002-second.o"],
            [row["import_name"] for row in first["sealed_object_inventory"]["objects"]],
        )
        self.assertEqual(
            sha256_file(self.first_object),
            first["sealed_object_inventory"]["objects"][0]["sha256"],
        )
        self.assertEqual(
            first["cell_seal_sha256"],
            first["sealed_object_inventory"]["cell_seal_sha256"],
        )
        self.assertFalse(first["comparison_project"]["available"])
        self.assertEqual(
            "comparison-only-out-of-band-qualification",
            first["comparison_project"]["role"],
        )
        self.assertEqual(
            "not-resolved-by-production-authority",
            first["comparison_project"]["reason"],
        )
        self.assertNotIn("project_tree_snapshot", first["comparison_project"])
        self.assertNotIn("project_tree_snapshot", first)
        self.assertEqual(
            render_manifest(manifest),
            render_manifest(build_manifest(self.root, self.fresh_plan_path)),
        )

    def test_fresh_mode_rejects_sealed_object_content_drift(self) -> None:
        original = self.first_object.read_bytes()
        try:
            self.first_object.write_bytes(original + b"drift")
            with self.assertRaisesRegex(C10PlanError, "sealed object.*digest mismatch"):
                build_manifest(self.root, self.fresh_plan_path)
        finally:
            self.first_object.write_bytes(original)

    def test_fresh_mode_renders_closed_disarmed_standard_queue(self) -> None:
        manifest = build_manifest(self.root, self.fresh_plan_path)
        manifest_output = self.root / "output/fresh-materialized-plan.json"
        queue_output = self.root / "output/fresh-queue.toml"
        manifest_rendered = render_manifest(manifest)
        queue_rendered = render_disarmed_queue(self.root, manifest_output, manifest)
        write_closed_outputs(
            manifest_output,
            manifest_rendered,
            queue_output,
            queue_rendered,
            check=False,
        )
        write_closed_outputs(
            manifest_output,
            manifest_rendered,
            queue_output,
            queue_rendered,
            check=True,
        )

        config = QueueConfig.load(queue_output, self.root)
        self.assertFalse(config.armed)
        self.assertEqual(manifest["campaign_id"], config.name)
        self.assertEqual(
            manifest["campaign_id"],
            Path(manifest["execution"]["campaign_root"]).name,
        )
        self.assertEqual(
            manifest["campaign_id"],
            Path(manifest["execution"]["output_root"]).name,
        )
        self.assertEqual(10, config.max_workers)
        self.assertEqual(3, config.max_attempts)
        self.assertEqual(60, config.retry_backoff_seconds)
        self.assertEqual(300, config.retry_backoff_max_seconds)
        self.assertEqual(
            tuple(f"c10-{library_id}" for library_id in C10_LIBRARY_IDS),
            config.batch_order,
        )

        armed_output = self.root / "output/fresh-armed-queue.toml"
        armed_output.write_text(
            render_armed_queue(self.root, manifest_output, manifest),
            encoding="utf-8",
        )
        armed = QueueConfig.load(armed_output, self.root)
        self.assertTrue(armed.armed)
        self.assertEqual(manifest["campaign_id"], armed.name)
        self.assertEqual(config.batch_order, armed.batch_order)
        self.assertEqual(config.operations.document(), armed.operations.document())
        self.assertEqual(10, len(config.batches))
        self.assertEqual(
            config.batch_order, tuple(batch.id for batch in config.batches)
        )
        self.assertTrue(all(batch.executions == 222 for batch in config.batches))
        self.assertEqual(
            tuple((batch.id,) for batch in config.batches),
            tuple(batch.matrices for batch in config.batches),
        )
        self.assertFalse(config.operations.schedule.enabled)
        self.assertTrue(config.operations.schedule.finish_started_batch)
        self.assertFalse(config.operations.schedule.chain_batches)
        self.assertFalse(config.operations.schedule.tail_fill.enabled)

        typed_output = self.root / "output/fresh-typed-canary-queue.toml"
        typed_output.write_text(
            render_typed_canary_queue(self.root, manifest_output, manifest),
            encoding="utf-8",
        )
        typed = QueueConfig.load(typed_output, self.root)
        self.assertTrue(typed.armed)
        self.assertEqual(1, typed.max_workers)
        self.assertEqual(("typed-canary-lz4",), typed.batch_order)
        self.assertEqual(1, typed.batches[0].executions)
        self.assertFalse(typed.operations.schedule.chain_batches)
        self.assertFalse(typed.operations.schedule.tail_fill.enabled)

    def test_fresh_successor_selects_only_exact_unfinished_openssl_tail(
        self,
    ) -> None:
        predecessor = build_manifest(self.root, self.fresh_plan_path)
        openssl_ids = predecessor["chunks"]["production_chunks"][0]["source_cell_ids"]
        population_path = self.root / "bsim/continuations/v30-openssl-v31.json"
        cells = []
        for position, source_cell_id in enumerate(openssl_ids, start=1):
            if position <= 126:
                state = "complete"
            elif position <= 132:
                state = "quarantined"
            else:
                state = "unfinished"
            cells.append(
                {
                    "position": position,
                    "job_id": f"predecessor-{position:03d}",
                    "source_cell_id": source_cell_id,
                    "predecessor_state": state,
                }
            )
        population = {
            "schema_version": "fidb-bsim-successor-population/v1",
            "predecessor": {
                "campaign_id": "c10-bsim-fresh-sealed-generation-v30",
                "batch_id": "c10-openssl",
            },
            "counts": {"complete": 126, "quarantined": 6, "unfinished": 90},
            "cells": cells,
        }
        population["population_sha256"] = _successor_population_sha256(population)
        _write_json(population_path, population)
        continuation = f"""[continuation]
mode = "unfinished-cells-after-reviewed-cutover"
predecessor_campaign = "c10-bsim-fresh-sealed-generation-v30"
predecessor_batch = "c10-openssl"
population_manifest = "bsim/continuations/v30-openssl-v31.json"
population_manifest_sha256 = "{sha256_file(population_path)}"
population_sha256 = "{population['population_sha256']}"
expected_predecessor_jobs = 222
expected_unfinished_cells = 90
included_predecessor_states = ["unfinished"]
completed_and_quarantined_role = "external-predecessor-evidence"

"""
        plan_path = self.root / "bsim/backfill-c10-fresh-successor.toml"
        plan_path.write_text(
            self.fresh_plan_path.read_text(encoding="utf-8").replace(
                "[sealed_inputs]\n", continuation + "[sealed_inputs]\n"
            ),
            encoding="utf-8",
        )

        manifest = build_manifest(self.root, plan_path)
        production = manifest["chunks"]["production_chunks"]
        self.assertEqual(10, len(manifest["chunks"]["canary_chunks"]))
        self.assertEqual(1, len(production))
        self.assertEqual("openssl", production[0]["library_id"])
        self.assertEqual(90, production[0]["cell_count"])
        self.assertEqual(openssl_ids[132:], production[0]["source_cell_ids"])
        self.assertEqual(90, manifest["counts"]["production_cells"])
        self.assertEqual(90, manifest["continuation"]["selected_cells"])

        manifest_path = self.root / "output/successor-materialized-plan.json"
        queue_path = self.root / "output/successor-queue.toml"
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.write_text(render_manifest(manifest), encoding="utf-8")
        queue_path.write_text(
            render_disarmed_queue(self.root, manifest_path, manifest),
            encoding="utf-8",
        )
        config = QueueConfig.load(queue_path, self.root)
        self.assertEqual(("c10-openssl",), config.batch_order)
        self.assertEqual(90, config.batches[0].executions)

    def test_terminal_successor_selects_only_exact_quarantined_openssl_cells(
        self,
    ) -> None:
        predecessor = build_manifest(self.root, self.fresh_plan_path)
        openssl_ids = predecessor["chunks"]["production_chunks"][0]["source_cell_ids"][
            :3
        ]
        population_path = self.root / "bsim/continuations/v39-openssl-v47.json"
        cells = [
            {
                "position": position,
                "job_id": f"predecessor-{position:03d}",
                "source_cell_id": source_cell_id,
                "predecessor_state": "quarantined",
            }
            for position, source_cell_id in enumerate(openssl_ids, start=1)
        ]
        population = {
            "schema_version": "fidb-bsim-successor-population/v1",
            "predecessor": {
                "campaign_id": "c10-bsim-fresh-sealed-generation-v39",
                "batch_id": "c10-openssl",
            },
            "counts": {"complete": 0, "quarantined": 3, "unfinished": 0},
            "cells": cells,
        }
        population["population_sha256"] = _successor_population_sha256(population)
        _write_json(population_path, population)
        continuation = f"""[continuation]
mode = "quarantined-cells-after-reviewed-terminal"
predecessor_campaign = "c10-bsim-fresh-sealed-generation-v39"
predecessor_batch = "c10-openssl"
population_manifest = "bsim/continuations/v39-openssl-v47.json"
population_manifest_sha256 = "{sha256_file(population_path)}"
population_sha256 = "{population['population_sha256']}"
expected_predecessor_jobs = 3
expected_recovery_cells = 3
included_predecessor_states = ["quarantined"]
selected_predecessor_state = "quarantined"
unselected_predecessor_role = "external-predecessor-evidence"

"""
        plan_path = self.root / "bsim/backfill-c10-fresh-recovery.toml"
        plan_path.write_text(
            self.fresh_plan_path.read_text(encoding="utf-8").replace(
                "[sealed_inputs]\n", continuation + "[sealed_inputs]\n"
            ),
            encoding="utf-8",
        )

        manifest = build_manifest(self.root, plan_path)
        production = manifest["chunks"]["production_chunks"]
        self.assertEqual(1, len(production))
        self.assertEqual(3, production[0]["cell_count"])
        self.assertEqual(
            openssl_ids[:3],
            production[0]["source_cell_ids"],
        )
        self.assertEqual(3, manifest["counts"]["production_cells"])
        self.assertEqual("quarantined", manifest["continuation"]["selected_state"])
        self.assertEqual(3, manifest["continuation"]["selected_cells"])

    def test_fresh_mode_rejects_runtime_root_campaign_drift(self) -> None:
        original = self.fresh_plan_path.read_text(encoding="utf-8")
        try:
            changed = original.replace(
                'runtime_root = "var/fidb-bsim/c10-bsim-portable-generation-v1"',
                'runtime_root = "var/fidb-bsim/a-different-campaign"',
            )
            self.assertNotEqual(original, changed)
            self.fresh_plan_path.write_text(changed, encoding="utf-8")
            with self.assertRaisesRegex(C10PlanError, "runtime root basename"):
                build_manifest(self.root, self.fresh_plan_path)
        finally:
            self.fresh_plan_path.write_text(original, encoding="utf-8")

    def test_queue_renderer_rejects_manifest_execution_campaign_drift(self) -> None:
        manifest = build_manifest(self.root, self.fresh_plan_path)
        changed = json.loads(json.dumps(manifest))
        changed["execution"]["output_root"] = "var/fidb-bsim/a-different-campaign"
        with self.assertRaisesRegex(C10PlanError, "differs from the campaign ID"):
            render_disarmed_queue(
                self.root,
                self.root / "output/fresh-materialized-plan.json",
                changed,
            )

    def test_rejects_any_change_to_ranked_library_scope(self) -> None:
        original = self.plan_path.read_text(encoding="utf-8")
        try:
            changed = original.replace(
                'ordered_libraries = ["openssl", "sqlite"',
                'ordered_libraries = ["sqlite", "openssl"',
            )
            self.plan_path.write_text(changed, encoding="utf-8")
            with self.assertRaisesRegex(C10PlanError, "ordered C10 library list"):
                build_manifest(self.root, self.plan_path)
        finally:
            self.plan_path.write_text(original, encoding="utf-8")

    def test_rejects_pipeline_manifest_drift(self) -> None:
        original = self.first_pipeline.read_bytes()
        try:
            self.first_pipeline.write_bytes(original + b"drift")
            with self.assertRaisesRegex(
                C10PlanError, "pipeline-manifest digest changed"
            ):
                build_manifest(self.root, self.plan_path)
        finally:
            self.first_pipeline.write_bytes(original)

    def test_rejects_inexact_2046_case_policy_bridge(self) -> None:
        original_bridge = self.bridge_path.read_text(encoding="utf-8")
        original_plan = self.plan_path.read_text(encoding="utf-8")
        try:
            changed = json.loads(original_bridge)
            changed["entries"][0]["cell_seal_sha256"] = "f" * 64
            _write_json(self.bridge_path, changed)
            changed_plan = original_plan.replace(
                f'sha256 = "{hashlib.sha256(original_bridge.encode()).hexdigest()}"',
                f'sha256 = "{sha256_file(self.bridge_path)}"',
            )
            self.plan_path.write_text(changed_plan, encoding="utf-8")
            with self.assertRaisesRegex(C10PlanError, "analysis-policy bridge differs"):
                build_manifest(self.root, self.plan_path)
        finally:
            self.bridge_path.write_text(original_bridge, encoding="utf-8")
            self.plan_path.write_text(original_plan, encoding="utf-8")


class BSimC10FreshAuthorityTests(unittest.TestCase):
    def test_v13_tracked_authority_is_preserved_byte_for_byte(self) -> None:
        for relative, expected in V13_TRACKED_AUTHORITY_SHA256.items():
            with self.subTest(relative=relative):
                self.assertEqual(
                    expected,
                    hashlib.sha256(
                        (REPOSITORY_ROOT / relative).read_bytes()
                    ).hexdigest(),
                )

    def test_v14_tracked_authority_is_preserved_byte_for_byte(self) -> None:
        for relative, expected in V14_TRACKED_AUTHORITY_SHA256.items():
            with self.subTest(relative=relative):
                self.assertEqual(
                    expected,
                    hashlib.sha256(
                        (REPOSITORY_ROOT / relative).read_bytes()
                    ).hexdigest(),
                )

    def test_v15_tracked_authority_is_preserved_byte_for_byte(self) -> None:
        for relative, expected in V15_TRACKED_AUTHORITY_SHA256.items():
            with self.subTest(relative=relative):
                self.assertEqual(
                    expected,
                    hashlib.sha256(
                        (REPOSITORY_ROOT / relative).read_bytes()
                    ).hexdigest(),
                )

    def test_v16_tracked_authority_is_preserved_byte_for_byte(self) -> None:
        for relative, expected in V16_TRACKED_AUTHORITY_SHA256.items():
            with self.subTest(relative=relative):
                self.assertEqual(
                    expected,
                    hashlib.sha256(
                        (REPOSITORY_ROOT / relative).read_bytes()
                    ).hexdigest(),
                )

    def test_v17_tracked_authority_is_preserved_byte_for_byte(self) -> None:
        for relative, expected in V17_TRACKED_AUTHORITY_SHA256.items():
            with self.subTest(relative=relative):
                self.assertEqual(
                    expected,
                    hashlib.sha256(
                        (REPOSITORY_ROOT / relative).read_bytes()
                    ).hexdigest(),
                )

    def test_v18_tracked_authority_is_preserved_byte_for_byte(self) -> None:
        for relative, expected in V18_TRACKED_AUTHORITY_SHA256.items():
            with self.subTest(relative=relative):
                self.assertEqual(
                    expected,
                    hashlib.sha256(
                        (REPOSITORY_ROOT / relative).read_bytes()
                    ).hexdigest(),
                )

    def test_v19_tracked_authority_is_preserved_byte_for_byte(self) -> None:
        for relative, expected in V19_TRACKED_AUTHORITY_SHA256.items():
            with self.subTest(relative=relative):
                self.assertEqual(
                    expected,
                    hashlib.sha256(
                        (REPOSITORY_ROOT / relative).read_bytes()
                    ).hexdigest(),
                )

    def _reviewed_intent(self, directory: Path) -> Path:
        source = (REPOSITORY_ROOT / DEFAULT_INTENT).read_text(encoding="utf-8")
        document = tomllib.loads(source)
        self.assertEqual(REVIEWED_INTENT_STATE, document["state"])
        destination = directory / DEFAULT_INTENT.name
        destination.write_text(source, encoding="utf-8")
        return destination

    @staticmethod
    def _render_provisional_fixture(intent: Path) -> str:
        """Render code-shape fixtures while the checked-in source pin is stale.

        Production materialization never uses this path: its CLI clean-tree
        gate recomputes and validates the complete ``src`` authority first.
        """

        with patch(
            "fidb_poc.bsim_runtime.validate_sealed_runtime_profile",
            return_value={"fixture": True},
        ):
            return build_authority(intent)

    def test_v47_intent_records_explicit_human_review_before_materialization(
        self,
    ) -> None:
        intent = REPOSITORY_ROOT / DEFAULT_INTENT
        document = tomllib.loads(intent.read_text(encoding="utf-8"))
        self.assertEqual(REVIEWED_INTENT_STATE, document["state"])
        self.assertEqual(
            CURRENT_CAMPAIGN_ID,
            tomllib.loads(self._render_provisional_fixture(intent))["id"],
        )

    def test_v47_source_manifest_pin_is_recomputed_not_second_hardcoded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            intent = self._reviewed_intent(Path(temporary))
            original = intent.read_text(encoding="utf-8")
            document = tomllib.loads(original)
            current = document["runtime"]["python_project_source_manifest_sha256"]
            changed = original.replace(
                f'python_project_source_manifest_sha256 = "{current}"',
                f'python_project_source_manifest_sha256 = "{"0" * 64}"',
            )
            self.assertNotEqual(original, changed)
            intent.write_text(changed, encoding="utf-8")
            with self.assertRaisesRegex(
                ValueError, "tree or manifest authority object changed"
            ):
                build_authority(intent)

    def test_v47_closed_authority_paths_share_one_campaign_identity(self) -> None:
        intent = tomllib.loads(
            (REPOSITORY_ROOT / DEFAULT_INTENT).read_text(encoding="utf-8")
        )
        outputs = intent["outputs"]
        self.assertEqual(CURRENT_CAMPAIGN_ID, intent["id"])
        self.assertEqual(CURRENT_CAMPAIGN_ID, Path(outputs["runtime_root"]).name)
        self.assertEqual(
            DEFAULT_INTENT, Path("bsim/backfill-c10-fresh-v47.intent.toml")
        )
        self.assertEqual(DEFAULT_PLAN, Path("bsim/backfill-c10-fresh-v47.toml"))
        self.assertEqual(DEFAULT_MANIFEST, Path(outputs["materialized_manifest"]))
        self.assertEqual(DEFAULT_QUEUE, Path(outputs["queue_authority"]))
        self.assertEqual(DEFAULT_ARMED_QUEUE, Path(outputs["armed_queue_authority"]))
        self.assertEqual(
            DEFAULT_TYPED_CANARY_QUEUE,
            Path(outputs["typed_canary_queue_authority"]),
        )
        self.assertEqual(
            6,
            len(
                {
                    DEFAULT_INTENT,
                    DEFAULT_PLAN,
                    DEFAULT_MANIFEST,
                    DEFAULT_QUEUE,
                    DEFAULT_ARMED_QUEUE,
                    DEFAULT_TYPED_CANARY_QUEUE,
                }
            ),
        )
        self.assertEqual(DEFAULT_QUEUE, CLI_DEFAULT_QUEUE)
        self.assertEqual(Path(outputs["coordinator_database"]), CLI_DEFAULT_STATE)
        self.assertEqual(
            Path(outputs["runtime_root"]) / "typed-canary",
            Path(outputs["typed_canary_root"]),
        )

        environment = (
            REPOSITORY_ROOT / "operations/bsim-worker.env.example"
        ).read_text(encoding="utf-8")
        service = (REPOSITORY_ROOT / "operations/fidb-bsim-worker@.service").read_text(
            encoding="utf-8"
        )
        self.assertIn(str(DEFAULT_ARMED_QUEUE), environment)
        self.assertIn(str(CLI_DEFAULT_STATE), environment)
        self.assertIn(str(DEFAULT_QUEUE), service)
        self.assertIn(str(DEFAULT_ARMED_QUEUE), service)

    def test_successor_authority_pins_shared_coordinator_not_legacy_supervisor(
        self,
    ) -> None:
        temporary = tempfile.TemporaryDirectory(dir=REPOSITORY_ROOT)
        self.addCleanup(temporary.cleanup)
        rendered = self._render_provisional_fixture(
            self._reviewed_intent(Path(temporary.name))
        )
        authority = tomllib.loads(rendered)
        self.assertEqual(CURRENT_CAMPAIGN_ID, authority["id"])
        self.assertEqual(
            [
                "zstd",
                "pcre2",
                "lz4",
                "gettext",
                "nghttp2",
                "readline",
                "gmp",
            ],
            authority["production_scope"]["selected_libraries"],
        )
        self.assertEqual(
            1_554, authority["production_scope"]["expected_production_cells"]
        )
        self.assertEqual(10, authority["chunking"]["expected_canary_chunks"])
        self.assertEqual(10, authority["chunking"]["expected_production_chunks"])
        execution = authority["execution"]
        self.assertEqual("src/fidb_poc/coordinator.py", execution["coordinator_module"])
        self.assertEqual(
            "src/fidb_poc/coordinator_config.py",
            execution["coordinator_config_module"],
        )
        catalogue = authority["catalogue"]
        catalogue_schema = REPOSITORY_ROOT / catalogue["evidence_schema"]
        self.assertEqual(
            sha256_file(catalogue_schema), catalogue["evidence_schema_sha256"]
        )
        self.assertEqual(
            "src/fidb_poc/plan_request.py", execution["plan_request_module"]
        )
        self.assertEqual("src/fidb_poc/bsim_evidence.py", execution["evidence_module"])
        self.assertEqual(
            "src/fidb_poc/bsim_capture_contract.py",
            execution["capture_contract_module"],
        )
        self.assertEqual("src/fidb_poc/pipeline.py", execution["pipeline_module"])
        self.assertEqual(
            "src/fidb_poc/validation_analysis.py",
            execution["validation_analysis_module"],
        )
        self.assertEqual(
            "src/fidb_poc/operations_policy.py",
            execution["operations_policy_module"],
        )
        for key in (
            "coordinator_config_module_sha256",
            "plan_request_module_sha256",
            "evidence_module_sha256",
            "capture_contract_module_sha256",
            "operations_policy_module_sha256",
            "pipeline_module_sha256",
            "validation_analysis_module_sha256",
        ):
            self.assertEqual(64, len(execution[key]))
        self.assertEqual("src/fidb_poc/bsim_queue.py", execution["bsim_queue_module"])
        self.assertEqual(
            "src/fidb_poc/bsim_queue_cli.py",
            execution["bsim_queue_cli_module"],
        )
        self.assertEqual("src/fidb_poc/bsim_runtime.py", execution["runtime_module"])
        self.assertEqual(64, len(execution["runtime_module_sha256"]))
        self.assertEqual(
            "scripts/build_bsim_capture_catalogue.py",
            execution["catalogue_builder"],
        )
        self.assertEqual(
            sha256_file(REPOSITORY_ROOT / execution["catalogue_builder"]),
            execution["catalogue_builder_sha256"],
        )
        for legacy_key in (
            "work_ledger_schema",
            "work_runner",
            "work_module",
            "preflight_runner",
            "preflight_module",
            "campaign_supervisor",
        ):
            self.assertNotIn(legacy_key, execution)
        qualification_execution = authority["qualification_execution"]
        self.assertEqual(
            "scripts/supervise_bsim_c10_v47.py",
            qualification_execution["campaign_supervisor"],
        )
        self.assertEqual(
            "scripts/record_bsim_typed_terminal_v47.py",
            execution["typed_terminal_recorder"],
        )
        self.assertEqual(
            "operations/fidb-bsim-qualification-v47.service",
            qualification_execution["qualification_service_template"],
        )
        self.assertEqual(
            "fidb-bsim-qualification-v47.service",
            qualification_execution["qualification_systemd_unit"],
        )
        self.assertEqual(
            "scripts/record_bsim_qualification_terminal_v47.py",
            qualification_execution["qualification_terminal_recorder"],
        )
        self.assertEqual(
            sha256_file(REPOSITORY_ROOT / execution["typed_terminal_recorder"]),
            execution["typed_terminal_recorder_sha256"],
        )
        self.assertEqual(
            "scripts/supervise_bsim_c10.py",
            qualification_execution["legacy_campaign_supervisor"],
        )
        self.assertEqual(
            "bsim/work-ledger-v2.sql",
            qualification_execution["work_ledger_schema"],
        )
        self.assertEqual(1, qualification_execution["max_active_chunks"])
        self.assertEqual(10800, execution["capture_stage_timeout_seconds"])
        self.assertEqual(14400, execution["outer_cell_timeout_seconds"])
        self.assertEqual(
            14700, qualification_execution["supervisor_chunk_timeout_seconds"]
        )
        for key in (
            "campaign_supervisor_sha256",
            "legacy_campaign_supervisor_sha256",
            "work_runner_sha256",
            "legacy_work_runner_sha256",
            "work_module_sha256",
            "work_ledger_schema_sha256",
            "hardware_worker_resolver_sha256",
            "hardware_worker_module_sha256",
            "preflight_runner_sha256",
            "preflight_module_sha256",
            "capture_driver_sha256",
            "capture_support_driver_sha256",
            "sealed_import_driver_sha256",
            "program_inventory_exporter_sha256",
            "bulk_signature_dumper_sha256",
            "qualification_service_template_sha256",
            "qualification_terminal_recorder_sha256",
        ):
            self.assertEqual(64, len(qualification_execution[key]))
        self.assertFalse(execution["stop_on_first_failure"])
        self.assertEqual(3, execution["max_attempts_per_cell"])
        self.assertEqual(60, execution["retry_backoff_seconds"])
        self.assertEqual(300, execution["retry_backoff_max_seconds"])
        self.assertNotEqual(
            authority["outputs"]["coordinator_database"],
            authority["outputs"]["work_ledger"],
        )
        self.assertTrue(
            authority["outputs"]["coordinator_database"].endswith(
                "/coordinator.sqlite3"
            )
        )
        self.assertTrue(
            authority["outputs"]["work_ledger"].endswith(
                "/qualification-ledger.sqlite3"
            )
        )
        self.assertEqual(10, authority["worker_policy"]["global_hard_max_workers"])
        self.assertEqual(10, authority["worker_policy"]["openssl_max_workers"])
        self.assertEqual(10, authority["worker_policy"]["gmp_max_workers"])
        self.assertEqual(1, authority["worker_policy"]["workers_within_one_cell"])
        self.assertTrue(authority["admission"]["require_h2_round_trip_for_every_cell"])
        self.assertNotIn("require_h2_round_trip_for_canaries", authority["admission"])
        self.assertEqual(
            str(
                REPOSITORY_ROOT / "var/runtime/bsim-v47/ghidra_12.2_PUBLIC/support/bsim"
            ),
            authority["profile"]["bsim_launcher"],
        )
        self.assertEqual(64, len(authority["profile"]["bsim_launcher_sha256"]))
        self.assertEqual(
            authority["profile"]["exporter_sha256"],
            authority["profile"]["bsim_jar_sha256"],
        )
        profile = authority["profile"]
        profile_aliases = {
            "semantic_normalizer_sha256": "evidence_module_sha256",
            "inventory_reconciler_sha256": "evidence_module_sha256",
            "program_inventory_exporter_sha256": ("program_inventory_exporter_sha256"),
            "capture_driver_sha256": "capture_driver_sha256",
            "catalogue_builder_sha256": "catalogue_builder_sha256",
            "sealed_import_driver_sha256": "sealed_import_driver_sha256",
            "sealed_object_module_sha256": "sealed_object_module_sha256",
            "capture_verifier_sha256": "capture_verifier_sha256",
        }
        for profile_key, execution_key in profile_aliases.items():
            with self.subTest(profile_key=profile_key):
                self.assertEqual(profile[profile_key], execution[execution_key])
        self.assertEqual(
            str(REPOSITORY_ROOT / "var/runtime/bsim-v47/ghidra_12.2_PUBLIC"),
            profile["ghidra_execution_root"],
        )
        self.assertEqual(
            "fidb-ghidra-regular-file-sha256sum-manifest/v1",
            profile["ghidra_execution_manifest_schema"],
        )
        self.assertEqual(
            "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths",
            profile["ghidra_execution_manifest_algorithm"],
        )
        self.assertEqual(
            "dot-slash-prefixed-posix-relative-paths",
            profile["ghidra_execution_manifest_path_spelling"],
        )
        self.assertEqual(
            "reject-all-symlinks-and-special-files",
            profile["ghidra_execution_manifest_symlink_policy"],
        )
        self.assertEqual(
            "b1cda80627f471da993492212e576c6e6d717fc83a9b3642b1f3cc57c2318a85",
            profile["ghidra_execution_manifest_sha256"],
        )
        self.assertEqual(
            "artifacts/bsim/profiles/sha256/b1/"
            "b1cda80627f471da993492212e576c6e6d717fc83a9b3642b1f3cc57c2318a85.manifest",
            profile["ghidra_execution_manifest_object_key"],
        )
        self.assertEqual(
            "ghidra-12.2-software-modeling-cache-init-sync-v1",
            profile["ghidra_patch_id"],
        )
        self.assertEqual(
            "patches/ghidra-12.2-bsim-cache-race.patch",
            profile["ghidra_patch_file"],
        )
        self.assertEqual(
            "537f4e462b524083bba237989ded7a3574aa25184bfc6c0442f7e774161aa132",
            profile["software_modeling_jar_sha256"],
        )
        self.assertEqual(
            str(REPOSITORY_ROOT / "var/runtime/bsim-v34/jdk-25.0.5+8/bin/java"),
            profile["java_executable"],
        )
        self.assertEqual(
            "1bf1aaef01e4f8d7c85d913c60fb2ee4624cbe54d4053254c59657b7ea913b25",
            profile["java_executable_sha256"],
        )
        self.assertEqual("25.0.5+8-LTS", profile["java_runtime_version"])
        self.assertEqual(
            "-Xms256m -Xmx4g -XX:ActiveProcessorCount=4",
            profile["java_tool_options"],
        )
        self.assertEqual([], profile["java_vm_args"])
        self.assertEqual(4, profile["java_active_processor_count"])
        self.assertNotIn("java_generation_tool_options", profile)
        self.assertNotIn("java_generation_active_processor_count", profile)
        self.assertNotIn("java_generation_thread_pool_size", profile)
        self.assertEqual(".venv/bin/python", profile["python_executable"])
        self.assertEqual("/usr/bin/python3.14", profile["python_resolved_executable"])
        self.assertEqual(
            "d9dad2d9dee7b8fa6c69901b706e4f17c6a122da10bb60ce15a8f2ad9c06cc55",
            profile["python_executable_sha256"],
        )
        self.assertEqual(".venv/pyvenv.cfg", profile["python_venv_config"])
        self.assertEqual(
            "f2caf4647503dbc2496a3067f9db09f509b76a5ba8e076b124e5d9ab62ef3b9e",
            profile["python_venv_config_sha256"],
        )
        self.assertEqual("/usr/bin/zstd", profile["zstd_executable"])
        self.assertEqual(
            "416fe8c3624588f798c5141b69f603920eedb96495df9529ded27dd6f5714815",
            profile["zstd_executable_sha256"],
        )
        self.assertEqual("1.5.7", profile["zstd_version"])
        self.assertTrue(profile["require_worker_cgroup_evidence"])
        self.assertTrue(
            authority["admission"][
                "require_execution_root_manifest_materialized_in_cas"
            ]
        )
        self.assertTrue(
            authority["admission"]["require_exact_isolated_python_identity"]
        )
        self.assertTrue(
            authority["admission"]["require_exact_java_identity_and_options"]
        )
        self.assertTrue(authority["admission"]["require_exact_zstd_identity"])
        self.assertTrue(authority["admission"]["require_worker_cgroup_evidence"])
        self.assertEqual(
            authority["outputs"]["runtime_root"] + "/typed-canary",
            authority["outputs"]["typed_canary_root"],
        )
        self.assertEqual(64, len(execution["hardware_worker_module_sha256"]))
        self.assertEqual(64, len(execution["workload_dispatch_sha256"]))
        self.assertEqual(64, len(execution["collision_index_module_sha256"]))
        self.assertEqual(64, len(execution["worker_service_template_sha256"]))
        self.assertEqual(64, len(execution["worker_environment_template_sha256"]))

    def test_v47_projects_only_zstd_through_gmp_into_production(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=REPOSITORY_ROOT)
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        plan_path = directory / "backfill-c10-fresh-v47.toml"
        plan_path.write_text(
            self._render_provisional_fixture(self._reviewed_intent(directory)),
            encoding="utf-8",
        )

        manifest = build_manifest(
            REPOSITORY_ROOT,
            plan_path,
            authority_plan_path=REPOSITORY_ROOT / DEFAULT_PLAN,
        )

        selected = [
            "zstd",
            "pcre2",
            "lz4",
            "gettext",
            "nghttp2",
            "readline",
            "gmp",
        ]
        self.assertEqual(
            selected,
            [row["library_id"] for row in manifest["chunks"]["canary_chunks"]],
        )
        self.assertEqual(
            selected,
            [row["library_id"] for row in manifest["chunks"]["production_chunks"]],
        )
        self.assertEqual(7, manifest["counts"]["canary_cells"])
        self.assertEqual(1_554, manifest["counts"]["production_cells"])
        self.assertEqual(
            ["openssl", "sqlite", "xz"],
            manifest["production_scope"]["excluded_libraries"],
        )
        self.assertNotIn(
            "openssl",
            [row["library_id"] for row in manifest["chunks"]["production_chunks"]],
        )

    def test_rendered_successor_authority_closes_every_file_digest_pin(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=REPOSITORY_ROOT)
        self.addCleanup(temporary.cleanup)
        rendered = self._render_provisional_fixture(
            self._reviewed_intent(Path(temporary.name))
        )

        result = verify_plan_pins(REPOSITORY_ROOT, tomllib.loads(rendered))

        self.assertEqual(108, result["binding_count"])


if __name__ == "__main__":
    unittest.main()
