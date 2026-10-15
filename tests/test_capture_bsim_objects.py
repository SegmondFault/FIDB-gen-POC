from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc.bsim_evidence import BSimEvidenceError
from fidb_poc.bsim_capture_contract import (
    FRESH_WORK_RETENTION,
    FreshWorkRetentionError,
    fresh_work_retention,
)
from scripts.capture_bsim_objects import (
    _admit_semantic_evidence,
    _comparison_from_capture,
    _load_plan,
    _validate_code_identity,
    _validate_fresh_import_receipt,
    _worker_runtime_binding,
    main,
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class FreshCaptureContractTests(unittest.TestCase):
    def test_capture_support_load_does_not_import_scripts_namespace(self) -> None:
        import scripts.capture_bsim_objects as capture

        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            scripts = project / "scripts"
            scripts.mkdir()
            marker = project / "package-init-ran"
            (scripts / "__init__.py").write_text(
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('ran')\n",
                encoding="utf-8",
            )
            (scripts / "capture_bsim_project.py").write_text(
                "sentinel = 'exact-sibling'\n", encoding="utf-8"
            )
            with patch.object(capture, "PROJECT_ROOT", project):
                module = capture._capture_support_module()
            self.assertEqual(module.sentinel, "exact-sibling")
            self.assertFalse(marker.exists())

    def test_retained_work_contract_is_exact_and_requires_a_real_directory(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "capture"
            (output / "work").mkdir(parents=True)
            self.assertEqual(fresh_work_retention(output), FRESH_WORK_RETENTION)
            (output / "work").rmdir()
            with self.assertRaisesRegex(
                FreshWorkRetentionError, "unavailable or unsafe"
            ):
                fresh_work_retention(output)

    def test_unsafe_fresh_project_name_is_rejected_before_output_creation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "capture"
            with self.assertRaisesRegex(BSimEvidenceError, "fresh project name"):
                main(
                    [
                        str(root / "cell-seal.json"),
                        str(output),
                        "--plan",
                        str(root / "plan.toml"),
                        "--timeout-seconds",
                        "1",
                        "--expected-inventory-sha256",
                        "0" * 64,
                        "--expected-object-count",
                        "1",
                        "--expected-object-bytes",
                        "1",
                        "--project-name",
                        "fresh-bsim-cell",
                    ]
                )
            self.assertFalse(output.exists())

    def test_prune_is_rejected_before_capture_output_is_created(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "capture"
            with self.assertRaisesRegex(
                BSimEvidenceError, "unsupported.*FID retention gates"
            ):
                main(
                    [
                        str(root / "cell-seal.json"),
                        str(output),
                        "--plan",
                        str(root / "plan.toml"),
                        "--timeout-seconds",
                        "1",
                        "--expected-inventory-sha256",
                        "0" * 64,
                        "--expected-object-count",
                        "1",
                        "--expected-object-bytes",
                        "1",
                        "--prune-work-after-pass",
                    ]
                )
            self.assertFalse(output.exists())

    def test_plan_requires_explicit_fresh_sealed_input_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "plan.toml"
            base = """
schema_version = "fidb-bsim-backfill-plan/v2"
state = "approved-disarmed"
portable_signatures_only = true
postgresql_materialization = false
[execution]
hard_max_workers = 10
[profile]
id = "native"
[outputs]
proposed_zstd_level = 1
zstd_threads = 1
"""
            path.write_text(base, encoding="utf-8")
            with self.assertRaisesRegex(BSimEvidenceError, "fresh sealed-object"):
                _load_plan(path)
            path.write_text(
                base
                + '\n[sealed_inputs]\nmode = "fresh-sealed-object-import"\n'
                + 'retained_projects = "comparison-only-optional"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                _load_plan(path)["sealed_inputs"]["mode"], "fresh-sealed-object-import"
            )

    def test_retained_comparison_is_semantic_and_profile_exact(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "capture-result.json"
            document = {
                "status": "pass",
                "source_cell": {
                    "source_cell_id": "job-a/attempt-1",
                    "exact_identity": "example@1:route:treatment",
                    "cell_seal": {"sha256": "c" * 64},
                },
                "profile_validation": {"profile_id": "native"},
                "normalized": {
                    "semantic_sha256": "a" * 64,
                    "program_count": 2,
                    "signature_count": 3,
                },
            }
            path.write_text(json.dumps(document), encoding="utf-8")
            fresh = {
                "semantic_sha256": "a" * 64,
                "program_count": 2,
                "signature_count": 3,
            }
            source = copy.deepcopy(document["source_cell"])
            result = _comparison_from_capture(path, fresh, "native", source)
            self.assertEqual(result["role"], "comparison-only")
            document["normalized"]["semantic_sha256"] = "b" * 64
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(BSimEvidenceError, "semantics differ"):
                _comparison_from_capture(path, fresh, "native", source)

            document["normalized"]["semantic_sha256"] = "a" * 64
            document["source_cell"]["cell_seal"]["sha256"] = "d" * 64
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(BSimEvidenceError, "another source cell"):
                _comparison_from_capture(path, fresh, "native", source)

    def test_import_receipt_is_bound_to_every_staged_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staged_path = root / "staged.json"
            staged_path.write_text("{}\n", encoding="utf-8")
            object_path = root / "0001-member.o"
            object_path.write_bytes(b"object")
            row = {
                "position": 1,
                "name": object_path.name,
                "path": str(object_path),
                "bytes": 6,
                "sha256": _sha256(object_path),
                "executable_md5": "1" * 32,
            }
            staged = {
                "inventory_sha256": "b" * 64,
                "object_count": 1,
                "object_bytes": 6,
                "objects": [row],
            }
            project_parent = root / "project"
            receipt_path = root / "receipt.json"
            receipt = {
                "schema_version": "fidb-bsim-fresh-project-import/v1",
                "status": "pass",
                "project": {"parent": str(project_parent), "name": "fresh"},
                "language_id": "x86:LE:64:default",
                "compiler_spec_id": "gcc",
                "analysis_policy_id": "fid-build-v1",
                "object_count": 1,
                "object_bytes": 6,
                "program_count": 1,
                "inventory": {
                    "path": str(staged_path),
                    "sha256": _sha256(staged_path),
                    "inventory_sha256": "b" * 64,
                    "source_inventory_sha256": "a" * 64,
                },
                "inputs": [
                    {
                        **row,
                        "program": {
                            "name": row["name"],
                            "input_sha256": row["sha256"],
                            "executable_md5": row["executable_md5"],
                            "language_id": "x86:LE:64:default",
                            "compiler_spec_id": "gcc",
                            "domain_path": "/0001-member.o",
                        },
                    }
                ],
            }
            receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
            keyword_arguments = {
                "receipt_path": receipt_path,
                "staged_inventory": staged,
                "staged_inventory_path": staged_path,
                "source_inventory_sha256": "a" * 64,
                "project_parent": project_parent,
                "project_name": "fresh",
                "language_id": "x86:LE:64:default",
                "compiler_spec_id": "gcc",
                "analysis_policy_id": "fid-build-v1",
            }
            result = _validate_fresh_import_receipt(receipt, **keyword_arguments)
            self.assertEqual(result["program_count"], 1)

            receipt["inputs"][0]["sha256"] = "c" * 64
            with self.assertRaisesRegex(BSimEvidenceError, "input 1 differs"):
                _validate_fresh_import_receipt(receipt, **keyword_arguments)

    def test_code_identity_rejects_any_drift(self) -> None:
        import scripts.capture_bsim_objects as capture

        execution = {}
        for key, relative in capture._REQUIRED_CODE_IDENTITY.items():
            path = capture.PROJECT_ROOT / relative
            execution[key] = relative
            execution[f"{key}_sha256"] = _sha256(path)
        result = _validate_code_identity({"execution": execution})
        self.assertEqual(set(result), set(capture._REQUIRED_CODE_IDENTITY))
        execution["sealed_import_driver_sha256"] = "0" * 64
        with self.assertRaisesRegex(BSimEvidenceError, "implementation changed"):
            _validate_code_identity({"execution": execution})

    def test_nested_ghidra_child_revalidates_full_runtime_and_code(self) -> None:
        import scripts.capture_bsim_objects as capture

        sealed = {"schema_version": "fidb-bsim-sealed-runtime/v1"}
        code = {"capture_driver": {"sha256": "a" * 64}}
        with (
            patch.object(
                capture, "validate_sealed_runtime_profile", return_value=sealed
            ) as validate_runtime,
            patch.object(capture, "_validate_code_identity", return_value=code),
        ):
            capture._revalidate_nested_runtime_authority({}, {}, sealed, code)
        validate_runtime.assert_called_once_with(
            {},
            capture.PROJECT_ROOT,
            require_current_python=True,
            require_isolated_python=True,
        )

        with (
            patch.object(capture, "validate_sealed_runtime_profile", return_value={}),
            patch.object(capture, "_validate_code_identity", return_value=code),
            self.assertRaisesRegex(BSimEvidenceError, "changed during capture"),
        ):
            capture._revalidate_nested_runtime_authority({}, {}, sealed, code)

    def test_required_worker_runtime_is_schema_and_digest_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "worker-runtime.json"
            document = {
                "schema_version": "fidb-bsim-worker-runtime/v1",
                "status": "pass",
                "worker_id": "worker-1",
            }
            path.write_text(json.dumps(document) + "\n", encoding="utf-8")
            profile = {"require_worker_cgroup_evidence": True}
            result = _worker_runtime_binding(profile, path, _sha256(path))
            self.assertEqual(result["document"], document)
            with self.assertRaisesRegex(BSimEvidenceError, "requires worker"):
                _worker_runtime_binding(profile, None, None)

    def test_fresh_capture_admits_only_bounded_explicit_omissions(self) -> None:
        normalized = {
            "semantic_sha256": "a" * 64,
            "program_count": 1,
            "signature_count": 21_711,
            "omitted_function_count": 1,
            "unique_vector_count": 8_963,
            "vector_hash_collision_count": 0,
        }
        reconciliation = {
            "status": "partial",
            "reconciliation_sha256": "b" * 64,
            "totals": {
                "function_errors": 1,
                "explicit_function_omissions": 1,
                "unexplained_function_errors": 0,
                "functions_eligible": 21_712,
            },
        }
        admission = {
            "allow_explicit_function_omissions": True,
            "max_explicit_function_omissions_per_asset": 1,
            "max_explicit_function_omission_rate_ppm": 100,
            "require_zero_unexplained_function_errors": True,
            "require_h2_round_trip_omission_identity": True,
        }

        normalized_result, reconciliation_result = _admit_semantic_evidence(
            normalized, reconciliation, admission
        )
        self.assertEqual(normalized_result["omitted_function_count"], 1)
        self.assertEqual(
            reconciliation_result["admission"]["status"], "admitted-partial"
        )

        with self.assertRaisesRegex(BSimEvidenceError, "count exceeds"):
            _admit_semantic_evidence(
                normalized,
                {
                    **reconciliation,
                    "totals": {
                        **reconciliation["totals"],
                        "function_errors": 2,
                        "explicit_function_omissions": 2,
                    },
                },
                admission,
            )


if __name__ == "__main__":
    unittest.main()
