from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from fidb_poc.bsim_capture_verify import (
    BSimCaptureVerificationError,
    _extract_and_hash_bundle,
    _verify_all_file_identities,
    _verify_unique_fresh_bsim_reconciliation,
    guard_md5_identity_rows,
    verify_capture_output,
)
from fidb_poc.bsim_evidence import (
    INVENTORY_SCHEMA as PROGRAM_INVENTORY_SCHEMA,
    file_identity,
    materialize_runtime_manifest,
    package_content_bundle,
    profile_signature_directory,
    reconcile_profile,
    reconciliation_admission,
    semantic_profile_summary,
    sha256_file,
    write_vector_index,
)
from fidb_poc.bsim_sealed_objects import (
    INVENTORY_SCHEMA as SEALED_INVENTORY_SCHEMA,
    PROGRAM_MAPPING_SCHEMA,
    STAGED_INVENTORY_SCHEMA,
)

FRESH_CODE_PATHS = {
    "capture_driver": "scripts/capture_bsim_objects.py",
    "capture_support_driver": "scripts/capture_bsim_project.py",
    "sealed_import_driver": "scripts/import_bsim_sealed_objects.py",
    "sealed_object_module": "src/fidb_poc/bsim_sealed_objects.py",
    "ghidra_fid_module": "src/fidb_poc/ghidra_fid.py",
    "capture_verifier": "src/fidb_poc/bsim_capture_verify.py",
    "program_inventory_exporter": "scripts/bsim_program_inventory.py",
    "bulk_signature_dumper": "scripts/bsim_bulk_dumpsigs.py",
    "evidence_module": "src/fidb_poc/bsim_evidence.py",
    "capture_contract_module": "src/fidb_poc/bsim_capture_contract.py",
    "pipeline_module": "src/fidb_poc/pipeline.py",
    "validation_analysis_module": "src/fidb_poc/validation_analysis.py",
}


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _canonical_digest(domain: bytes, value: object) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    return hashlib.sha256(domain + payload).hexdigest()


def _signature_xml(executable_md5: str) -> str:
    return f"""<description layout_version="5" major="6" minor="1" settings="0x4d">
<execlist>
<exe>
<md5>{executable_md5}</md5>
<name>0001-example.o</name>
<arch>x86:LE:64:default</arch>
<compiler>gcc</compiler>
<date millis="0">0</date>
<repository>ghidra:/fresh/example</repository>
</exe>
<fdesc name="function_one" addr="0x1000">
<lshcosine><hash>0x1</hash><hash tf="2">0x10203040</hash></lshcosine>
</fdesc>
</execlist>
</description>
"""


class CaptureFixture:
    def __init__(self, root: Path):
        self.root = root
        self.output = root / "var/capture/cell-1"
        self.output.mkdir(parents=True)
        (self.output / "evidence").mkdir()
        (self.output / "objects").mkdir()

        self.configuration = root / "profile/medium_nosize.xml"
        self.weights = root / "profile/lshweights_nosize.xml"
        self.configuration.parent.mkdir(parents=True)
        self.configuration.write_text("<configuration/>\n", encoding="utf-8")
        self.weights.write_text("<weights/>\n", encoding="utf-8")
        self.runtime_root = root / "ghidra/Ghidra"
        self.runtime_root.mkdir(parents=True)
        self.application_properties = self.runtime_root / "application.properties"
        self.application_properties.write_text(
            "application.version=12.1.2\n"
            "application.release.name=DEV\n"
            "application.build.date=2026-Jun-29 1514 GMT\n",
            encoding="utf-8",
        )
        self.profile_files = {
            "bsim_jar": root / "profile/BSim.jar",
            "generic_jar": root / "profile/Generic.jar",
            "decompiler_jar": root / "profile/Decompiler.jar",
            "software_modeling_jar": root / "profile/SoftwareModeling.jar",
            "base_jar": root / "profile/Base.jar",
            "native_decompiler": root / "profile/decompile",
            "configuration_path": self.configuration,
            "weights_path": self.weights,
        }
        for key, path in self.profile_files.items():
            if not path.exists():
                path.write_bytes((key + "\n").encode("ascii"))
        self.bsim_launcher = self.runtime_root.parent / "support/bsim"
        self.bsim_launcher.parent.mkdir(parents=True)
        self.bsim_launcher.write_text("#!/bin/sh\n", encoding="ascii")
        self.bsim_launcher.chmod(0o755)
        self.plan_path = root / "bsim/plan.toml"
        self.plan_path.parent.mkdir(parents=True)
        self.plan_path.write_text("fixture plan\n", encoding="utf-8")
        self.plan = {
            "admission": {
                "allow_explicit_function_omissions": False,
                "max_explicit_function_omissions_per_asset": 0,
                "max_explicit_function_omission_rate_ppm": 0,
            },
            "profile": {
                "id": "fixture-medium-nosize",
                "ghidra_version": "12.1.2 DEV",
                "ghidra_build": "2026-Jun-29 1514 GMT",
                "ghidra_application_properties": str(self.application_properties),
                "ghidra_application_properties_sha256": sha256_file(
                    self.application_properties
                ),
                "ghidra_runtime_root": str(self.runtime_root),
                "ghidra_runtime_manifest_schema": (
                    "fidb-ghidra-regular-file-sha256sum-manifest/v1"
                ),
                "ghidra_runtime_manifest_algorithm": (
                    "sha256-of-bytewise-sorted-sha256sum-lines-over-relative-regular-file-paths"
                ),
                "ghidra_runtime_manifest_path_spelling": (
                    "dot-slash-prefixed-posix-relative-paths"
                ),
                "configuration_path": str(self.configuration),
                "configuration_sha256": sha256_file(self.configuration),
                "configuration_name": "medium_nosize",
                "weights_path": str(self.weights),
                "weights_sha256": sha256_file(self.weights),
                "xml_layout_version": 5,
                "decompiler_signature_major": 6,
                "decompiler_signature_minor": 1,
                "settings": "0x4d",
            },
        }
        digest_keys = {
            "bsim_jar": "bsim_jar_sha256",
            "generic_jar": "generic_jar_sha256",
            "decompiler_jar": "decompiler_jar_sha256",
            "software_modeling_jar": "software_modeling_jar_sha256",
            "base_jar": "base_jar_sha256",
            "native_decompiler": "native_decompiler_sha256",
        }
        for key, digest_key in digest_keys.items():
            self.plan["profile"][key] = str(self.profile_files[key])
            self.plan["profile"][digest_key] = sha256_file(self.profile_files[key])
        self.plan["profile"]["exporter_sha256"] = self.plan["profile"][
            "bsim_jar_sha256"
        ]
        self.plan["profile"]["bsim_launcher"] = str(self.bsim_launcher.resolve())
        self.plan["profile"]["bsim_launcher_sha256"] = sha256_file(self.bsim_launcher)

        self.input_bytes = b"sealed relocatable object\x00"
        self.input_sha256 = hashlib.sha256(self.input_bytes).hexdigest()
        self.executable_md5 = hashlib.md5(
            self.input_bytes, usedforsecurity=False
        ).hexdigest()
        self.input_path = (
            self.output / "inputs/sha256" / self.input_sha256[:2] / self.input_sha256
        )
        self.input_path.parent.mkdir(parents=True)
        self.input_path.write_bytes(self.input_bytes)

        self.signature_name = f"sigs_{self.executable_md5}"
        signatures = root / "signature-source"
        signatures.mkdir()
        (signatures / self.signature_name).write_text(
            _signature_xml(self.executable_md5), encoding="utf-8"
        )
        self.normalized = profile_signature_directory(
            signatures,
            expected_layout=5,
            expected_major=6,
            expected_minor=1,
            expected_settings="0x4d",
        )
        self.summary = semantic_profile_summary(self.normalized)
        self.summary_path = self.output / "evidence/semantic-summary.json"
        _write_json(self.summary_path, self.summary)

        self.program_inventory = {
            "schema_version": PROGRAM_INVENTORY_SCHEMA,
            "programs": [
                {
                    "domain_path": "/0001-example.o",
                    "name": "0001-example.o",
                    "input_sha256": self.input_sha256,
                    "executable_md5": self.executable_md5,
                    "language_id": "x86:LE:64:default",
                    "compiler_spec_id": "gcc",
                    "functions": [
                        {
                            "name": "function_one",
                            "address": "0000000000001000",
                            "eligibility": "eligible",
                        }
                    ],
                }
            ],
        }
        self.reconciliation = reconcile_profile(self.normalized, self.program_inventory)
        self.reconciliation_path = self.output / "evidence/reconciliation.json"
        _write_json(self.reconciliation_path, self.reconciliation)
        self.vector_path = self.output / "evidence/vector-index.bin"
        self.vector = write_vector_index(self.vector_path, self.normalized)

        self.bundle_path = self.output / "objects/bsim-signatures.tar.zst"
        self.manifest_path = self.output / "evidence/bundle-content-manifest.json"
        self._package_bundle()

        cell_seal = root / "artifacts/cell-seal.json"
        cell_seal.parent.mkdir(parents=True)
        cell_seal.write_text("{}\n", encoding="utf-8")
        runtime_manifest = self.output / "profile/ghidra-runtime.manifest"
        runtime = materialize_runtime_manifest(self.runtime_root, runtime_manifest)
        self.plan["profile"]["ghidra_runtime_manifest_sha256"] = runtime["manifest"][
            "sha256"
        ]
        runtime_object_key = (
            "artifacts/bsim/profiles/sha256/"
            + runtime["manifest"]["sha256"][:2]
            + "/"
            + runtime["manifest"]["sha256"]
            + ".manifest"
        )
        self.runtime_manifest_object = root / runtime_object_key
        self.runtime_manifest_object.parent.mkdir(parents=True)
        shutil.copy2(runtime_manifest, self.runtime_manifest_object)
        runtime["authority_object"] = file_identity(self.runtime_manifest_object)
        self.plan["profile"]["ghidra_runtime_manifest_object_key"] = runtime_object_key
        self.plan["profile"][
            "ghidra_runtime_manifest_state"
        ] = "materialized-and-sha256-verified"
        source_cell = {
            "source_cell_id": "job-1/attempt-1",
            "exact_identity": "example@1:route:treatment",
            "cell_seal": file_identity(cell_seal),
            "library_id": "example",
            "library_version": "1",
            "resolved_cell_sha256": "a" * 64,
            "pipeline_manifest_sha256": "b" * 64,
        }
        normalized_wrapper = {
            "evidence": file_identity(self.summary_path),
            "semantic_sha256": self.normalized["semantic_sha256"],
            "program_count": self.normalized["program_count"],
            "signature_count": self.normalized["signature_count"],
            "omitted_function_count": self.normalized["omitted_function_count"],
            "unique_vector_count": self.normalized["unique_vector_count"],
            "vector_hash_collision_count": self.normalized[
                "vector_hash_collision_count"
            ],
        }
        reconciliation_wrapper = {
            "evidence": file_identity(self.reconciliation_path),
            "status": "pass",
            "sha256": self.reconciliation["reconciliation_sha256"],
            "totals": self.reconciliation["totals"],
            "admission": reconciliation_admission(
                self.reconciliation, self.plan["admission"]
            ),
        }
        input_objects = {
            "root": str(root / "sealed-inputs"),
            "objects": [
                {
                    "sha256": self.input_sha256,
                    "bytes": self.input_path.stat().st_size,
                    "object_key": (
                        f"sha256/{self.input_sha256[:2]}/{self.input_sha256}"
                    ),
                    "source_aliases": ["0001-example.o"],
                }
            ],
        }
        self.capture = {
            "schema_version": "fidb-bsim-project-capture-result/v1",
            "status": "pass",
            "plan": file_identity(self.plan_path),
            "source_cell": source_cell,
            "source": {"method": "fresh-sealed-object-import"},
            "copied_project_final": {"sha256": "c" * 64, "bytes": 1},
            "runtime_manifest": runtime,
            "profile_validation": {
                "profile_id": "fixture-medium-nosize",
                "ghidra": {
                    "version": "12.1.2 DEV",
                    "release": "DEV",
                    "build": "2026-Jun-29 1514 GMT",
                    "properties_sha256": sha256_file(self.application_properties),
                },
                "files": {
                    key: file_identity(path) for key, path in self.profile_files.items()
                },
                "bsim_launcher": str(self.bsim_launcher.resolve()),
                "bsim_launcher_identity": file_identity(self.bsim_launcher),
            },
            "normalized": normalized_wrapper,
            "vector_index": self.vector,
            "reconciliation": reconciliation_wrapper,
            "h2_round_trip": {
                "status": "pass",
                "dump_mode": "single-process-bulk-signatures",
                "dump_process_count": 1,
                "commands": [
                    {},
                    {},
                    {
                        "command": ["/project/scripts/bsim_bulk_dumpsigs.py"],
                        "returncode": 0,
                    },
                ],
                "semantic_sha256": self.normalized["semantic_sha256"],
                "program_count": 1,
                "signature_count": 1,
                "omitted_function_count": 0,
            },
            "input_objects": input_objects,
            "bundle": self.bundle,
        }
        self.receipt_path = self.output / "evidence/capture-pass-before-cleanup.json"
        self.rewrite_provenance()

    def enable_fresh_capture(self) -> None:
        code_identity = {}
        execution = {}
        for key, relative in FRESH_CODE_PATHS.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"fixture {key}\n", encoding="utf-8")
            code_identity[key] = file_identity(path)
            execution[key] = relative
            execution[f"{key}_sha256"] = sha256_file(path)
        self.plan["execution"] = execution
        self.capture["code_identity"] = code_identity

        attempt_root = self.root / "var/sealed-attempt"
        sealed_source = attempt_root / "objects/example.o"
        sealed_source.parent.mkdir(parents=True)
        sealed_source.write_bytes(self.input_bytes)
        cell_seal = attempt_root / "artifacts/cell-seal.json"
        cell_seal.parent.mkdir()
        cell_seal.write_text("{}\n", encoding="utf-8")
        self.capture["source_cell"] = {
            **self.capture["source_cell"],
            "cell_seal": file_identity(cell_seal),
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
            "analysis_policy_id": "fid-build-default/v1",
        }

        sealed_core = {
            "schema_version": SEALED_INVENTORY_SCHEMA,
            "cell_seal_sha256": sha256_file(cell_seal),
            "object_count": 1,
            "object_bytes": len(self.input_bytes),
            "objects": [
                {
                    "position": 1,
                    "attempt_relative_path": "objects/example.o",
                    "project_relative_path": "var/sealed-attempt/objects/example.o",
                    "import_name": "0001-example.o",
                    "bytes": len(self.input_bytes),
                    "sha256": self.input_sha256,
                    "executable_md5": self.executable_md5,
                }
            ],
        }
        self.sealed_inventory = {
            **sealed_core,
            "cell_seal": "var/sealed-attempt/artifacts/cell-seal.json",
            "attempt_root": "var/sealed-attempt",
            "inventory_sha256": _canonical_digest(
                b"fidb-bsim-sealed-object-inventory\x00v1\x00", sealed_core
            ),
        }
        self.sealed_inventory_path = (
            self.output / "evidence/sealed-object-inventory.json"
        )
        _write_json(self.sealed_inventory_path, self.sealed_inventory)

        staged_file = self.output / "work/inputs/0001-example.o"
        staged_file.parent.mkdir(parents=True)
        staged_file.write_bytes(self.input_bytes)
        staged_core = {
            "schema_version": STAGED_INVENTORY_SCHEMA,
            "source_inventory_sha256": self.sealed_inventory["inventory_sha256"],
            "object_count": 1,
            "object_bytes": len(self.input_bytes),
            "objects": [
                {
                    "position": 1,
                    "name": "0001-example.o",
                    "path": str(staged_file),
                    "bytes": len(self.input_bytes),
                    "sha256": self.input_sha256,
                    "executable_md5": self.executable_md5,
                }
            ],
        }
        self.staged_inventory = {
            **staged_core,
            "inventory_sha256": _canonical_digest(
                b"fidb-bsim-staged-object-inventory\x00v1\x00", staged_core
            ),
        }
        self.staged_inventory_path = (
            self.output / "evidence/staged-object-inventory.json"
        )
        _write_json(self.staged_inventory_path, self.staged_inventory)
        self.capture["sealed_objects"] = {
            "inventory": file_identity(self.sealed_inventory_path),
            "inventory_sha256": self.sealed_inventory["inventory_sha256"],
            "object_count": 1,
            "object_bytes": len(self.input_bytes),
            "staged_inventory": file_identity(self.staged_inventory_path),
            "staged_inventory_sha256": self.staged_inventory["inventory_sha256"],
        }

        program = {
            "name": "0001-example.o",
            "input_sha256": self.input_sha256,
            "executable_md5": self.executable_md5,
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
            "domain_path": "/0001-example.o",
        }
        import_input = {**self.staged_inventory["objects"][0], "program": program}
        project = {
            "parent": str((self.output / "work/project").resolve()),
            "name": "fresh-bsim-cell",
        }
        imported = {
            "schema_version": "fidb-ghidra-fresh-analyzed-project/v1",
            "status": "pass",
            "project": project,
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
            "analysis_policy_id": "fid-build-default/v1",
            "object_count": 1,
            "object_bytes": len(self.input_bytes),
            "program_count": 1,
            "inputs": [import_input],
        }
        fresh_receipt = {
            "schema_version": "fidb-bsim-fresh-project-import/v1",
            "status": "pass",
            "project": project,
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
            "analysis_policy_id": "fid-build-default/v1",
            "object_count": 1,
            "object_bytes": len(self.input_bytes),
            "program_count": 1,
            "inputs": [import_input],
            "import": imported,
        }
        inventory_binding = {
            "path": str(self.staged_inventory_path),
            "sha256": sha256_file(self.staged_inventory_path),
            "inventory_sha256": self.staged_inventory["inventory_sha256"],
            "source_inventory_sha256": self.sealed_inventory["inventory_sha256"],
        }
        fresh_receipt["inventory"] = inventory_binding
        self.fresh_receipt_path = self.output / "evidence/fresh-import-receipt.json"
        _write_json(self.fresh_receipt_path, fresh_receipt)
        project_snapshot = {
            "schema_version": "fidb-bsim-project-tree/v1",
            "sha256": "d" * 64,
            "files": 3,
            "directories": 2,
            "bytes": 99,
        }
        self.capture["fresh_import"] = {
            "receipt": file_identity(self.fresh_receipt_path),
            "inventory": inventory_binding,
            "program_count": 1,
            "object_count": 1,
            "object_bytes": len(self.input_bytes),
            "project": project_snapshot,
        }

        self.program_inventory_path = self.output / "evidence/program-inventory.json"
        _write_json(
            self.program_inventory_path,
            self.program_inventory,
        )
        self.capture["program_inventory"] = file_identity(self.program_inventory_path)

        mapping_core = {
            "schema_version": PROGRAM_MAPPING_SCHEMA,
            "sealed_inventory_sha256": self.sealed_inventory["inventory_sha256"],
            "program_count": 1,
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
            "programs": [
                {
                    "position": 1,
                    "import_name": "0001-example.o",
                    "domain_path": "/0001-example.o",
                    "input_sha256": self.input_sha256,
                    "executable_md5": self.executable_md5,
                    "language_id": "x86:LE:64:default",
                    "compiler_spec_id": "gcc",
                }
            ],
        }
        self.program_mapping = {
            **mapping_core,
            "mapping_sha256": _canonical_digest(
                b"fidb-bsim-fresh-program-mapping\x00v1\x00", mapping_core
            ),
        }
        self.program_mapping_path = self.output / "evidence/fresh-program-mapping.json"
        _write_json(self.program_mapping_path, self.program_mapping)
        self.capture["program_mapping"] = {
            "evidence": file_identity(self.program_mapping_path),
            "mapping_sha256": self.program_mapping["mapping_sha256"],
            "program_count": 1,
        }

        log_path = self.output / "logs/generatesigs.log"
        log_path.parent.mkdir()
        log_path.write_text("generated\n", encoding="utf-8")
        logs_manifest_path = self.output / "evidence/logs.manifest"
        logs_manifest_path.write_text(
            f"{sha256_file(log_path)}  ./generatesigs.log\n", encoding="ascii"
        )
        self.capture["logs_manifest"] = {
            "schema_version": "fidb-ghidra-regular-file-sha256sum-manifest/v1",
            "root": str(log_path.parent),
            "path_spelling": "dot-slash-prefixed-posix-relative-paths",
            "files": 1,
            "manifest": file_identity(logs_manifest_path),
        }
        self.capture["generation"] = {
            "command": [
                str(self.bsim_launcher.resolve()),
                "generatesigs",
                "ghidra:"
                + str(
                    (
                        self.output
                        / "work/project"
                        / str(fresh_receipt["project"]["name"])
                    ).resolve()
                ),
                str((self.output / "work/signatures").resolve()),
                "--config",
                "medium_nosize",
                "--overwrite",
            ],
            "returncode": 0,
            "observed_process_returncode": 0,
            "timed_out": False,
            "external_signal": None,
            "timeout_seconds": 60,
            "process_group": {"cleanup_confirmed": True},
            "wall_seconds": 1.0,
            "log": file_identity(log_path),
        }
        self.capture["capture_method"] = "fresh-sealed-object-import/v1"
        self.capture["fresh_project_final"] = project_snapshot
        self.capture["work_cleanup"] = {
            "status": "retained-fid-retention-gates-pending",
            "relative_path": "work",
            "exists_after": True,
        }
        self.capture.pop("source")
        self.capture.pop("copied_project_final")
        self.rewrite_provenance()

    def _package_bundle(
        self,
        extra: dict[str, bytes] | None = None,
        *,
        signature_xml: str | None = None,
    ) -> None:
        staging = (
            self.root
            / f"bundle-staging-{len(list(self.root.glob('bundle-staging-*')))}"
        )
        (staging / "signatures").mkdir(parents=True)
        (staging / "profile").mkdir()
        (staging / "signatures" / self.signature_name).write_text(
            signature_xml or _signature_xml(self.executable_md5), encoding="utf-8"
        )
        shutil.copy2(self.configuration, staging / "profile/configuration.xml")
        shutil.copy2(self.weights, staging / "profile/weights.xml")
        _write_json(staging / "semantic-summary.json", self.summary)
        for relative, content in (extra or {}).items():
            path = staging / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.bundle_path.unlink(missing_ok=True)
        result = package_content_bundle(
            staging, self.bundle_path, zstd_level=3, zstd_threads=1
        )
        shutil.copy2(result["content_manifest"]["path"], self.manifest_path)
        result["content_manifest"] = file_identity(self.manifest_path)
        self.bundle = result
        if hasattr(self, "capture"):
            self.capture["bundle"] = self.bundle

    def make_explicit_partial(self) -> None:
        signature_xml = _signature_xml(self.executable_md5).replace(
            "</execlist>",
            '<fdesc name="function_two" addr="0x2000"></fdesc>\n</execlist>',
        )
        signatures = self.root / "partial-signature-source"
        signatures.mkdir()
        (signatures / self.signature_name).write_text(signature_xml, encoding="utf-8")
        self.normalized = profile_signature_directory(
            signatures,
            expected_layout=5,
            expected_major=6,
            expected_minor=1,
            expected_settings="0x4d",
        )
        self.summary = semantic_profile_summary(self.normalized)
        _write_json(self.summary_path, self.summary)
        self.program_inventory["programs"][0]["functions"].append(
            {
                "name": "function_two",
                "address": "0000000000002000",
                "eligibility": "eligible",
            }
        )
        self.reconciliation = reconcile_profile(self.normalized, self.program_inventory)
        _write_json(self.reconciliation_path, self.reconciliation)
        self.vector = write_vector_index(self.vector_path, self.normalized)
        self._package_bundle(signature_xml=signature_xml)
        self.plan["admission"] = {
            "allow_explicit_function_omissions": True,
            "max_explicit_function_omissions_per_asset": 1,
            "max_explicit_function_omission_rate_ppm": 500_000,
            "require_zero_unexplained_function_errors": True,
            "require_h2_round_trip_omission_identity": True,
        }
        self.capture["normalized"] = {
            "evidence": file_identity(self.summary_path),
            "semantic_sha256": self.normalized["semantic_sha256"],
            "program_count": self.normalized["program_count"],
            "signature_count": self.normalized["signature_count"],
            "omitted_function_count": self.normalized["omitted_function_count"],
            "unique_vector_count": self.normalized["unique_vector_count"],
            "vector_hash_collision_count": self.normalized[
                "vector_hash_collision_count"
            ],
        }
        self.capture["vector_index"] = self.vector
        self.capture["reconciliation"] = {
            "evidence": file_identity(self.reconciliation_path),
            "status": self.reconciliation["status"],
            "sha256": self.reconciliation["reconciliation_sha256"],
            "totals": self.reconciliation["totals"],
            "admission": reconciliation_admission(
                self.reconciliation, self.plan["admission"]
            ),
        }
        self.capture["h2_round_trip"] = {
            "status": "pass",
            "dump_mode": "single-process-bulk-signatures",
            "dump_process_count": 1,
            "commands": [
                {},
                {},
                {
                    "command": ["/project/scripts/bsim_bulk_dumpsigs.py"],
                    "returncode": 0,
                },
            ],
            "semantic_sha256": self.normalized["semantic_sha256"],
            "program_count": self.normalized["program_count"],
            "signature_count": self.normalized["signature_count"],
            "omitted_function_count": self.normalized["omitted_function_count"],
        }
        self.rewrite_provenance()

    def rewrite_provenance(self) -> None:
        provenance = {
            "schema_version": "fidb-bsim-capture-pass-before-cleanup/v1",
            "status": "pass",
            "plan": self.capture["plan"],
            "source_cell": self.capture["source_cell"],
            "source_project": self.capture.get("source"),
            "copied_project": self.capture.get("copied_project_final"),
            "runtime_manifest": self.capture["runtime_manifest"],
            "normalized": self.capture["normalized"],
            "vector_index": self.capture["vector_index"],
            "reconciliation": self.capture["reconciliation"],
            "h2_round_trip": self.capture["h2_round_trip"],
            "input_objects": self.capture["input_objects"],
            "bundle": self.capture["bundle"],
        }
        if self.capture.get("capture_method") == "fresh-sealed-object-import/v1":
            provenance = {
                **provenance,
                "capture_method": "fresh-sealed-object-import/v1",
                "code_identity": self.capture["code_identity"],
                "source_project": {
                    "role": "sealed-object-authority",
                    "cell_seal": self.capture["source_cell"]["cell_seal"],
                    "sealed_objects": self.capture["sealed_objects"],
                },
                "copied_project": self.capture["fresh_project_final"],
                "fresh_import": self.capture["fresh_import"],
                "program_inventory": self.capture["program_inventory"],
                "program_mapping": self.capture["program_mapping"],
                "profile_validation": self.capture["profile_validation"],
                "generation": self.capture["generation"],
                "retained_comparison": self.capture.get("retained_comparison"),
                "logs_manifest": self.capture["logs_manifest"],
            }
        _write_json(self.receipt_path, provenance)
        self.capture["pre_cleanup_pass_receipt"] = file_identity(self.receipt_path)
        if self.capture.get("capture_method") == "fresh-sealed-object-import/v1":
            self.capture["provenance_receipt"] = self.capture[
                "pre_cleanup_pass_receipt"
            ]


class ExternalCaptureIdentityTests(unittest.TestCase):
    def _documents(
        self,
        project_root: Path,
        external_root: Path,
        *,
        production: bool = False,
        qualification: bool = False,
    ) -> tuple[
        dict[str, object],
        dict[str, object],
        tuple[tuple[str, str], ...],
        tuple[tuple[str, str], ...],
        list[Path],
    ]:
        native_paths = tuple(
            (role, external_root / filename)
            for role, filename in (
                ("libpython", "libpython.so"),
                ("libsqlite3", "libsqlite3.so"),
                ("libcrypto", "libcrypto.so"),
                ("libzstd", "libzstd.so"),
            )
        )
        tool_paths = tuple(
            (role, external_root / filename)
            for role, filename in (
                ("source_revision", "git"),
                ("hardware_sensors", "sensors"),
                ("systemctl", "systemctl"),
            )
        )
        for role, path in (*native_paths, *tool_paths):
            path.write_bytes(f"sealed {role}\n".encode("ascii"))

        if production and qualification:
            raise AssertionError("fixture cannot be production and qualification")
        if qualification:
            service_relative = "operations/fidb-bsim-qualification-v18.service"
            service_key = "qualification_service_template"
            sandbox_schema = "fidb-bsim-qualification-systemd-sandbox/v1"
            service_section = "qualification_execution"
        elif production:
            service_relative = "operations/fidb-bsim-worker@.service"
            service_key = "worker_service_template"
            sandbox_schema = "fidb-bsim-production-systemd-sandbox/v1"
            service_section = "execution"
        else:
            service_relative = "operations/fidb-bsim-typed-canary-v15.service"
            service_key = "typed_canary_service_template"
            sandbox_schema = "fidb-bsim-typed-canary-systemd-sandbox/v1"
            service_section = "execution"
        service = project_root / service_relative
        service.parent.mkdir(parents=True)
        service.write_text("[Service]\nProtectSystem=strict\n", encoding="utf-8")
        installed_service = external_root / service.name
        shutil.copy2(service, installed_service)
        service_identity = file_identity(service)
        reviewed_service_identity = {
            **service_identity,
            "path": service_relative,
        }
        installed_service_identity = file_identity(installed_service)

        plan = {
            "profile": {
                "native_runtime_libraries": [
                    {
                        "role": role,
                        "path": str(path),
                        "sha256": sha256_file(path),
                    }
                    for role, path in native_paths
                ],
                **{f"{role}_executable": str(path) for role, path in tool_paths},
                **{
                    f"{role}_executable_sha256": sha256_file(path)
                    for role, path in tool_paths
                },
            },
            service_section: {
                service_key: service_relative,
                f"{service_key}_sha256": sha256_file(service),
            },
        }
        capture = {
            "execution_environment": {
                "sealed_runtime": {
                    "native_runtime_libraries": [
                        {"role": role, **file_identity(path)}
                        for role, path in native_paths
                    ],
                    "tools": {role: file_identity(path) for role, path in tool_paths},
                },
                "worker_runtime": {
                    "document": {
                        "sandbox": {
                            "schema_version": sandbox_schema,
                            "fragment": installed_service_identity,
                            "reviewed_fragment": reviewed_service_identity,
                            "properties": {
                                "FragmentPath": str(installed_service),
                            },
                        }
                    }
                },
            }
        }
        native_contract = tuple((role, str(path)) for role, path in native_paths)
        tool_contract = tuple((role, str(path)) for role, path in tool_paths)
        identity_paths = [
            *(path for _role, path in native_paths),
            *(path for _role, path in tool_paths),
            service,
            installed_service,
        ]
        return plan, capture, native_contract, tool_contract, identity_paths

    def _verify(
        self,
        project_root: Path,
        plan: dict[str, object],
        capture: dict[str, object],
        native_contract: tuple[tuple[str, str], ...],
        tool_contract: tuple[tuple[str, str], ...],
        *,
        output: Path | None = None,
    ) -> int:
        with (
            mock.patch(
                "fidb_poc.bsim_capture_verify.NATIVE_RUNTIME_LIBRARY_PATHS",
                native_contract,
            ),
            mock.patch(
                "fidb_poc.bsim_capture_verify.SEALED_TOOL_EXECUTABLE_PATHS",
                tool_contract,
            ),
        ):
            return _verify_all_file_identities(
                project_root,
                capture,
                copy.deepcopy(capture),
                plan,
                output=output,
            )

    def test_rehashes_four_native_libraries_tools_and_bound_fragment_once(
        self,
    ) -> None:
        with (
            tempfile.TemporaryDirectory() as project_temporary,
            tempfile.TemporaryDirectory() as external_temporary,
        ):
            project_root = Path(project_temporary)
            external_root = Path(external_temporary)
            plan, capture, native, tools, identity_paths = self._documents(
                project_root, external_root
            )
            with mock.patch(
                "fidb_poc.bsim_capture_verify.sha256_file", wraps=sha256_file
            ) as digest:
                count = self._verify(project_root, plan, capture, native, tools)

            self.assertEqual(2 * len(identity_paths), count)
            self.assertEqual(len(identity_paths), digest.call_count)
            self.assertEqual(
                {path.resolve() for path in identity_paths},
                {call.args[0].resolve() for call in digest.call_args_list},
            )

    def test_accepts_plan_bound_production_worker_fragment(self) -> None:
        with (
            tempfile.TemporaryDirectory() as project_temporary,
            tempfile.TemporaryDirectory() as external_temporary,
        ):
            project_root = Path(project_temporary)
            plan, capture, native, tools, identity_paths = self._documents(
                project_root, Path(external_temporary), production=True
            )

            count = self._verify(project_root, plan, capture, native, tools)

            self.assertEqual(2 * len(identity_paths), count)

    def test_accepts_plan_bound_qualification_worker_fragment(self) -> None:
        with (
            tempfile.TemporaryDirectory() as project_temporary,
            tempfile.TemporaryDirectory() as external_temporary,
        ):
            project_root = Path(project_temporary)
            plan, capture, native, tools, identity_paths = self._documents(
                project_root, Path(external_temporary), qualification=True
            )
            canary_root = project_root / "var/fidb-bsim/campaign/canaries"
            plan["outputs"] = {
                "canary_root": canary_root.relative_to(project_root).as_posix()
            }
            output = canary_root / "canary-01-openssl/cells/cell-0001"

            count = self._verify(
                project_root, plan, capture, native, tools, output=output
            )

            self.assertEqual(2 * len(identity_paths), count)

    def test_rejects_typed_worker_substitution_for_qualification_output(self) -> None:
        with (
            tempfile.TemporaryDirectory() as project_temporary,
            tempfile.TemporaryDirectory() as external_temporary,
        ):
            project_root = Path(project_temporary)
            plan, capture, native, tools, _identity_paths = self._documents(
                project_root, Path(external_temporary), qualification=True
            )
            canary_root = project_root / "var/fidb-bsim/campaign/canaries"
            plan["outputs"] = {
                "canary_root": canary_root.relative_to(project_root).as_posix()
            }
            environment = capture["execution_environment"]
            assert isinstance(environment, dict)
            worker = environment["worker_runtime"]
            assert isinstance(worker, dict)
            document = worker["document"]
            assert isinstance(document, dict)
            sandbox = document["sandbox"]
            assert isinstance(sandbox, dict)
            sandbox["schema_version"] = "fidb-bsim-typed-canary-systemd-sandbox/v1"

            with self.assertRaisesRegex(
                BSimCaptureVerificationError, "sandbox class differs"
            ):
                self._verify(
                    project_root,
                    plan,
                    capture,
                    native,
                    tools,
                    output=canary_root / "canary-01-openssl/cells/cell-0001",
                )

    def test_cached_duplicate_rejects_file_disappearance(self) -> None:
        with (
            tempfile.TemporaryDirectory() as project_temporary,
            tempfile.TemporaryDirectory() as external_temporary,
        ):
            project_root = Path(project_temporary)
            plan, capture, native, tools, _identity_paths = self._documents(
                project_root, Path(external_temporary)
            )
            target = Path(native[0][1])

            def remove_after_first_hash(path: Path) -> str:
                digest = sha256_file(path)
                if path.resolve() == target.resolve() and target.exists():
                    target.unlink()
                return digest

            with (
                mock.patch(
                    "fidb_poc.bsim_capture_verify.sha256_file",
                    side_effect=remove_after_first_hash,
                ),
                self.assertRaisesRegex(
                    BSimCaptureVerificationError, "file identity changed"
                ),
            ):
                self._verify(project_root, plan, capture, native, tools)

    def test_rejects_malformed_native_runtime_authority_rows(self) -> None:
        mutations = {
            "missing digest": lambda row: row.pop("sha256"),
            "extra field": lambda row: row.__setitem__("extra", "rejected"),
            "wrong role": lambda row: row.__setitem__("role", "other"),
            "uppercase digest": lambda row: row.__setitem__(
                "sha256", str(row["sha256"]).upper()
            ),
        }
        for label, mutate in mutations.items():
            with (
                self.subTest(label=label),
                tempfile.TemporaryDirectory() as project_temporary,
                tempfile.TemporaryDirectory() as external_temporary,
            ):
                project_root = Path(project_temporary)
                plan, capture, native, tools, _identity_paths = self._documents(
                    project_root, Path(external_temporary)
                )
                profile = plan["profile"]
                assert isinstance(profile, dict)
                rows = profile["native_runtime_libraries"]
                assert isinstance(rows, list)
                row = rows[0]
                assert isinstance(row, dict)
                mutate(row)

                with self.assertRaisesRegex(
                    BSimCaptureVerificationError,
                    "malformed|lowercase hexadecimal",
                ):
                    self._verify(project_root, plan, capture, native, tools)

    def test_rejects_unlisted_rebound_and_byte_tampered_external_paths(self) -> None:
        cases = ("unlisted", "alias", "rebound", "tampered")
        for case in cases:
            with (
                self.subTest(case=case),
                tempfile.TemporaryDirectory() as project_temporary,
                tempfile.TemporaryDirectory() as external_temporary,
            ):
                project_root = Path(project_temporary)
                external_root = Path(external_temporary)
                plan, capture, native, tools, _identity_paths = self._documents(
                    project_root, external_root
                )
                environment = capture["execution_environment"]
                assert isinstance(environment, dict)
                sealed = environment["sealed_runtime"]
                assert isinstance(sealed, dict)
                libraries = sealed["native_runtime_libraries"]
                assert isinstance(libraries, list)
                first = libraries[0]
                assert isinstance(first, dict)
                if case == "unlisted":
                    unlisted = external_root / "unlisted"
                    unlisted.write_text("not in the plan\n", encoding="utf-8")
                    capture["unexpected"] = file_identity(unlisted)
                    pattern = "unpinned external path"
                elif case == "alias":
                    alias = external_root / "unlisted-alias"
                    alias.symlink_to(Path(str(first["path"])))
                    capture["unexpected"] = file_identity(alias)
                    pattern = "unpinned external path"
                elif case == "rebound":
                    first["sha256"] = "0" * 64
                    pattern = "differs from its plan-pinned external identity"
                else:
                    Path(str(first["path"])).write_text(
                        "changed after capture\n", encoding="utf-8"
                    )
                    pattern = "file identity changed"

                with self.assertRaisesRegex(BSimCaptureVerificationError, pattern):
                    self._verify(project_root, plan, capture, native, tools)

    def test_rejects_tool_and_installed_fragment_authority_drift(self) -> None:
        cases = ("tool path", "reviewed fragment", "installed fragment")
        for case in cases:
            with (
                self.subTest(case=case),
                tempfile.TemporaryDirectory() as project_temporary,
                tempfile.TemporaryDirectory() as external_temporary,
            ):
                project_root = Path(project_temporary)
                plan, capture, native, tools, _identity_paths = self._documents(
                    project_root, Path(external_temporary)
                )
                environment = capture["execution_environment"]
                assert isinstance(environment, dict)
                worker = environment["worker_runtime"]
                assert isinstance(worker, dict)
                document = worker["document"]
                assert isinstance(document, dict)
                sandbox = document["sandbox"]
                assert isinstance(sandbox, dict)
                if case == "tool path":
                    profile = plan["profile"]
                    assert isinstance(profile, dict)
                    profile["source_revision_executable"] = "/not/reviewed/git"
                    pattern = "sealed tool path differs"
                elif case == "reviewed fragment":
                    reviewed = sandbox["reviewed_fragment"]
                    assert isinstance(reviewed, dict)
                    reviewed["sha256"] = "0" * 64
                    pattern = "reviewed systemd fragment differs"
                else:
                    fragment = sandbox["fragment"]
                    assert isinstance(fragment, dict)
                    fragment["sha256"] = "0" * 64
                    pattern = "installed systemd fragment differs"

                with self.assertRaisesRegex(BSimCaptureVerificationError, pattern):
                    self._verify(project_root, plan, capture, native, tools)


class BSimCaptureVerificationTests(unittest.TestCase):
    def test_zstd_is_rehashed_immediately_before_decompression(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "zstd"
            executable.write_bytes(b"tampered executable")
            bundle = root / "bundle.tar.zst"
            bundle.write_bytes(b"bundle")
            destination = root / "content"
            destination.mkdir()
            with (
                mock.patch("fidb_poc.bsim_capture_verify.subprocess.run") as run,
                self.assertRaisesRegex(
                    BSimCaptureVerificationError,
                    "changed immediately before decompression",
                ),
            ):
                _extract_and_hash_bundle(
                    bundle,
                    destination,
                    zstd_executable=executable,
                    expected_zstd_sha256="0" * 64,
                )
            run.assert_not_called()

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.fixture = CaptureFixture(self.root)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def verify(self) -> dict[str, object]:
        return verify_capture_output(
            project_root=self.root,
            output=self.fixture.output,
            capture=self.fixture.capture,
            plan=self.fixture.plan,
        )

    def test_reopens_and_rederives_content_semantics_vectors_and_provenance(
        self,
    ) -> None:
        result = self.verify()

        self.assertEqual("pass", result["status"])
        self.assertEqual(
            self.fixture.normalized["semantic_sha256"], result["semantic_sha256"]
        )
        self.assertEqual(1, result["program_count"])
        self.assertEqual(1, result["unique_vector_count"])
        self.assertEqual(1, result["md5_identity_count"])
        self.assertGreater(result["verified_file_identity_references"], 10)

    def test_verifier_uses_explicit_scratch_root(self) -> None:
        scratch = self.root / "typed-attempt/tmp"
        with mock.patch(
            "fidb_poc.bsim_capture_verify.tempfile.TemporaryDirectory",
            wraps=tempfile.TemporaryDirectory,
        ) as temporary_directory:
            result = verify_capture_output(
                project_root=self.root,
                output=self.fixture.output,
                capture=self.fixture.capture,
                plan=self.fixture.plan,
                scratch_root=scratch,
            )

        self.assertEqual(result["status"], "pass")
        self.assertEqual(temporary_directory.call_args.kwargs["dir"], scratch.resolve())

    def test_rejects_bundle_byte_tamper(self) -> None:
        with self.fixture.bundle_path.open("ab") as stream:
            stream.write(b"tamper")
        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "file identity changed"
        ):
            self.verify()

    def test_rejects_provenance_that_does_not_rebind_the_result(self) -> None:
        provenance = json.loads(self.fixture.receipt_path.read_text(encoding="utf-8"))
        provenance["normalized"] = copy.deepcopy(provenance["normalized"])
        provenance["normalized"]["semantic_sha256"] = "f" * 64
        _write_json(self.fixture.receipt_path, provenance)
        self.fixture.capture["pre_cleanup_pass_receipt"] = file_identity(
            self.fixture.receipt_path
        )

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "provenance differs from result"
        ):
            self.verify()

    def test_rejects_provenance_or_logs_inside_content_bundle(self) -> None:
        self.fixture._package_bundle(
            {"capture-pass-before-cleanup.json": b"not content\n"}
        )
        self.fixture.rewrite_provenance()

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "non-content or unexpected member"
        ):
            self.verify()

    def test_rejects_vector_index_even_when_tampered_identity_is_rebound(self) -> None:
        payload = bytearray(self.fixture.vector_path.read_bytes())
        payload[-1] ^= 1
        self.fixture.vector_path.write_bytes(payload)
        self.fixture.capture["vector_index"] = {
            **file_identity(self.fixture.vector_path),
            "schema_version": self.fixture.vector["schema_version"],
            "record_count": 1,
        }
        self.fixture.rewrite_provenance()

        with self.assertRaisesRegex(BSimCaptureVerificationError, "does not reproduce"):
            self.verify()

    def test_rejects_reconciliation_evidence_tamper(self) -> None:
        document = json.loads(
            self.fixture.reconciliation_path.read_text(encoding="utf-8")
        )
        document["programs"][0]["input_sha256"] = "e" * 64
        _write_json(self.fixture.reconciliation_path, document)
        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "file identity changed"
        ):
            self.verify()

    def test_fresh_capture_rebinds_full_sealed_import_and_code_chain(self) -> None:
        self.fixture.enable_fresh_capture()

        result = self.verify()

        self.assertEqual("pass", result["status"])
        self.assertEqual(1, result["program_count"])
        self.assertEqual(
            self.fixture.normalized["semantic_sha256"], result["semantic_sha256"]
        )

    def test_fresh_capture_accepts_only_explicit_bounded_h2_stable_omission(
        self,
    ) -> None:
        self.fixture.make_explicit_partial()
        self.fixture.enable_fresh_capture()

        result = self.verify()

        self.assertEqual("pass", result["status"])
        self.assertEqual(1, self.fixture.normalized["omitted_function_count"])
        self.assertEqual("partial", self.fixture.reconciliation["status"])
        self.assertEqual(
            "admitted-partial",
            self.fixture.capture["reconciliation"]["admission"]["status"],
        )

    def test_fresh_reconciliation_accepts_exact_duplicate_object_aliases(self) -> None:
        first_mapping = {
            "import_name": "0001-example.o",
            "domain_path": "/0001-example.o",
            "input_sha256": self.fixture.input_sha256,
            "executable_md5": self.fixture.executable_md5,
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
        }
        second_mapping = {
            **first_mapping,
            "import_name": "0002-example-copy.o",
            "domain_path": "/0002-example-copy.o",
        }
        inventory = copy.deepcopy(self.fixture.program_inventory)
        alias = copy.deepcopy(inventory["programs"][0])
        alias["name"] = second_mapping["import_name"]
        alias["domain_path"] = second_mapping["domain_path"]
        inventory["programs"].append(alias)
        reconciliation = reconcile_profile(self.fixture.normalized, inventory)

        _verify_unique_fresh_bsim_reconciliation(
            mapping_rows=[first_mapping, second_mapping],
            program_inventory=inventory,
            normalized=self.fixture.normalized,
            reconciliation=reconciliation,
        )
        self.assertEqual(
            reconciliation["programs"][0]["domain_path_aliases"],
            ["/0002-example-copy.o"],
        )

        divergent = copy.deepcopy(inventory)
        divergent["programs"][1]["functions"] = []
        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "aliases are not exact"
        ):
            _verify_unique_fresh_bsim_reconciliation(
                mapping_rows=[first_mapping, second_mapping],
                program_inventory=divergent,
                normalized=self.fixture.normalized,
                reconciliation=reconciliation,
            )

    def test_fresh_reconciliation_accepts_only_clean_zero_signature_programs(
        self,
    ) -> None:
        signatures = self.root / "zero-signatures"
        signatures.mkdir()
        normalized = profile_signature_directory(
            signatures,
            expected_layout=5,
            expected_major=6,
            expected_minor=1,
            expected_settings="0x4d",
        )
        mapping = {
            "import_name": "0001-empty.o",
            "domain_path": "/0001-empty.o",
            "input_sha256": self.fixture.input_sha256,
            "executable_md5": self.fixture.executable_md5,
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
        }
        inventory = {
            "schema_version": PROGRAM_INVENTORY_SCHEMA,
            "programs": [
                {
                    "domain_path": mapping["domain_path"],
                    "name": mapping["import_name"],
                    "input_sha256": mapping["input_sha256"],
                    "executable_md5": mapping["executable_md5"],
                    "language_id": mapping["language_id"],
                    "compiler_spec_id": mapping["compiler_spec_id"],
                    "functions": [],
                }
            ],
        }
        reconciliation = reconcile_profile(normalized, inventory)
        _verify_unique_fresh_bsim_reconciliation(
            mapping_rows=[mapping],
            program_inventory=inventory,
            normalized=normalized,
            reconciliation=reconciliation,
        )
        self.assertEqual(reconciliation["programs"][0]["status"], "zero-signature")

        dirty = copy.deepcopy(inventory)
        dirty["programs"][0]["functions"] = [
            {
                "name": "missing",
                "address": "0000000000001000",
                "eligibility": "eligible",
            }
        ]
        dirty_reconciliation = reconcile_profile(normalized, dirty)
        with self.assertRaisesRegex(BSimCaptureVerificationError, "not admissible"):
            _verify_unique_fresh_bsim_reconciliation(
                mapping_rows=[mapping],
                program_inventory=dirty,
                normalized=normalized,
                reconciliation=dirty_reconciliation,
            )

    def test_fresh_capture_rejects_rebound_program_mapping_tamper(self) -> None:
        self.fixture.enable_fresh_capture()
        document = copy.deepcopy(self.fixture.program_mapping)
        document["programs"][0]["domain_path"] = "/different"
        core = {
            key: document[key]
            for key in (
                "schema_version",
                "sealed_inventory_sha256",
                "program_count",
                "language_id",
                "compiler_spec_id",
                "programs",
            )
        }
        document["mapping_sha256"] = _canonical_digest(
            b"fidb-bsim-fresh-program-mapping\x00v1\x00", core
        )
        _write_json(self.fixture.program_mapping_path, document)
        self.fixture.capture["program_mapping"] = {
            "evidence": file_identity(self.fixture.program_mapping_path),
            "mapping_sha256": document["mapping_sha256"],
            "program_count": 1,
        }
        self.fixture.rewrite_provenance()

        with self.assertRaisesRegex(BSimCaptureVerificationError, "not one-to-one"):
            self.verify()

    def test_rejects_h2_summary_that_does_not_match_rederived_bundle(self) -> None:
        self.fixture.capture["h2_round_trip"]["signature_count"] = 2
        self.fixture.rewrite_provenance()

        with self.assertRaisesRegex(BSimCaptureVerificationError, "H2 round trip"):
            self.verify()

    def test_fresh_capture_rejects_code_identity_drift(self) -> None:
        self.fixture.enable_fresh_capture()
        verifier_path = self.root / FRESH_CODE_PATHS["capture_verifier"]
        verifier_path.write_text("tampered verifier\n", encoding="utf-8")

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "file identity changed"
        ):
            self.verify()

    def test_fresh_capture_rehashes_the_original_sealed_object(self) -> None:
        self.fixture.enable_fresh_capture()
        sealed_source = self.root / "var/sealed-attempt/objects/example.o"
        sealed_source.write_bytes(b"changed after the inventory was sealed\n")

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "bytes differ from the inventory"
        ):
            self.verify()

    def test_fresh_capture_rejects_recorded_disposable_work_cleanup(self) -> None:
        self.fixture.enable_fresh_capture()
        shutil.rmtree(self.fixture.output / "work")
        self.fixture.capture["work_cleanup"] = {
            "status": "pruned-after-pass",
            "relative_path": "work",
            "exists_after": False,
        }

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "work retention contract"
        ):
            self.verify()

    def test_fresh_capture_rejects_legacy_retained_work_status(self) -> None:
        self.fixture.enable_fresh_capture()
        self.fixture.capture["work_cleanup"] = {"status": "retained-diagnostic"}

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "work retention contract"
        ):
            self.verify()

    def test_fresh_capture_rejects_plan_pinned_ghidra_identity_tamper(self) -> None:
        self.fixture.enable_fresh_capture()
        self.fixture.plan["profile"]["ghidra_version"] = "12.1.3 DEV"

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "Ghidra version, build"
        ):
            self.verify()

    def test_fresh_capture_rejects_plan_pinned_profile_digest_tamper(self) -> None:
        self.fixture.enable_fresh_capture()
        self.fixture.plan["profile"]["bsim_jar_sha256"] = "0" * 64

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "bsim_jar differs from the plan"
        ):
            self.verify()

    def test_fresh_capture_rejects_plan_pinned_runtime_manifest_tamper(self) -> None:
        self.fixture.enable_fresh_capture()
        self.fixture.plan["profile"]["ghidra_runtime_manifest_sha256"] = "0" * 64

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "runtime manifest differs"
        ):
            self.verify()

    def test_fresh_capture_rejects_runtime_manifest_object_tamper(self) -> None:
        self.fixture.enable_fresh_capture()
        self.fixture.runtime_manifest_object.write_text("tampered\n", encoding="ascii")

        with self.assertRaisesRegex(
            BSimCaptureVerificationError,
            "runtime-manifest object differs|authority_object file identity changed",
        ):
            self.verify()

    def test_fresh_capture_rejects_raw_symlinked_profile_paths(self) -> None:
        self.fixture.enable_fresh_capture()
        cases = (
            (
                "bsim_jar",
                self.root / "profile/BSim-link.jar",
                self.fixture.profile_files["bsim_jar"],
                False,
            ),
            (
                "ghidra_application_properties",
                self.root / "profile/application-link.properties",
                self.fixture.application_properties,
                False,
            ),
            (
                "ghidra_runtime_root",
                self.root / "profile/runtime-link",
                self.fixture.runtime_root,
                True,
            ),
        )
        for key, link, target, directory in cases:
            with self.subTest(key=key):
                original = self.fixture.plan["profile"][key]
                link.symlink_to(target, target_is_directory=directory)
                self.fixture.plan["profile"][key] = str(link)
                try:
                    with self.assertRaisesRegex(
                        BSimCaptureVerificationError, "unavailable or unsafe"
                    ):
                        self.verify()
                finally:
                    self.fixture.plan["profile"][key] = original

    def test_fresh_capture_rejects_launcher_or_exporter_identity_tamper(self) -> None:
        self.fixture.enable_fresh_capture()
        for key in ("bsim_launcher_sha256", "exporter_sha256"):
            with self.subTest(key=key):
                original = self.fixture.plan["profile"][key]
                self.fixture.plan["profile"][key] = "0" * 64
                try:
                    with self.assertRaisesRegex(
                        BSimCaptureVerificationError,
                        "launcher or exporter differs",
                    ):
                        self.verify()
                finally:
                    self.fixture.plan["profile"][key] = original

    def test_fresh_capture_rejects_generation_configuration_tamper(self) -> None:
        self.fixture.enable_fresh_capture()
        self.fixture.plan["profile"]["configuration_name"] = "large"

        with self.assertRaisesRegex(
            BSimCaptureVerificationError, "generation command or result differs"
        ):
            self.verify()

    def test_md5_guard_rejects_different_sha256_identities(self) -> None:
        first = {
            "executable_md5": "1" * 32,
            "input_sha256": "2" * 64,
            "semantic_sha256": "3" * 64,
        }
        self.assertEqual(
            {"1" * 32: ("2" * 64, "3" * 64)},
            guard_md5_identity_rows([first, dict(first)]),
        )
        conflicting = {**first, "semantic_sha256": "4" * 64}
        with self.assertRaisesRegex(BSimCaptureVerificationError, "one executable MD5"):
            guard_md5_identity_rows([first, conflicting])


if __name__ == "__main__":
    unittest.main()
