from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

STUDY_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = STUDY_ROOT.parents[1]


def _load(name: str, path: Path):
    specification = importlib.util.spec_from_file_location(name, path)
    if specification is None or specification.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


build_release = _load("build_release", STUDY_ROOT / "analysis/build_release.py")
verify_release = _load(
    "fid_repeatability_verify_release",
    STUDY_ROOT / "analysis/verify_release.py",
)


class ReleaseTests(unittest.TestCase):
    def test_frozen_project_identity_matches_retained_source(self) -> None:
        identity = build_release._source_project_identity(REPOSITORY)

        self.assertEqual(
            identity["sha256"],
            "da86ef3da42e83ae8755360df608be888f08fd574e4f9797a6e744b35d6fc756",
        )
        self.assertEqual(identity["files"], 24)
        self.assertEqual(identity["bytes"], 15_995_977)

    def test_vendored_profile_module_is_an_exact_copy(self) -> None:
        self.assertEqual(
            (STUDY_ROOT / "reproduction/fid_reproducibility.py").read_bytes(),
            (REPOSITORY / "src/fidb_poc/fid_reproducibility.py").read_bytes(),
        )

    def test_release_manifest_covers_every_released_file_except_itself(self) -> None:
        manifest_path = STUDY_ROOT / "provenance/release_manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        covered = {
            record["path"]
            for section in (
                "data_release_files",
                "analysis_files",
                "presentation_files",
                "study_documents",
                "reproduction_files",
                "metadata_files",
            )
            for record in manifest[section]
        }
        actual = {
            path.relative_to(STUDY_ROOT).as_posix()
            for path in STUDY_ROOT.rglob("*")
            if path.is_file()
            and "__pycache__" not in path.parts
            and path.suffix != ".pyc"
            and path != manifest_path
        }

        self.assertEqual(covered, actual)

    def test_committed_release_is_a_deterministic_rebuild(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            destination = Path(temporary) / "study"
            generated = build_release.build_release(
                REPOSITORY,
                destination,
                source_study_root=STUDY_ROOT,
            )
            for generated_path in generated:
                relative = generated_path.relative_to(destination)
                self.assertEqual(
                    generated_path.read_bytes(),
                    (STUDY_ROOT / relative).read_bytes(),
                    relative.as_posix(),
                )

    def test_release_contains_no_absolute_host_paths_or_raw_binaries(self) -> None:
        release_files = (
            STUDY_ROOT / "data/canonical/run_summary.csv",
            STUDY_ROOT / "data/canonical/cohort_summary.csv",
            STUDY_ROOT / "data/canonical/pairwise_l3.csv",
            STUDY_ROOT / "data/canonical/incomplete_attempts.csv",
            STUDY_ROOT / "data/canonical/result.json",
            STUDY_ROOT / "data/evidence/signatures/index.csv",
            STUDY_ROOT / "provenance/evidence_manifest.csv",
            STUDY_ROOT / "provenance/evidence_manifest.json",
            STUDY_ROOT / "provenance/release_manifest.json",
        )
        for path in release_files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(str(REPOSITORY), text, path.name)
            self.assertNotIn("/home/", text, path.name)
        self.assertEqual(list(STUDY_ROOT.rglob("*.fidb")), [])
        self.assertEqual(list(STUDY_ROOT.rglob("*.fidbf")), [])
        self.assertEqual(
            len(list((STUDY_ROOT / "data/evidence/signatures").glob("*.jsonl.gz"))),
            15,
        )

    def test_embedded_capsule_recomputes_primary_l3_metrics(self) -> None:
        result = verify_release.verify_embedded_signature_evidence(STUDY_ROOT)

        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["distinct_ledgers"], 15)
        self.assertEqual(result["primary_runs"], 34)
        self.assertEqual(result["pairwise_rows"], 124)

    def test_copied_capsule_uses_vendored_profile_module(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            copied_study = Path(temporary) / "study"
            shutil.copytree(
                STUDY_ROOT,
                copied_study,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )
            environment = dict(os.environ)
            environment["PYTHONPATH"] = ""
            completed = subprocess.run(
                [
                    sys.executable,
                    str(copied_study / "analysis/verify_release.py"),
                    "--embedded-only",
                ],
                cwd=temporary,
                env=environment,
                check=True,
                capture_output=True,
                text=True,
            )

        result = json.loads(completed.stdout)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["profile_module"], "vendored")

    def test_pool_one_timeout_is_explicitly_censored(self) -> None:
        row, evidence = build_release._incomplete_attempt(REPOSITORY)

        self.assertFalse(row["completed"])
        self.assertTrue(row["censored"])
        self.assertEqual(row["operator_observed_exit_code"], 124)
        self.assertEqual(row["timeout_seconds"], 360)
        self.assertFalse(row["result_receipt_present"])
        self.assertEqual(row["log_lines"], 6_230)
        self.assertEqual(
            row["log_sha256"],
            "115763b69ae88281df831ced764dd2f7487116ea357ebd5306fffa7ef24387f7",
        )
        self.assertEqual(evidence["payload_in_release"], False)

    def test_expected_contract_rejects_changed_headline_fact(self) -> None:
        summary = {
            "cohort_id": "mips_negative_control",
            "runs": 10,
            "counts_programs": 1,
            "counts_attempted": 103,
            "counts_added": 87,
            "counts_excluded": 16,
            "ledger_records": 83,
            "unique_tuples": 61,
            "distinct_ledger_files": 1,
            "distinct_tuple_sets": 2,
            "distinct_fidb": 10,
            "distinct_fidbf": None,
            "all_run_tuple_intersection": 61,
            "all_run_tuple_union": 61,
            "all_run_tuple_jaccard": 1.0,
            "mean_wall_seconds": 5.090978125,
        }

        with self.assertRaisesRegex(ValueError, "distinct_tuple_sets"):
            build_release.validate_expected(summary)


if __name__ == "__main__":
    unittest.main()
