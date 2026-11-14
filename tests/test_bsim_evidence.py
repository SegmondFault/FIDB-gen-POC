from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from fidb_poc.bsim_evidence import (
    BSimEvidenceError,
    INVENTORY_SCHEMA,
    bsim_vector_hash64,
    package_content_bundle,
    parse_signature_xml,
    profile_signature_directory,
    project_tree_snapshot,
    reconcile_profile,
    reconciliation_admission,
    semantic_profile_summary,
    sha256_file,
    iter_vector_index,
    write_vector_index,
)
from fidb_poc.bsim_runtime import zstd_version

MD5 = "0123456789abcdef0123456789abcdef"
INPUT_SHA256 = "a" * 64


def signature_xml(*, function_name: str = "function_one", compiler: str = "gcc") -> str:
    return f"""<description layout_version="5" major="6" minor="1" settings="0x4d">
<execlist>
<exe>
<md5>{MD5}</md5>
<name>0001-example.o</name>
<arch>x86:LE:64:default</arch>
<compiler>{compiler}</compiler>
<date millis="0">0</date>
<repository>ghidra:/copied/example</repository>
</exe>
<fdesc name="{function_name}" addr="0x1000">
<lshcosine><hash>0x1</hash><hash tf="2">0x10203040</hash></lshcosine>
<call dest="external"><name>puts</name><compiler></compiler></call>
</fdesc>
</execlist>
</description>
"""


def inventory(*, eligibility: str = "eligible") -> dict[str, object]:
    functions = [
        {
            "name": "function_one",
            "address": "0000000000001000",
            "eligibility": eligibility,
        }
    ]
    return {
        "schema_version": INVENTORY_SCHEMA,
        "programs": [
            {
                "domain_path": "/0001-example.o",
                "name": "0001-example.o",
                "input_sha256": INPUT_SHA256,
                "executable_md5": MD5,
                "language_id": "x86:LE:64:default",
                "compiler_spec_id": "gcc",
                "functions": functions,
            }
        ],
    }


class BSimEvidenceTests(unittest.TestCase):
    def test_parser_normalizes_official_xml_and_empty_call_compiler(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / f"sigs_{MD5}"
            path.write_text(signature_xml(), encoding="utf-8")
            result = parse_signature_xml(
                path,
                expected_layout=5,
                expected_major=6,
                expected_minor=1,
                expected_settings="0x4d",
            )

        self.assertEqual(result["xml"]["member"], f"sigs_{MD5}")
        self.assertEqual(result["functions_emitted"], 1)
        vector = result["semantic"]["functions"][0]["vector"]
        self.assertEqual(vector["vector_hash64"], "5ef6b6dfa09ad751")
        self.assertEqual(vector["feature_count"], 2)
        self.assertEqual(result["semantic"]["functions"][0]["calls"][0]["compiler"], "")

    def test_parser_fails_closed_on_unknown_content_and_wrong_filename(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wrong = root / "sigs_wrong"
            wrong.write_text(signature_xml(), encoding="utf-8")
            with self.assertRaisesRegex(BSimEvidenceError, "filename mismatch"):
                parse_signature_xml(wrong)

            valid = root / f"sigs_{MD5}"
            valid.write_text(
                signature_xml().replace("</fdesc>", "<future /></fdesc>"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(BSimEvidenceError, "unsupported children"):
                parse_signature_xml(valid)

    def test_reconciliation_requires_every_eligible_function(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / f"sigs_{MD5}").write_text(signature_xml(), encoding="utf-8")
            profile = profile_signature_directory(root)
            passing = reconcile_profile(profile, inventory())
            self.assertEqual(passing["status"], "pass")
            self.assertEqual(passing["totals"]["functions_eligible"], 1)
            self.assertEqual(passing["totals"]["signatures_emitted"], 1)

            changed = json.loads(json.dumps(inventory()))
            changed["programs"][0]["functions"][0]["name"] = "different"
            quarantined = reconcile_profile(profile, changed)
            self.assertEqual(quarantined["status"], "quarantine")
            self.assertEqual(quarantined["totals"]["function_errors"], 2)

    def test_explicit_vectorless_function_is_bounded_partial_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            xml = signature_xml().replace(
                "</execlist>",
                '<fdesc name="function_two" addr="0x2000"></fdesc>\n</execlist>',
            )
            (root / f"sigs_{MD5}").write_text(xml, encoding="utf-8")
            profile = profile_signature_directory(root)
            expected = inventory()
            expected["programs"][0]["functions"].append(
                {
                    "name": "function_two",
                    "address": "0000000000002000",
                    "eligibility": "eligible",
                }
            )
            reconciliation = reconcile_profile(profile, expected)

        self.assertEqual(profile["omitted_function_count"], 1)
        self.assertEqual(reconciliation["status"], "partial")
        self.assertEqual(reconciliation["programs"][0]["status"], "partial-vectorized")
        self.assertEqual(reconciliation["totals"]["function_errors"], 1)
        policy = {
            "allow_explicit_function_omissions": True,
            "max_explicit_function_omissions_per_asset": 1,
            "max_explicit_function_omission_rate_ppm": 500_000,
            "require_zero_unexplained_function_errors": True,
            "require_h2_round_trip_omission_identity": True,
        }
        self.assertEqual(
            reconciliation_admission(reconciliation, policy)["status"],
            "admitted-partial",
        )
        with self.assertRaisesRegex(BSimEvidenceError, "not admitted"):
            reconciliation_admission(
                reconciliation,
                {
                    **policy,
                    "allow_explicit_function_omissions": False,
                },
            )

    def test_incomplete_vectorized_reports_only_exact_missing_functions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / f"sigs_{MD5}").write_text(signature_xml(), encoding="utf-8")
            profile = profile_signature_directory(root)
            expected = inventory()
            expected["programs"][0]["functions"].append(
                {
                    "name": "function_two",
                    "address": "0000000000002000",
                    "eligibility": "eligible",
                }
            )
            reconciliation = reconcile_profile(profile, expected)

        row = reconciliation["programs"][0]
        self.assertEqual(reconciliation["status"], "quarantine")
        self.assertEqual(row["status"], "incomplete-vectorized")
        self.assertEqual(row["signatures_emitted"], 1)
        self.assertEqual(row["function_errors"], 1)
        self.assertEqual(
            row["missing_eligible_functions"],
            [{"name": "function_two", "address": "0000000000002000"}],
        )
        self.assertEqual(
            row["unexplained_missing_functions"],
            [{"name": "function_two", "address": "0000000000002000"}],
        )
        self.assertEqual(reconciliation["totals"]["programs_vectorized"], 1)
        self.assertEqual(reconciliation["totals"]["programs_zero_signature"], 0)
        self.assertEqual(reconciliation["totals"]["function_errors"], 1)
        self.assertEqual(
            reconciliation["totals"]["unexplained_function_errors"], 1
        )

    def test_exact_omission_exception_is_cell_asset_and_function_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            xml = signature_xml().replace(
                "</execlist>",
                '<fdesc name="function_three" addr="0x3000"></fdesc>\n'
                '<fdesc name="function_two" addr="0x2000"></fdesc>\n'
                "</execlist>",
            )
            (root / f"sigs_{MD5}").write_text(xml, encoding="utf-8")
            profile = profile_signature_directory(root)
            expected = inventory()
            expected["programs"][0]["functions"].extend(
                [
                    {
                        "name": "function_two",
                        "address": "0000000000002000",
                        "eligibility": "eligible",
                    },
                    {
                        "name": "function_three",
                        "address": "0000000000003000",
                        "eligibility": "eligible",
                    },
                ]
            )
            reconciliation = reconcile_profile(profile, expected)

        source_cell = {
            "source_cell_id": "job-source/attempt-1",
            "exact_identity": "example@1:x86:gcc:o2",
            "cell_seal": {"sha256": "b" * 64},
        }
        exception = {
            "exception_id": "example-vectorless-v1",
            "source_cell_id": source_cell["source_cell_id"],
            "exact_identity": source_cell["exact_identity"],
            "cell_seal_sha256": source_cell["cell_seal"]["sha256"],
            "input_sha256": INPUT_SHA256,
            "executable_md5": MD5,
            "domain_path": "/0001-example.o",
            "name": "0001-example.o",
            "language_id": "x86:LE:64:default",
            "compiler_spec_id": "gcc",
            "functions_eligible": 3,
            "explicit_function_omissions": [
                {"name": "function_three", "address": "0000000000003000"},
                {"name": "function_two", "address": "0000000000002000"},
            ],
        }
        policy = {
            "allow_explicit_function_omissions": True,
            "max_explicit_function_omissions_per_asset": 0,
            "max_explicit_function_omission_rate_ppm": 0,
            "require_zero_unexplained_function_errors": True,
            "require_h2_round_trip_omission_identity": True,
            "explicit_function_omission_exceptions": [exception],
        }

        admitted = reconciliation_admission(
            reconciliation,
            policy,
            source_cell=source_cell,
        )
        self.assertEqual(admitted["status"], "admitted-partial")
        self.assertEqual(admitted["exact_exception_omissions"], 2)
        self.assertEqual(admitted["bounded_function_omissions"], 0)
        self.assertEqual(admitted["exact_exception_ids"], ["example-vectorless-v1"])

        changed = json.loads(json.dumps(policy))
        changed["explicit_function_omission_exceptions"][0][
            "explicit_function_omissions"
        ][0]["address"] = "0000000000003001"
        with self.assertRaisesRegex(BSimEvidenceError, "function set differs"):
            reconciliation_admission(
                reconciliation,
                changed,
                source_cell=source_cell,
            )

        changed = json.loads(json.dumps(policy))
        changed["explicit_function_omission_exceptions"][0]["input_sha256"] = "c" * 64
        with self.assertRaisesRegex(BSimEvidenceError, "count exceeds"):
            reconciliation_admission(
                reconciliation,
                changed,
                source_cell=source_cell,
            )

        changed_source = json.loads(json.dumps(source_cell))
        changed_source["cell_seal"]["sha256"] = "d" * 64
        with self.assertRaisesRegex(BSimEvidenceError, "count exceeds"):
            reconciliation_admission(
                reconciliation,
                policy,
                source_cell=changed_source,
            )

    def test_semantic_summary_does_not_duplicate_full_vectors(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / f"sigs_{MD5}").write_text(signature_xml(), encoding="utf-8")
            summary = semantic_profile_summary(profile_signature_directory(root))

        self.assertEqual(summary["signature_count"], 1)
        self.assertEqual(summary["programs"][0]["signatures_emitted"], 1)
        self.assertNotIn("functions", summary["programs"][0])
        self.assertNotIn('"vector":', json.dumps(summary))

    def test_vector_index_is_compact_deterministic_and_reopens(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            signatures = root / "signatures"
            signatures.mkdir()
            (signatures / f"sigs_{MD5}").write_text(signature_xml(), encoding="utf-8")
            profile = profile_signature_directory(signatures)
            first = root / "first.bin"
            second = root / "second.bin"
            identity = write_vector_index(first, profile)
            write_vector_index(second, profile)

            self.assertEqual(first.read_bytes(), second.read_bytes())
            self.assertEqual(identity["record_count"], 1)
            self.assertEqual(
                list(iter_vector_index(first)),
                [
                    (
                        "5ef6b6dfa09ad751",
                        profile["programs"][0]["semantic"]["functions"][0]["vector"][
                            "vector_sha256"
                        ],
                    )
                ],
            )

    def test_zero_signature_is_only_clean_when_no_function_is_eligible(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile = profile_signature_directory(Path(temporary))
            clean = reconcile_profile(profile, inventory(eligibility="thunk"))
            self.assertEqual(clean["status"], "pass")
            self.assertEqual(clean["programs"][0]["status"], "zero-signature")

            quarantined = reconcile_profile(profile, inventory())
            self.assertEqual(quarantined["status"], "quarantine")
            self.assertEqual(quarantined["totals"]["function_errors"], 1)

    def test_content_bundle_is_deterministic_and_reopens(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outputs = []
            for ordinal in (1, 2):
                staging = root / f"staging-{ordinal}"
                (staging / "signatures").mkdir(parents=True)
                (staging / "signatures" / f"sigs_{MD5}").write_text(
                    signature_xml(), encoding="utf-8"
                )
                (staging / "profile.txt").write_text("profile\n", encoding="utf-8")
                output = root / f"bundle-{ordinal}.tar.zst"
                result = package_content_bundle(
                    staging, output, zstd_level=3, zstd_threads=1
                )
                outputs.append((output.read_bytes(), result["content_sha256"]))

        self.assertEqual(outputs[0], outputs[1])

    def test_content_bundle_uses_explicit_scratch_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = root / "staging"
            staging.mkdir()
            (staging / "payload.txt").write_text("payload\n", encoding="utf-8")
            scratch = root / "typed-attempt/tmp"
            with mock.patch(
                "fidb_poc.bsim_evidence.tempfile.TemporaryDirectory",
                wraps=tempfile.TemporaryDirectory,
            ) as temporary_directory:
                package_content_bundle(
                    staging,
                    root / "bundle.tar.zst",
                    zstd_level=3,
                    scratch_root=scratch,
                )

            self.assertEqual(
                temporary_directory.call_args.kwargs["dir"], scratch.resolve()
            )

    def test_content_bundle_uses_exact_pinned_zstd_not_path_shadow(self) -> None:
        real_zstd = Path(shutil.which("zstd") or "")
        self.assertTrue(real_zstd.is_file())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            staging = root / "staging"
            staging.mkdir()
            (staging / "payload.txt").write_text("payload\n", encoding="utf-8")
            shadow = root / "shadow"
            shadow.mkdir()
            marker = root / "shadow-ran"
            fake = shadow / "zstd"
            fake.write_text(
                f"#!/bin/sh\nprintf ran > {marker}\nexit 99\n", encoding="utf-8"
            )
            fake.chmod(0o755)
            with mock.patch.dict(os.environ, {"PATH": str(shadow)}):
                result = package_content_bundle(
                    staging,
                    root / "bundle.tar.zst",
                    zstd_level=3,
                    zstd_threads=1,
                    zstd_executable=real_zstd,
                    expected_zstd_sha256=sha256_file(real_zstd),
                    expected_zstd_version=zstd_version(real_zstd),
                    scratch_root=root / "scratch",
                )
            self.assertFalse(marker.exists())
            self.assertEqual(result["zstd"]["path"], str(real_zstd.resolve()))

            second = root / "second"
            second.mkdir()
            (second / "payload.txt").write_text("payload\n", encoding="utf-8")
            with self.assertRaisesRegex(BSimEvidenceError, "digest differs"):
                package_content_bundle(
                    second,
                    root / "tampered.tar.zst",
                    zstd_executable=real_zstd,
                    expected_zstd_sha256="0" * 64,
                    expected_zstd_version=zstd_version(real_zstd),
                    scratch_root=root / "scratch",
                )

            untrusted = root / "untrusted-zstd"
            untrusted.write_text(
                f"#!/bin/sh\nprintf ran > {marker}\nexit 99\n", encoding="utf-8"
            )
            untrusted.chmod(0o755)
            marker.unlink(missing_ok=True)
            with self.assertRaisesRegex(BSimEvidenceError, "digest differs"):
                package_content_bundle(
                    second,
                    root / "untrusted.tar.zst",
                    zstd_executable=untrusted,
                    expected_zstd_sha256="0" * 64,
                    expected_zstd_version="1.5.7",
                    scratch_root=root / "scratch",
                )
            self.assertFalse(marker.exists())

    def test_project_snapshot_detects_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "example.gpr").write_bytes(b"project")
            repository = root / "example.rep"
            repository.mkdir()
            data = repository / "project.prp"
            data.write_bytes(b"one")
            before = project_tree_snapshot(root, "example")
            data.write_bytes(b"two")
            after = project_tree_snapshot(root, "example")
        self.assertEqual(before["files"], 2)
        self.assertNotEqual(before["sha256"], after["sha256"])

    def test_known_ghidra_vector_hash(self) -> None:
        self.assertEqual(
            bsim_vector_hash64([(1, 1), (0x10203040, 2)]),
            0x5EF6B6DFA09AD751,
        )


if __name__ == "__main__":
    unittest.main()
