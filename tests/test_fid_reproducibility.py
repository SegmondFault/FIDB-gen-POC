from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from fidb_poc.fid_reproducibility import (
    compare_profiles,
    compare_signature_ledgers,
    load_result_evidence,
    profile_signature_ledger,
)


class FidReproducibilityTests(unittest.TestCase):
    def _row(
        self,
        full_hash: str,
        *,
        specific_hash: str | None = None,
        name: str = "function",
        domain_path: str = "/program",
    ) -> dict[str, object]:
        return {
            "language": "x86:LE:64:default",
            "full_hash": full_hash,
            "specific_hash": specific_hash or full_hash,
            "specific_hash_additional_size": 3,
            "code_unit_size": 12,
            "name": name,
            "domain_path": domain_path,
        }

    def _ledger(
        self,
        root: Path,
        name: str,
        rows: list[dict[str, object]],
        *,
        sort_keys: bool = True,
    ) -> Path:
        path = root / name
        path.write_text(
            "".join(
                json.dumps(row, sort_keys=sort_keys, separators=(",", ":")) + "\n"
                for row in rows
            ),
            encoding="utf-8",
        )
        return path

    def test_canonical_layers_ignore_record_and_object_key_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = self._row("0000000000000001", name="one")
            second = self._row("0000000000000002", name="two")
            left = self._ledger(root, "left.jsonl", [first, second])
            reordered = [
                dict(reversed(list(second.items()))),
                dict(reversed(list(first.items()))),
            ]
            right = self._ledger(root, "right.jsonl", reordered, sort_keys=False)

            comparison = compare_profiles(
                profile_signature_ledger(left), profile_signature_ledger(right)
            )

        self.assertTrue(comparison["tuple_set"]["equal"])
        self.assertTrue(comparison["tuple_multiset"]["equal"])
        self.assertTrue(comparison["full_row_multiset"]["equal"])
        self.assertFalse(comparison["ledger_file_bytes"]["equal"])

    def test_tuple_set_multiset_and_full_rows_are_independent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            row = self._row("0000000000000001", name="one")
            left = self._ledger(root, "left.jsonl", [row])
            duplicated = self._ledger(root, "duplicated.jsonl", [row, row])
            renamed = self._ledger(
                root,
                "renamed.jsonl",
                [{**row, "name": "renamed", "domain_path": "/other"}],
            )

            duplicate_comparison = compare_profiles(
                profile_signature_ledger(left), profile_signature_ledger(duplicated)
            )
            name_comparison = compare_profiles(
                profile_signature_ledger(left), profile_signature_ledger(renamed)
            )

        self.assertTrue(duplicate_comparison["tuple_set"]["equal"])
        self.assertFalse(duplicate_comparison["tuple_multiset"]["equal"])
        self.assertEqual(
            duplicate_comparison["tuple_multiset"]["symmetric_difference_records"],
            1,
        )
        self.assertFalse(duplicate_comparison["full_row_multiset"]["equal"])
        self.assertTrue(name_comparison["tuple_set"]["equal"])
        self.assertTrue(name_comparison["tuple_multiset"]["equal"])
        self.assertFalse(name_comparison["full_row_multiset"]["equal"])

    def test_equal_counts_do_not_hide_tuple_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            left = self._ledger(root, "left.jsonl", [self._row("0000000000000001")])
            right = self._ledger(root, "right.jsonl", [self._row("0000000000000002")])
            evidence = {
                "counts": {"programs": 1, "attempted": 2, "added": 1, "excluded": 1},
                "containers": {},
            }
            comparison = compare_profiles(
                profile_signature_ledger(left),
                profile_signature_ledger(right),
                left_evidence=evidence,
                right_evidence=evidence,
            )

        self.assertTrue(comparison["counts"]["equal"])
        self.assertFalse(comparison["tuple_set"]["equal"])
        self.assertEqual(comparison["tuple_set"]["intersection_items"], 0)
        self.assertEqual(comparison["tuple_set"]["union_items"], 2)

    def test_all_run_metrics_and_samples_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ledgers = [
                self._ledger(
                    root,
                    f"run-{index}.jsonl",
                    [self._row(f"{value:016x}") for value in values],
                )
                for index, values in enumerate(((1, 2, 3), (2, 3, 4), (3, 4, 5)))
            ]
            report = compare_signature_ledgers(
                ledgers, labels=["a", "b", "c"], sample_limit=1
            )

        self.assertEqual(len(report["pairs"]), 3)
        all_set = report["all_runs"]["tuple_set"]
        self.assertEqual(all_set["intersection_items"], 1)
        self.assertEqual(all_set["union_items"], 5)
        self.assertAlmostEqual(all_set["jaccard"], 0.2)
        self.assertEqual(len(all_set["variation_sample"]), 1)
        self.assertEqual(all_set["samples_truncated"], 3)
        for pair in report["pairs"]:
            self.assertLessEqual(len(pair["tuple_set"]["left_only_sample"]), 1)
            self.assertLessEqual(len(pair["tuple_set"]["right_only_sample"]), 1)

    def test_result_evidence_adds_counts_and_both_container_layers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ledgers = [
                self._ledger(root, f"run-{index}.jsonl", [self._row("0" * 16)])
                for index in range(2)
            ]
            evidences = []
            for index in range(2):
                result = root / f"result-{index}"
                result.mkdir()
                profile = profile_signature_ledger(ledgers[index])
                (result / "result.json").write_text(
                    json.dumps(
                        {
                            "counts": {
                                "programs": 1,
                                "attempted": 2 + index,
                                "added": 1,
                                "excluded": 1 + index,
                            },
                            "artifacts": {
                                "fidb": {
                                    "sha256": str(index) * 64,
                                    "bytes": 100 + index,
                                },
                                "fidbf": {"sha256": "f" * 64, "bytes": 200},
                                "signatures": {
                                    "sha256": profile.file_sha256,
                                    "bytes": profile.file_bytes,
                                },
                            },
                            "signature_counts": {"records": profile.records},
                        }
                    ),
                    encoding="utf-8",
                )
                evidences.append(load_result_evidence(result))
            report = compare_signature_ledgers(ledgers, result_evidence=evidences)

        pair = report["pairs"][0]
        self.assertFalse(pair["counts"]["equal"])
        self.assertEqual(pair["counts"]["delta"]["attempted"], 1)
        self.assertFalse(pair["containers"]["fidb"]["equal"])
        self.assertTrue(pair["containers"]["fidbf"]["equal"])
        self.assertTrue(pair["tuple_multiset"]["equal"])

    def test_result_evidence_must_bind_the_supplied_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ledgers = [
                self._ledger(root, f"run-{index}.jsonl", [self._row(f"{index:016x}")])
                for index in range(2)
            ]
            evidence = []
            for index, ledger in enumerate(reversed(ledgers)):
                profile = profile_signature_ledger(ledger)
                result = root / f"swapped-{index}.json"
                result.write_text(
                    json.dumps(
                        {
                            "signatures_sha256": profile.file_sha256,
                            "signature_counts": {"records": profile.records},
                        }
                    ),
                    encoding="utf-8",
                )
                evidence.append(load_result_evidence(result))

            with self.assertRaisesRegex(ValueError, "signature SHA-256 mismatch"):
                compare_signature_ledgers(ledgers, result_evidence=evidence)

    def test_strict_ledger_validation_rejects_schema_and_value_drift(self) -> None:
        cases = {
            "missing-field": {
                key: value
                for key, value in self._row("0" * 16).items()
                if key != "name"
            },
            "extra-field": {**self._row("0" * 16), "address": "1000"},
            "uppercase-hash": self._row("A" * 16),
            "boolean-size": {**self._row("0" * 16), "code_unit_size": True},
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, row in cases.items():
                with self.subTest(name=name):
                    path = self._ledger(root, f"{name}.jsonl", [row])
                    with self.assertRaises(ValueError):
                        profile_signature_ledger(path)
            empty = root / "empty.jsonl"
            empty.write_text("", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "empty"):
                profile_signature_ledger(empty)

            target = self._ledger(root, "target.jsonl", [self._row("0" * 16)])
            symlink = root / "symlink.jsonl"
            symlink.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "symlink"):
                profile_signature_ledger(symlink)


if __name__ == "__main__":
    unittest.main()
