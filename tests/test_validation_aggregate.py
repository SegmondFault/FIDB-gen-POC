import json
from pathlib import Path
import tempfile
import unittest

from fidb_poc.validation_aggregate import (
    compile_validation_aggregate,
    write_validation_aggregate,
)


class ValidationAggregateTests(unittest.TestCase):
    def _report(self, root: Path, name: str, counts: tuple[int, int, int, int]) -> None:
        tp, fp, tn, fn = counts
        (root / f"{name}.json").write_text(
            json.dumps(
                {
                    "schema_version": "fidb-machine-validation-hash-report/v1",
                    "state": "measured-complete",
                    "validation_id": name,
                    "run_id": f"{name}-full",
                    "finished_at": f"2026-09-0{1 if name == 'one' else 2}T00:00:00Z",
                    "method_authority": {"sha256": "method-digest"},
                    "confusion_matrix": {
                        "unit": "signature-owner-assertion",
                        "true_positives": tp,
                        "false_positives": fp,
                        "true_negatives": tn,
                        "false_negatives": fn,
                    },
                }
            ),
            encoding="utf-8",
        )

    def test_aggregates_exact_reports_and_writes_reproducibly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._report(root, "one", (8, 2, 18, 2))
            self._report(root, "two", (9, 1, 19, 1))
            (root / "aggregate.toml").write_text(
                """schema_version = "fidb-machine-validation-aggregate/v1"
id = "two-cohorts"
expected_reports = 2
output = "out/confusion-matrix.json"
[[reports]]
id = "one"
path = "one.json"
[[reports]]
id = "two"
path = "two.json"
""",
                encoding="utf-8",
            )

            document = compile_validation_aggregate(root, "aggregate.toml")

            self.assertEqual(
                document["confusion_matrix"],
                {
                    "unit": "signature-owner-assertion",
                    "true_positives": 17,
                    "false_positives": 3,
                    "true_negatives": 37,
                    "false_negatives": 3,
                },
            )
            self.assertEqual(document["rates"]["precision"], 0.85)
            self.assertEqual(document["rates"]["recall"], 0.85)
            first = write_validation_aggregate(root, "aggregate.toml")
            first_bytes = (root / "out/confusion-matrix.json").read_bytes()
            second = write_validation_aggregate(root, "aggregate.toml")
            self.assertEqual(first["sha256"], second["sha256"])
            self.assertEqual(
                first_bytes, (root / "out/confusion-matrix.json").read_bytes()
            )

    def test_rejects_mixed_decision_units(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._report(root, "one", (1, 0, 1, 0))
            self._report(root, "two", (1, 0, 1, 0))
            path = root / "two.json"
            report = json.loads(path.read_text(encoding="utf-8"))
            report["confusion_matrix"]["unit"] = "different-unit"
            path.write_text(json.dumps(report), encoding="utf-8")
            (root / "aggregate.toml").write_text(
                """schema_version = "fidb-machine-validation-aggregate/v1"
id = "mixed"
expected_reports = 2
output = "out.json"
[[reports]]
id = "one"
path = "one.json"
[[reports]]
id = "two"
path = "two.json"
""",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(ValueError, "incompatible decision units"):
                compile_validation_aggregate(root, "aggregate.toml")


if __name__ == "__main__":
    unittest.main()
