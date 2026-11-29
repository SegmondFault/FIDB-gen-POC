from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts.archive_empty_bsim_qualification import (
    EmptyQualificationArchiveError,
    archive,
)


class EmptyQualificationArchiveTests(unittest.TestCase):
    def test_archives_only_exact_init_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ledger = root / "var/fidb-bsim/v31/qualification.sqlite3"
            ledger.parent.mkdir(parents=True)
            ledger.write_bytes(b"immutable ledger bytes")
            status = {
                "campaign": {
                    "state": "disarmed",
                    "expected_chunks": 2,
                    "expected_jobs": 222,
                    "expected_libraries": 1,
                    "preflight_receipt_sha256": None,
                    "armed_at": None,
                    "blocked_at": None,
                    "completed_at": None,
                },
                "chunks": {"planned": 2},
                "jobs": {"planned": 222},
                "qualifications": [
                    {
                        "state": "pending",
                        "receipt_sha256": None,
                        "qualified_at": None,
                    }
                ],
                "running_chunks": [],
                "vectors": {"mappings": 0, "occurrences": 0},
                "events": 1,
            }
            with patch(
                "scripts.archive_empty_bsim_qualification.ledger_status",
                return_value=status,
            ):
                result = archive(
                    project_root=root,
                    ledger=ledger,
                    archive_root=root / "var/fidb-bsim/v31/recovery/empty-ledgers",
                    reason="Qualification scope was narrowed before execution.",
                    execute=True,
                )

            archived = root / result["archive_path"]
            self.assertFalse(ledger.exists())
            self.assertEqual(b"immutable ledger bytes", archived.read_bytes())
            self.assertTrue(archived.with_suffix(".json").is_file())

    def test_rejects_any_completed_job(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            ledger = root / "var/fidb-bsim/v31/qualification.sqlite3"
            ledger.parent.mkdir(parents=True)
            ledger.write_bytes(b"ledger")
            status = {
                "campaign": {
                    "state": "disarmed",
                    "expected_chunks": 2,
                    "expected_jobs": 222,
                    "expected_libraries": 1,
                    "preflight_receipt_sha256": None,
                    "armed_at": None,
                    "blocked_at": None,
                    "completed_at": None,
                },
                "chunks": {"planned": 2},
                "jobs": {"planned": 221, "complete": 1},
                "qualifications": [
                    {
                        "state": "pending",
                        "receipt_sha256": None,
                        "qualified_at": None,
                    }
                ],
                "running_chunks": [],
                "vectors": {"mappings": 0, "occurrences": 0},
                "events": 1,
            }
            with (
                patch(
                    "scripts.archive_empty_bsim_qualification.ledger_status",
                    return_value=status,
                ),
                self.assertRaises(EmptyQualificationArchiveError),
            ):
                archive(
                    project_root=root,
                    ledger=ledger,
                    archive_root=root / "var/fidb-bsim/v31/recovery/empty-ledgers",
                    reason="Qualification scope was narrowed before execution.",
                    execute=True,
                )
            self.assertTrue(ledger.is_file())


if __name__ == "__main__":
    unittest.main()
