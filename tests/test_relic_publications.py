import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from fidb_poc.relic_publications import (
    RelicPublicationError,
    initialise_database,
    list_publications,
    record_publication,
)


SHA256 = "ab" * 32


class RelicPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.database = Path(self.temporary.name) / "relic-publications.sqlite3"

    def tearDown(self):
        self.temporary.cleanup()

    def test_database_exposes_derived_posted_category(self):
        initialise_database(self.database)
        self.assertEqual(os.stat(self.database).st_mode & 0o777, 0o600)
        attempt = record_publication(
            self.database,
            object_type="fidbf",
            object_sha256=SHA256,
            server_url="https://relic.example/",
            state="staged",
            submission_id="submission-1",
            checked_at="2026-11-26T12:00:00Z",
        )
        staged = list_publications(self.database)[0]
        self.assertEqual(staged["posted"], 0)
        self.assertEqual(staged["active"], 0)

        record_publication(
            self.database,
            object_type="fidbf",
            object_sha256=SHA256,
            server_url="https://relic.example",
            state="admitted",
            local_publication_id=attempt,
            remote_object_id="fidbf-1",
            integrity_id=42,
            checked_at="2026-11-26T12:01:00Z",
        )
        admitted = list_publications(self.database)[0]
        self.assertEqual(admitted["posted"], 1)
        self.assertEqual(admitted["active"], 1)
        self.assertEqual(admitted["submission_id"], "submission-1")
        self.assertEqual(admitted["remote_object_id"], "fidbf-1")
        self.assertEqual(admitted["integrity_id"], 42)

    def test_same_content_can_have_multiple_attempts(self):
        first = record_publication(
            self.database,
            object_type="bsim",
            object_sha256=SHA256,
            server_url="https://relic.example",
            state="admitted",
            submission_id="submission-1",
        )
        second = record_publication(
            self.database,
            object_type="bsim",
            object_sha256=SHA256,
            server_url="https://relic.example",
            state="admitted",
            submission_id="submission-2",
        )
        self.assertNotEqual(first, second)
        self.assertEqual(len(list_publications(self.database)), 2)

    def test_attempt_identity_cannot_be_reassigned(self):
        attempt = record_publication(
            self.database,
            object_type="fidbf",
            object_sha256=SHA256,
            server_url="https://relic.example",
            state="staged",
        )
        with self.assertRaisesRegex(RelicPublicationError, "cannot change"):
            record_publication(
                self.database,
                object_type="bsim",
                object_sha256=SHA256,
                server_url="https://relic.example",
                state="admitted",
                local_publication_id=attempt,
            )

    def test_invalid_hash_is_rejected(self):
        with self.assertRaisesRegex(RelicPublicationError, "SHA-256"):
            record_publication(
                self.database,
                object_type="fidbf",
                object_sha256="not-a-hash",
                server_url="https://relic.example",
                state="staged",
            )

    def test_rejected_attempt_requires_a_new_attempt_for_retry(self):
        attempt = record_publication(
            self.database,
            object_type="fidbf",
            object_sha256=SHA256,
            server_url="https://relic.example",
            state="rejected",
        )
        with self.assertRaisesRegex(RelicPublicationError, "start a new attempt"):
            record_publication(
                self.database,
                object_type="fidbf",
                object_sha256=SHA256,
                server_url="https://relic.example",
                state="admitted",
                local_publication_id=attempt,
            )

    def test_cli_initialises_and_lists_database(self):
        init = subprocess.run(
            [
                sys.executable,
                "-m",
                "fidb_poc.relic_publications",
                "--database",
                str(self.database),
                "init",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(init.returncode, 0, init.stderr)
        self.assertEqual(json.loads(init.stdout)["schema_version"], 1)

        status = subprocess.run(
            [
                sys.executable,
                "-m",
                "fidb_poc.relic_publications",
                "--database",
                str(self.database),
                "status",
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertEqual(json.loads(status.stdout), [])
        with sqlite3.connect(self.database) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 1)
