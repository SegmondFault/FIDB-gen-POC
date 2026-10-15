from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from fidb_poc import cli, queue_authority
from fidb_poc.plan_request import queue_identity_digest
from fidb_poc.queue_authority import refresh_queue_plan_pins


class QueueAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "plans").mkdir()
        self.plan = self.root / "plans/chunk.toml"
        self.plan.write_text('schema_version = "fidb-plan/v1"\n', encoding="utf-8")
        self.identity = [
            {
                "position": 1,
                "base_cell": "cell-a",
                "factor_variants": [],
                "state": "planned",
                "blockers": [],
            },
            {
                "position": 2,
                "base_cell": "cell-b",
                "factor_variants": [],
                "state": "blocked",
                "blockers": ["reviewed fixture blocker"],
            },
        ]
        self.queue_digest = queue_identity_digest(self.identity)
        self.resolved = {
            "schema_version": "fidb-resolved-plan/v1",
            "matrices": [{"id": "matrix-a"}],
            "cells": [
                {"id": "cell-a", "matrix": "matrix-a"},
                {"id": "cell-b", "matrix": "matrix-a"},
            ],
            "queue_preview": self.identity,
        }

    def _queue_text(
        self,
        *,
        pin: str | None = "0" * 64,
        digest: str | None = None,
        executions: int = 2,
        plan: str = "plans/chunk.toml",
        batch_extra: str = "",
        queue_extra: str = "",
        armed: bool = False,
    ) -> str:
        pin_line = "" if pin is None else f'plan_sha256 = "{pin}"\n'
        digest_line = "" if digest is None else f'queue_digest = "{digest}"\n'
        return "".join(
            (
                'schema_version = "fidb-queue/v1"\n',
                'name = "reviewed-queue"\n\n',
                "[queue]\n",
                'batch_order = ["batch-a"]\n',
                f"armed = {str(armed).lower()}\n",
                "max_workers = 1\n",
                queue_extra,
                "poll_seconds = 1\n",
                "lease_seconds = 60\n",
                "max_attempts = 1\n\n",
                "[[batch]]\n",
                'id = "batch-a"\n',
                'name = "Reviewed batch"\n',
                f'plan = "{plan}"\n',
                pin_line,
                digest_line,
                f"executions = {executions}\n",
                batch_extra,
            )
        )

    def _write_queue(self, relative: str, text: str | None = None) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            self._queue_text(digest=self.queue_digest) if text is None else text,
            encoding="utf-8",
        )
        return path

    def _resolver(self, *_args: object, **_kwargs: object) -> dict[str, object]:
        return self.resolved

    def _refresh(self, paths: list[Path], *, write: bool = False) -> dict[str, object]:
        with patch.object(
            queue_authority, "load_toolchain_pack_catalog", return_value={}
        ):
            return refresh_queue_plan_pins(
                self.root, paths, write=write, _resolver=self._resolver
            )

    def test_refresh_is_read_only_first_byte_narrow_and_idempotent(self) -> None:
        queue = self._write_queue("plans/reviewed-queue.toml")
        queue.chmod(0o640)
        original = queue.read_bytes()
        actual = hashlib.sha256(self.plan.read_bytes()).hexdigest()

        checked = self._refresh([Path("plans/reviewed-queue.toml")])
        self.assertEqual(checked["state"], "stale")
        self.assertEqual(checked["summary"]["changed_pins"], 1)
        self.assertEqual(queue.read_bytes(), original)

        written = self._refresh([queue], write=True)
        self.assertEqual(written["state"], "written-current")
        expected = original.replace(("0" * 64).encode(), actual.encode())
        self.assertEqual(queue.read_bytes(), expected)
        self.assertEqual(queue.stat().st_mode & 0o777, 0o640)

        inode = queue.stat().st_ino
        current = self._refresh([queue], write=True)
        self.assertEqual(current["state"], "current")
        self.assertEqual(current["summary"]["written"], 0)
        self.assertEqual(queue.stat().st_ino, inode)

    def test_unpinned_batches_are_validated_without_adding_a_pin(self) -> None:
        queue = self._write_queue(
            "plans/unpinned.toml",
            self._queue_text(pin=None, digest=self.queue_digest),
        )
        original = queue.read_bytes()

        result = self._refresh([queue], write=True)

        self.assertEqual(result["state"], "current")
        self.assertEqual(result["summary"]["pinned_batches"], 0)
        self.assertEqual(queue.read_bytes(), original)
        self.assertNotIn(b"plan_sha256", queue.read_bytes())

    def test_complete_set_is_validated_before_any_queue_is_replaced(self) -> None:
        first = self._write_queue("plans/first.toml")
        second = self._write_queue(
            "plans/second.toml",
            self._queue_text(digest="f" * 64),
        )
        original = first.read_bytes()

        with self.assertRaisesRegex(ValueError, "queue_digest mismatch"):
            self._refresh([first, second], write=True)

        self.assertEqual(first.read_bytes(), original)

        second.write_text(
            self._queue_text(digest=self.queue_digest, executions=3),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "resolved 2 queue rows; expected 3"):
            self._refresh([first, second], write=True)
        self.assertEqual(first.read_bytes(), original)

    def test_rejects_generated_duplicate_unsafe_and_malformed_inputs(self) -> None:
        queue = self._write_queue("plans/reviewed.toml")
        with self.assertRaisesRegex(ValueError, "paths must be unique"):
            self._refresh([queue, Path("plans/reviewed.toml")])

        generated = self._write_queue("plans/auto-materialized/candidate/queue.toml")
        with self.assertRaisesRegex(ValueError, "auto-generated owner queues"):
            self._refresh([generated])

        outside_root = (
            Path(self.temporary.name).parent
            / f"{Path(self.temporary.name).name}-outside-queue.toml"
        )
        outside_root.write_text(self._queue_text(digest=self.queue_digest))
        self.addCleanup(outside_root.unlink, missing_ok=True)
        with self.assertRaisesRegex(ValueError, "stay inside the project"):
            self._refresh([outside_root])

        queue.write_text(
            self._queue_text(
                digest=self.queue_digest,
                batch_extra='unknown_field = "no"\n',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "unsupported fields"):
            self._refresh([queue])

        queue.write_text(
            self._queue_text(digest=self.queue_digest, armed=True),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "refuses an armed queue"):
            self._refresh([queue])

        queue.write_text(
            self._queue_text(
                digest=self.queue_digest,
                queue_extra='performance_profile = "auto"\n',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "host-dependent automatic"):
            self._refresh([queue])

        queue.write_text(
            self._queue_text(digest=self.queue_digest, plan="plans/./chunk.toml"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "non-canonical plan path"):
            self._refresh([queue])

    def test_cli_check_is_read_only_and_dispatch_bypasses_queue_runtime(self) -> None:
        queue = self._write_queue("plans/reviewed.toml")
        original = queue.read_bytes()
        arguments = [
            "--project-root",
            str(self.root),
            "--queue",
            "plans/reviewed.toml",
            "--check",
        ]
        with (
            patch.object(
                queue_authority, "load_toolchain_pack_catalog", return_value={}
            ),
            patch.object(queue_authority, "resolve_plan", side_effect=self._resolver),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(queue_authority.main(arguments), 1)
        self.assertEqual(queue.read_bytes(), original)

        with patch("fidb_poc.queue_authority.main", return_value=17) as refresh_main:
            self.assertEqual(cli.main(["queue", "refresh-plan-pins", "--check"]), 17)
        refresh_main.assert_called_once_with(["--check"])


if __name__ == "__main__":
    unittest.main()
