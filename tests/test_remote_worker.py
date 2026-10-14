import base64
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from fidb_poc.cell_runner import CellRunResult
from fidb_poc.remote_worker import (
    RemoteCoordinatorClient,
    execute_remote_lease,
    main as remote_worker_main,
    parser,
)


class RemoteWorkerTests(unittest.TestCase):
    def test_parser_rejects_bsim_worker_pool(self):
        with self.assertRaises(SystemExit), mock.patch("sys.stderr", io.StringIO()):
            parser().parse_args(
                [
                    "run",
                    "--coordinator",
                    "https://worker.example",
                    "--worker-id",
                    "worker-1",
                    "--pool",
                    "bsim-local",
                ]
            )

    def test_worker_refuses_bsim_queue_authority_before_connecting(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        manifest = root / "bsim-materialized.json"
        manifest.write_text(
            json.dumps(
                {"schema_version": "fidb-bsim-c10-materialized-work-plan/v1"}
            ),
            encoding="utf-8",
        )
        queue = root / "queue.toml"
        queue.write_text(
            """schema_version = "fidb-queue/v1"
name = "wrong-workload"
[queue]
armed = true
max_workers = 1
batch_order = ["bsim"]
poll_seconds = 1
lease_seconds = 60
max_attempts = 2
[[batch]]
id = "bsim"
name = "wrong workload"
plan = "bsim-materialized.json"
""",
            encoding="utf-8",
        )
        errors = io.StringIO()
        with (
            mock.patch("sys.stderr", errors),
            mock.patch("fidb_poc.remote_worker.RemoteCoordinatorClient") as client,
        ):
            status = remote_worker_main(
                [
                    "run",
                    "--project-root",
                    str(root),
                    "--queue",
                    str(queue),
                    "--coordinator",
                    "https://worker.example",
                    "--worker-id",
                    "worker-1",
                    "--pool",
                    "library-local",
                    "--once",
                ]
            )

        self.assertEqual(status, 1)
        client.assert_not_called()
        self.assertIn("refuses BSim authority", errors.getvalue())

    def test_client_requires_https_except_explicit_loopback_test_mode(self):
        with self.assertRaisesRegex(ValueError, "HTTPS origin"):
            RemoteCoordinatorClient("http://worker.example", "worker-1", "token")
        with self.assertRaisesRegex(ValueError, "HTTPS origin"):
            RemoteCoordinatorClient("http://127.0.0.1:8766", "worker-1", "token")

        client = RemoteCoordinatorClient(
            "http://127.0.0.1:8766",
            "worker-1",
            "token",
            allow_http_loopback=True,
        )
        self.assertEqual(client.origin, "http://127.0.0.1:8766")

    def test_remote_execution_uploads_only_typed_sealed_materials(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        requests: list[tuple[str, dict[str, object]]] = []

        class FakeClient:
            worker_id = "remote-worker-1"

            @staticmethod
            def lease_fields(lease):
                return RemoteCoordinatorClient.lease_fields(lease)

            def request(self, operation, document):
                requests.append((operation, document))
                if operation == "complete":
                    return {"job": {"state": "complete"}}
                if operation == "upload":
                    content = base64.b64decode(document["content_base64"])
                    return {
                        "artifact": {
                            "path": document["relative_path"],
                            "sha256": document["artifact_sha256"],
                            "bytes": document["artifact_bytes"],
                            "next_offset": document["offset"] + len(content),
                            "complete": document["final"],
                        }
                    }
                return {"ok": True}

        lease = {
            "job_id": f"job-{'a' * 64}",
            "lease_token": "fenced-token",
            "lease_generation": 1,
            "cell": {"id": "cell", "kind": "native"},
            "factor_variants": [],
        }

        def fake_run_cell(_cell, _variants, _root, attempt, **_kwargs):
            artifacts = attempt / "artifacts"
            artifacts.mkdir()
            seal = artifacts / "cell-seal.json"
            fidb = artifacts / "result.fidb"
            fidbf = artifacts / "result.fidbf"
            seal.write_bytes(b"seal")
            fidb.write_bytes(b"fidb")
            fidbf.write_bytes(b"fidbf")
            return CellRunResult(
                cell_id="cell",
                kind="native",
                executor="native-local",
                manifest_path=seal,
                manifest_sha256=hashlib.sha256(seal.read_bytes()).hexdigest(),
                fidb_path=fidb,
                fidbf_path=fidbf,
                timing={"schema_version": "fidb-execution-timing/v1"},
            )

        with mock.patch("fidb_poc.remote_worker.run_cell", side_effect=fake_run_cell):
            completed = execute_remote_lease(
                FakeClient(), lease, root, lease_seconds=60
            )

        self.assertTrue(completed)
        self.assertEqual(
            [operation for operation, _ in requests],
            [
                "upload",
                "upload",
                "upload",
                "complete",
            ],
        )
        uploads = [
            document for operation, document in requests if operation == "upload"
        ]
        self.assertEqual(
            {document["relative_path"] for document in uploads},
            {
                "artifacts/cell-seal.json",
                "artifacts/result.fidb",
                "artifacts/result.fidbf",
            },
        )
        self.assertTrue(all("command" not in document for _, document in requests))


if __name__ == "__main__":
    unittest.main()
