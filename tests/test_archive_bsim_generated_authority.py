from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from scripts.archive_bsim_generated_authority import archive


class GeneratedAuthorityArchiveTests(unittest.TestCase):
    def test_preserves_bytes_and_removes_only_canonical_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            plan = root / "bsim/plan.toml"
            manifest = root / "var/fidb-bsim/v31/manifest.json"
            plan.parent.mkdir(parents=True)
            manifest.parent.mkdir(parents=True)
            plan.write_bytes(b"plan\n")
            manifest.write_bytes(b"manifest\n")

            result = archive(
                project_root=root,
                archive_root=root / "var/fidb-bsim/v31/recovery/authorities",
                authorities=[plan, manifest],
                reason="Generated authority was superseded before execution.",
                execute=True,
            )

            archive_root = (
                root / "var/fidb-bsim/v31/recovery/authorities" / result["authority_id"]
            )
            self.assertFalse(plan.exists())
            self.assertFalse(manifest.exists())
            self.assertEqual(
                b"plan\n", (archive_root / "files/bsim/plan.toml").read_bytes()
            )
            self.assertEqual(
                b"manifest\n",
                (archive_root / "files/var/fidb-bsim/v31/manifest.json").read_bytes(),
            )
            self.assertTrue((archive_root / "receipt.json").is_file())


if __name__ == "__main__":
    unittest.main()
