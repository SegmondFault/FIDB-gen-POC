from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class BSimCliPackagingTests(unittest.TestCase):
    def test_installed_entrypoint_help_does_not_require_scripts_namespace(
        self,
    ) -> None:
        entrypoint = Path(sys.executable).with_name("fidb-poc")
        self.assertTrue(entrypoint.is_file(), "fidb-poc console entrypoint is absent")
        environment = os.environ.copy()
        environment.pop("PYTHONPATH", None)
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(
                [str(entrypoint), "bsim-queue", "--help"],
                cwd=temporary,
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Coordinate fresh sealed-object BSim capture", result.stdout)
        self.assertNotIn("ModuleNotFoundError", result.stderr)


if __name__ == "__main__":
    unittest.main()
