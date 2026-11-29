from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from fidb_poc import relic_client_cli


class RelicClientCliTests(unittest.TestCase):
    def test_wrapper_passes_client_command_and_checkout_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = root / "relic-client.toml"
            config.write_text("[server]\nurl='https://relic.example'\n")
            with (
                mock.patch.object(
                    relic_client_cli.shutil,
                    "which",
                    return_value="/usr/local/bin/relic-client",
                ),
                mock.patch.object(
                    relic_client_cli.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0),
                ) as run,
            ):
                result = relic_client_cli.main(
                    ["--project-root", str(root), "status", "--state", "admitted"]
                )
            self.assertEqual(result, 0)
            run.assert_called_once_with(
                [
                    "/usr/local/bin/relic-client",
                    "--config",
                    str(config),
                    "status",
                    "--state",
                    "admitted",
                ],
                cwd=root,
                check=False,
            )

    def test_wrapper_refuses_missing_config(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = relic_client_cli.main(["--project-root", temporary, "status"])
        self.assertEqual(result, 2)


if __name__ == "__main__":
    unittest.main()
