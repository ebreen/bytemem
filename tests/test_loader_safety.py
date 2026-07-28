from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from install import install
from plugins.memory import _load_provider_from_dir


class ByteMemLoaderSafetyTests(unittest.TestCase):
    def test_actual_hermes_loader_has_no_network_or_process_import_side_effects(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ".hermes"
            (home / "memories").mkdir(parents=True)
            (home / "memories" / "MEMORY.md").write_text("local fact\n", encoding="utf-8")
            (home / "memories" / "USER.md").write_text("local preference\n", encoding="utf-8")
            install(home, project_root=project, activate=False)
            plugin_dir = home / "plugins" / "bytemem"
            previous = os.environ.get("FAKE_GATEWAY_SECRET")
            os.environ["FAKE_GATEWAY_SECRET"] = "DO_NOT_TOUCH_SENTINEL"
            try:
                with (
                    patch("socket.socket", side_effect=AssertionError("network attempted")),
                    patch("urllib.request.urlopen", side_effect=AssertionError("network attempted")),
                    patch("subprocess.Popen", side_effect=AssertionError("process attempted")),
                    patch("subprocess.run", side_effect=AssertionError("process attempted")),
                    patch("os.system", side_effect=AssertionError("shell attempted")),
                ):
                    provider = _load_provider_from_dir(plugin_dir)
            finally:
                if previous is None:
                    os.environ.pop("FAKE_GATEWAY_SECRET", None)
                else:
                    os.environ["FAKE_GATEWAY_SECRET"] = previous
            self.assertIsNotNone(provider)
            self.assertEqual(provider.name, "bytemem")


if __name__ == "__main__":
    unittest.main()
