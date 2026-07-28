from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from lifecycle_config import compare_and_swap_provider, read_provider


class ProviderConfigCasTests(unittest.TestCase):
    def _write(self, path: Path, provider: str, *, extra: str = "kept") -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            yaml.safe_dump({"memory": {"provider": provider, "extra": extra}}, sort_keys=False),
            encoding="utf-8",
        )
        path.chmod(0o600)

    def test_cas_rejects_symlink_in_parent_ancestor_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            external = root / "external"
            (external / "child").mkdir(parents=True)
            linked = root / "linked"
            linked.symlink_to(external, target_is_directory=True)
            path = linked / "child" / "config.yaml"
            with self.assertRaises(RuntimeError):
                compare_and_swap_provider(
                    path,
                    expected="",
                    replacement="bytemem",
                )
            self.assertFalse((external / "child" / "config.yaml").exists())

    def test_abrupt_exchange_is_recovered_exactly_on_next_read(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "holographic", extra="secret-sentinel")
            path.chmod(0o644)
            original = path.read_bytes()
            script = "\n".join((
                "import os, lifecycle_config as lc",
                "real = lc._rename_exchange",
                "def crash(left, right):",
                "    real(left, right)",
                "    os._exit(77)",
                "lc._rename_exchange = crash",
                f"lc.compare_and_swap_provider({str(path)!r}, expected='holographic', replacement='bytemem')",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script],
                cwd=project,
                env={**os.environ, "PYTHONPATH": str(project)},
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 77)
            recovery_artifacts = list(path.parent.glob(".config.yaml.bytemem-*"))
            self.assertTrue(recovery_artifacts)
            self.assertTrue(all(stat.S_IMODE(item.stat().st_mode) == 0o600 for item in recovery_artifacts))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(read_provider(path), "holographic")
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            self.assertEqual(list(path.parent.glob(".config.yaml.bytemem-*")), [])

    def test_abrupt_missing_config_creation_recovers_exact_absence(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            script = "\n".join((
                "import os, lifecycle_config as lc",
                "real = os.link",
                "def crash(source, destination, **kwargs):",
                "    real(source, destination, **kwargs)",
                "    os._exit(76)",
                "lc.os.link = crash",
                f"lc.compare_and_swap_provider({str(path)!r}, expected='', replacement='bytemem')",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script],
                cwd=project,
                env={**os.environ, "PYTHONPATH": str(project)},
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 76)
            self.assertEqual(read_provider(path), "")
            self.assertFalse(path.exists())
            self.assertEqual(list(path.parent.glob(".config.yaml.bytemem-*")), [])

    def test_atomic_replacement_race_is_not_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "bytemem")

            def concurrent_replace() -> None:
                replacement = path.with_name("concurrent.yaml")
                self._write(replacement, "holographic", extra="concurrent")
                os.replace(replacement, path)

            changed = compare_and_swap_provider(
                path,
                expected="bytemem",
                replacement="honcho",
                mode=0o600,
                before_write=concurrent_replace,
            )
            self.assertFalse(changed)
            data = yaml.safe_load(path.read_text())
            self.assertEqual(data["memory"]["provider"], "holographic")
            self.assertEqual(data["memory"]["extra"], "concurrent")

    def test_full_config_exchange_temp_is_private_even_when_config_is_public(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "holographic", extra="RAW_CONFIG_SENTINEL")
            path.chmod(0o644)
            observed_modes: list[int] = []

            def inspect_temp() -> None:
                temps = list(path.parent.glob(".config.yaml.bytemem-*.tmp"))
                self.assertEqual(len(temps), 1)
                self.assertIn(b"RAW_CONFIG_SENTINEL", temps[0].read_bytes())
                observed_modes.append(stat.S_IMODE(temps[0].stat().st_mode))

            self.assertTrue(
                compare_and_swap_provider(
                    path,
                    expected="holographic",
                    replacement="bytemem",
                    mode=0o644,
                    before_write=inspect_temp,
                )
            )
            self.assertEqual(observed_modes, [0o600])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)

    def test_successful_cas_preserves_unrelated_config_and_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "bytemem", extra="preserved")
            self.assertTrue(
                compare_and_swap_provider(
                    path,
                    expected="bytemem",
                    replacement="",
                    mode=0o600,
                )
            )
            data = yaml.safe_load(path.read_text())
            self.assertNotIn("provider", data["memory"])
            self.assertEqual(data["memory"]["extra"], "preserved")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_missing_config_creation_race_reports_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"

            def concurrent_create() -> None:
                self._write(path, "third-party", extra="concurrent")

            changed = compare_and_swap_provider(
                path,
                expected="",
                replacement="bytemem",
                mode=0o600,
                before_write=concurrent_create,
            )
            self.assertFalse(changed)
            data = yaml.safe_load(path.read_text())
            self.assertEqual(data["memory"]["provider"], "third-party")
            self.assertEqual(data["memory"]["extra"], "concurrent")

    def test_write_error_preserves_complete_existing_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "bytemem", extra="preserved")
            original = path.read_bytes()
            with patch("lifecycle_config._write_all", side_effect=OSError("injected short write")):
                with self.assertRaises(OSError):
                    compare_and_swap_provider(
                        path,
                        expected="bytemem",
                        replacement="honcho",
                        mode=0o600,
                    )
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(path.parent.glob(".config.yaml.bytemem-*")), [])

    def test_pre_exchange_exception_restores_exact_content_and_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "holographic", extra="pre-exchange")
            path.chmod(0o664)
            original = path.read_bytes()

            def fail_before_exchange() -> None:
                raise OSError("injected pre-exchange failure")

            with self.assertRaises(OSError):
                compare_and_swap_provider(
                    path,
                    expected="holographic",
                    replacement="bytemem",
                    mode=0o664,
                    before_write=fail_before_exchange,
                )
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o664)
            self.assertEqual(list(path.parent.glob(".config.yaml.bytemem-*")), [])

    def test_post_exchange_exception_rolls_back_exact_content_and_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "holographic", extra="post-exchange")
            path.chmod(0o664)
            original = path.read_bytes()
            real_fsync_directory = __import__("lifecycle_config")._fsync_directory
            calls = 0

            def fail_after_exchange(directory: Path) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("injected post-exchange directory sync failure")
                real_fsync_directory(directory)

            with patch("lifecycle_config._fsync_directory", side_effect=fail_after_exchange):
                with self.assertRaises(OSError):
                    compare_and_swap_provider(
                        path,
                        expected="holographic",
                        replacement="bytemem",
                        mode=0o664,
                    )
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o664)
            self.assertEqual(list(path.parent.glob(".config.yaml.bytemem-*")), [])

    def test_missing_config_exceptions_restore_exact_absence(self) -> None:
        for phase in ("pre-link", "post-link"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "config.yaml"
                if phase == "pre-link":
                    def fail_before_link() -> None:
                        raise OSError("injected pre-link failure")

                    with self.assertRaises(OSError):
                        compare_and_swap_provider(
                            path,
                            expected="",
                            replacement="bytemem",
                            before_write=fail_before_link,
                        )
                else:
                    real_fsync_directory = __import__("lifecycle_config")._fsync_directory
                    calls = 0

                    def fail_after_link(directory: Path) -> None:
                        nonlocal calls
                        calls += 1
                        if calls == 2:
                            raise OSError("injected post-link directory sync failure")
                        real_fsync_directory(directory)

                    with patch("lifecycle_config._fsync_directory", side_effect=fail_after_link):
                        with self.assertRaises(OSError):
                            compare_and_swap_provider(
                                path,
                                expected="",
                                replacement="bytemem",
                            )
                self.assertFalse(path.exists())
                self.assertEqual(list(path.parent.glob(".config.yaml.bytemem-*")), [])

    def test_recovery_rejects_nonprivate_cas_journal(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.yaml"
            self._write(path, "holographic")
            script = "\n".join((
                "import os, lifecycle_config as lc",
                "real = lc._rename_exchange",
                "def crash(left, right):",
                "    real(left, right)",
                "    os._exit(77)",
                "lc._rename_exchange = crash",
                f"lc.compare_and_swap_provider({str(path)!r}, expected='holographic', replacement='bytemem')",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script], cwd=project,
                env={**os.environ, "PYTHONPATH": str(project)},
                check=False, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(completed.returncode, 77)
            journal = path.with_name(".config.yaml.bytemem-cas.json")
            journal.chmod(0o666)
            with self.assertRaisesRegex(RuntimeError, "unsafe mode"):
                read_provider(path)
            self.assertTrue(journal.is_file())

    def test_read_provider_rejects_config_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.yaml"
            self._write(target, "third-party")
            link = root / "config.yaml"
            link.symlink_to(target)
            with self.assertRaises(RuntimeError):
                read_provider(link)


if __name__ == "__main__":
    unittest.main()
