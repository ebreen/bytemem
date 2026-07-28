from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import install as install_module
from install import install, record_scheduled_job
from lifecycle_config import compare_and_swap_provider as real_provider_cas
from uninstall import uninstall


class ByteMemInstallTests(unittest.TestCase):
    def _home(self, tmp: str) -> Path:
        home = Path(tmp) / ".hermes"
        (home / "memories").mkdir(parents=True)
        (home / "memories" / "MEMORY.md").write_text("AtlasService runs locally\n", encoding="utf-8")
        (home / "memories" / "USER.md").write_text("User values privacy\n", encoding="utf-8")
        config = home / "config.yaml"
        config.write_text("memory:\n  memory_enabled: true\n", encoding="utf-8")
        config.chmod(0o600)
        return home

    def test_reversible_install_uses_immutable_copy_and_preserves_data(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            result = install(
                home,
                project_root=project,
                activate=False,
                scope_platform="discord",
                scope_user_id="owner-1",
                scope_chat_id="chat-1",
            )
            plugin = home / "plugins" / "bytemem"
            cli = home.parent / ".local" / "bin" / "bytemem"
            self.assertTrue(plugin.is_dir())
            self.assertFalse(plugin.is_symlink())
            self.assertTrue(cli.is_file())
            self.assertFalse(cli.is_symlink())
            self.assertEqual(stat.S_IMODE((plugin / "__init__.py").stat().st_mode), 0o600)
            self.assertEqual(result["imported"]["added"], 2)

            first = uninstall(home, deactivate=False, purge=False)
            second = uninstall(home, deactivate=False, purge=False)
            self.assertFalse(plugin.exists())
            self.assertFalse(cli.exists())
            self.assertTrue((home / "bytemem" / "memory.db").exists())
            self.assertTrue(first["removed_plugin"])
            self.assertFalse(second["removed_plugin"])

            install(home, project_root=project, activate=False)
            purged = uninstall(home, deactivate=False, purge=True)
            self.assertTrue(purged["purged"])
            self.assertFalse((home / "bytemem").exists())

    def test_failures_at_each_pre_activation_stage_leave_no_private_state(self) -> None:
        project = Path(__file__).resolve().parents[1]
        stages = (
            "install.ByteMemStore.initialize",
            "install.save_config",
            "install.authorize_scope",
            "install.shutil.copyfile",
            "install.import_builtins",
            "install.shutil.copytree",
            "install._write_cli_wrapper",
            "install._write_private_json",
        )
        for target in stages:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as tmp:
                home = self._home(tmp)
                with patch(target, side_effect=RuntimeError(f"injected {target}")):
                    with self.assertRaises(RuntimeError):
                        install(
                            home,
                            project_root=project,
                            activate=False,
                            scope_platform="discord",
                            scope_user_id="owner-1",
                            scope_chat_id="chat-1",
                        )
                self.assertFalse((home / "bytemem").exists())
                self.assertFalse((home / "plugins" / "bytemem").exists())
                self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())
                self.assertEqual(list(home.glob(".bytemem-data-*")), [])
                plugins = home / "plugins"
                if plugins.exists():
                    self.assertEqual(list(plugins.glob(".bytemem-stage-*")), [])

    def test_install_rejects_symlink_in_home_ancestor_chain(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            external = base / "external"
            external.mkdir()
            linked = base / "linked"
            linked.symlink_to(external, target_is_directory=True)
            home = linked / ".hermes"
            with self.assertRaises(RuntimeError):
                install(home, project_root=project, activate=False)
            self.assertFalse((external / ".hermes").exists())

    def test_install_rejects_symlinked_plugin_and_cli_parents(self) -> None:
        project = Path(__file__).resolve().parents[1]
        for parent_name in ("plugins", ".local"):
            with self.subTest(parent=parent_name), tempfile.TemporaryDirectory() as tmp:
                home = self._home(tmp)
                external = Path(tmp) / f"external-{parent_name.lstrip('.')}"
                external.mkdir()
                if parent_name == "plugins":
                    (home / "plugins").symlink_to(external, target_is_directory=True)
                else:
                    (home.parent / ".local").symlink_to(external, target_is_directory=True)
                with self.assertRaises(RuntimeError):
                    install(home, project_root=project, activate=False)
                self.assertFalse((external / "bytemem").exists())
                self.assertFalse((external / "bin" / "bytemem").exists())
                self.assertFalse((home / "bytemem").exists())

    def test_install_rejects_symlinked_config_even_without_activation(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            external = Path(tmp) / "external-config.yaml"
            external.write_text("memory:\n  provider: third-party\n")
            (home / "config.yaml").unlink()
            (home / "config.yaml").symlink_to(external)
            with self.assertRaises(RuntimeError):
                install(home, project_root=project, activate=False)
            self.assertFalse((home / "bytemem").exists())
            self.assertEqual(external.read_text(), "memory:\n  provider: third-party\n")

    def test_install_does_not_duplicate_full_hermes_config(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            sentinel = "RAW_IDENTITY_AND_SECRET_SENTINEL"
            config_path = home / "config.yaml"
            config_path.write_text(
                "memory:\n  provider: holographic\nidentity_marker: " + sentinel + "\n"
            )
            config_path.chmod(0o600)
            install(home, project_root=project, activate=False)
            managed = b"".join(
                path.read_bytes()
                for path in (home / "bytemem").rglob("*")
                if path.is_file()
            )
            self.assertNotIn(sentinel.encode(), managed)
            self.assertEqual(list((home / "bytemem").glob("backups/config-before-install-*")), [])

    def test_pre_activation_failure_cleans_up_even_if_config_becomes_unreadable(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            real_write = install_module._write_private_json

            def fail_manifest(path: Path, payload: dict[str, object]) -> None:
                if path.name == "install.json":
                    raise RuntimeError("manifest write failed")
                real_write(path, payload)

            with (
                patch("install.read_provider", side_effect=["", RuntimeError("concurrent malformed config")]),
                patch("install._write_private_json", side_effect=fail_manifest),
            ):
                with self.assertRaisesRegex(RuntimeError, "manifest write failed"):
                    install(home, project_root=project, activate=False)
            self.assertFalse((home / "bytemem").exists())
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())
            self.assertEqual(list(home.glob(".bytemem-data-*")), [])
            self.assertEqual(list((home / "plugins").glob(".bytemem-stage-*")), [])

    def test_activation_requires_existing_config_and_preserves_absence(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            (home / "config.yaml").unlink()
            with self.assertRaisesRegex(RuntimeError, "existing Hermes config"):
                install(
                    home,
                    project_root=project,
                    activate=True,
                    scope_platform="discord",
                    scope_user_id="owner",
                    scope_chat_id="dm",
                )
            self.assertFalse((home / "config.yaml").exists())
            self.assertFalse((home / "bytemem").exists())
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())

    def test_abrupt_child_exit_is_recovered_without_orphans(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            script = "\n".join((
                "import os, install",
                "install.compare_and_swap_provider = lambda *args, **kwargs: os._exit(73)",
                f"install.install({str(home)!r}, project_root={str(project)!r}, activate=True, "
                "scope_platform='discord', scope_user_id='owner', scope_chat_id='dm')",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script],
                cwd=project,
                env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 73)
            self.assertTrue((home / ".bytemem-install-transaction.json").is_file())
            result = uninstall(home)
            self.assertTrue(result["recovered_interrupted_install"])
            self.assertFalse((home / ".bytemem-install-transaction.json").exists())
            self.assertFalse((home / "bytemem").exists())
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())

    def test_abrupt_config_exchange_inside_install_recovers_exact_config_and_runtime(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            config_path = home / "config.yaml"
            original = config_path.read_bytes()
            script = "\n".join((
                "import os, lifecycle_config, install",
                "real = lifecycle_config._rename_exchange",
                "def crash(left, right):",
                "    real(left, right)",
                "    os._exit(78)",
                "lifecycle_config._rename_exchange = crash",
                f"install.install({str(home)!r}, project_root={str(project)!r}, activate=True, "
                "scope_platform='discord', scope_user_id='owner', scope_chat_id='dm')",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script],
                cwd=project,
                env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 78)
            result = uninstall(home)
            self.assertTrue(result["recovered_interrupted_install"])
            self.assertEqual(config_path.read_bytes(), original)
            self.assertEqual(list(home.glob(".config.yaml.bytemem-*")), [])
            self.assertFalse((home / "bytemem").exists())
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())

    def test_uninstall_recovers_an_interrupted_first_install(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            with patch("install.compare_and_swap_provider", side_effect=SystemExit("interrupted")):
                with self.assertRaises(SystemExit):
                    install(
                        home,
                        project_root=project,
                        activate=True,
                        scope_platform="discord",
                        scope_user_id="owner",
                        scope_chat_id="dm",
                    )
            result = uninstall(home)
            self.assertTrue(result["recovered_interrupted_install"])
            self.assertFalse((home / ".bytemem-install-transaction.json").exists())
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())
            self.assertFalse((home / "bytemem").exists())

    def test_process_interruption_leaves_private_journal_and_next_install_recovers(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            with patch("install.compare_and_swap_provider", side_effect=SystemExit("simulated process exit")):
                with self.assertRaises(SystemExit):
                    install(
                        home,
                        project_root=project,
                        activate=True,
                        scope_platform="discord",
                        scope_user_id="owner-1",
                        scope_chat_id="chat-1",
                    )
            journal = home / ".bytemem-install-transaction.json"
            self.assertTrue(journal.is_file())
            self.assertEqual(stat.S_IMODE(journal.stat().st_mode), 0o600)

            result = install(home, project_root=project, activate=False)
            self.assertTrue(result["installed"])
            self.assertFalse(journal.exists())
            self.assertEqual(list(home.glob(".bytemem-data-*")), [])
            self.assertEqual(list((home / "plugins").glob(".bytemem-*-*")), [])

    def test_interrupted_committed_reinstall_is_finalized_not_silently_rolled_back(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            uninstall(home, deactivate=False, purge=False)
            sentinel = home / "bytemem" / "owner-sentinel.bin"
            sentinel.write_bytes(b"preserve-me")
            sentinel.chmod(0o600)

            script = "\n".join((
                "import os, install",
                "real = install.shutil.rmtree",
                "def crash(path, *args, **kwargs):",
                "    if '.bytemem-data-rollback-' in str(path):",
                "        real(path, *args, **kwargs)",
                "        os._exit(79)",
                "    return real(path, *args, **kwargs)",
                "install.shutil.rmtree = crash",
                f"install.install({str(home)!r}, project_root={str(project)!r}, activate=False)",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script],
                cwd=project,
                env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 79)
            self.assertTrue((home / ".bytemem-install-transaction.json").is_file())
            with self.assertRaisesRegex(RuntimeError, "existing plugin path"):
                install(home, project_root=project, activate=False)
            self.assertFalse((home / ".bytemem-install-transaction.json").exists())
            self.assertEqual(sentinel.read_bytes(), b"preserve-me")
            self.assertTrue((home / "plugins" / "bytemem").is_dir())
            self.assertTrue((home.parent / ".local" / "bin" / "bytemem").is_file())
            self.assertEqual(list(home.glob(".bytemem-data-*")), [])

    def test_committed_recovery_rejects_missing_required_data_artifacts(self) -> None:
        project = Path(__file__).resolve().parents[1]
        for missing_name in ("memory.db", "scope.key"):
            with self.subTest(missing_name=missing_name), tempfile.TemporaryDirectory() as tmp:
                home = self._home(tmp)
                install(home, project_root=project, activate=False)
                uninstall(home, deactivate=False, purge=False)
                script = "\n".join((
                    "import os, install",
                    "real = install.shutil.rmtree",
                    "def crash(path, *args, **kwargs):",
                    "    if '.bytemem-data-rollback-' in str(path):",
                    "        real(path, *args, **kwargs)",
                    "        os._exit(79)",
                    "    return real(path, *args, **kwargs)",
                    "install.shutil.rmtree = crash",
                    f"install.install({str(home)!r}, project_root={str(project)!r}, activate=True, "
                    "scope_platform='discord', scope_user_id='owner', scope_chat_id='dm')",
                ))
                completed = subprocess.run(
                    [sys.executable, "-c", script], cwd=project,
                    env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                    check=False, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(completed.returncode, 79)
                (home / "bytemem" / missing_name).unlink()
                with self.assertRaisesRegex(RuntimeError, "data root is incomplete"):
                    uninstall(home)
                self.assertTrue((home / ".bytemem-install-transaction.json").is_file())
                self.assertEqual(install_module.read_provider(home / "config.yaml"), "bytemem")

    def test_committed_recovery_rejects_nested_plugin_symlink(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            uninstall(home, deactivate=False, purge=False)
            script = "\n".join((
                "import os, install",
                "real = install.shutil.rmtree",
                "def crash(path, *args, **kwargs):",
                "    if '.bytemem-data-rollback-' in str(path):",
                "        real(path, *args, **kwargs)",
                "        os._exit(79)",
                "    return real(path, *args, **kwargs)",
                "install.shutil.rmtree = crash",
                f"install.install({str(home)!r}, project_root={str(project)!r}, activate=False)",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script], cwd=project,
                env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                check=False, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(completed.returncode, 79)
            external = Path(tmp) / "external.py"
            external.write_text("sentinel", encoding="utf-8")
            (home / "plugins" / "bytemem" / "nested-link.py").symlink_to(external)
            with self.assertRaisesRegex(RuntimeError, "symlink"):
                install(home, project_root=project, activate=False)
            self.assertTrue((home / ".bytemem-install-transaction.json").is_file())
            self.assertTrue((home / "plugins" / "bytemem" / "nested-link.py").is_symlink())

    def test_committed_recovery_rejects_unsafe_plugin_and_cli_modes(self) -> None:
        project = Path(__file__).resolve().parents[1]
        for target_name in ("plugin-file", "plugin-directory", "cli"):
            with self.subTest(target=target_name), tempfile.TemporaryDirectory() as tmp:
                home = self._home(tmp)
                install(home, project_root=project, activate=False)
                uninstall(home, deactivate=False, purge=False)
                script = "\n".join((
                    "import os, install",
                    "real = install.shutil.rmtree",
                    "def crash(path, *args, **kwargs):",
                    "    if '.bytemem-data-rollback-' in str(path):",
                    "        real(path, *args, **kwargs)",
                    "        os._exit(79)",
                    "    return real(path, *args, **kwargs)",
                    "install.shutil.rmtree = crash",
                    f"install.install({str(home)!r}, project_root={str(project)!r}, activate=False)",
                ))
                completed = subprocess.run(
                    [sys.executable, "-c", script], cwd=project,
                    env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                    check=False, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(completed.returncode, 79)
                plugin = home / "plugins" / "bytemem"
                cli = home.parent / ".local" / "bin" / "bytemem"
                if target_name == "plugin-file":
                    (plugin / "__init__.py").chmod(0o666)
                elif target_name == "plugin-directory":
                    plugin.chmod(0o777)
                else:
                    cli.chmod(0o777)
                with self.assertRaisesRegex(RuntimeError, "unsafe mode|incomplete"):
                    install(home, project_root=project, activate=False)
                self.assertTrue((home / ".bytemem-install-transaction.json").is_file())

    def test_committed_recovery_rejects_same_length_scope_key_corruption(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(
                home,
                project_root=project,
                activate=True,
                scope_platform="discord",
                scope_user_id="owner",
                scope_chat_id="dm",
            )
            uninstall(home, deactivate=True, purge=False)
            script = "\n".join((
                "import os, install",
                "real = install.shutil.rmtree",
                "def crash(path, *args, **kwargs):",
                "    if '.bytemem-data-rollback-' in str(path):",
                "        real(path, *args, **kwargs)",
                "        os._exit(79)",
                "    return real(path, *args, **kwargs)",
                "install.shutil.rmtree = crash",
                f"install.install({str(home)!r}, project_root={str(project)!r}, activate=True, scope_platform='discord', scope_user_id='owner', scope_chat_id='dm')",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script], cwd=project,
                env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                check=False, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(completed.returncode, 79)
            (home / "bytemem" / "scope.key").write_bytes(b"\0" * 32)
            (home / "bytemem" / "scope.key").chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, "scope.key"):
                install(
                    home,
                    project_root=project,
                    activate=True,
                    scope_platform="discord",
                    scope_user_id="owner",
                    scope_chat_id="dm",
                )
            self.assertTrue((home / ".bytemem-install-transaction.json").is_file())

    def test_committed_recovery_rejects_world_writable_journal(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            uninstall(home, deactivate=False, purge=False)
            script = "\n".join((
                "import os, install",
                "real = install.shutil.rmtree",
                "def crash(path, *args, **kwargs):",
                "    if '.bytemem-data-rollback-' in str(path):",
                "        real(path, *args, **kwargs)",
                "        os._exit(79)",
                "    return real(path, *args, **kwargs)",
                "install.shutil.rmtree = crash",
                f"install.install({str(home)!r}, project_root={str(project)!r}, activate=False)",
            ))
            completed = subprocess.run(
                [sys.executable, "-c", script], cwd=project,
                env={**os.environ, "PYTHONPATH": f"{project}:/path/to/hermes-agent"},
                check=False, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(completed.returncode, 79)
            journal = home / ".bytemem-install-transaction.json"
            journal.chmod(0o666)
            with self.assertRaisesRegex(RuntimeError, "mode"):
                install(home, project_root=project, activate=False)
            self.assertTrue(journal.is_file())

    def test_plugin_hashing_rejects_special_objects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "plugin"
            root.mkdir(mode=0o700)
            (root / "__init__.py").write_text("", encoding="utf-8")
            (root / "__init__.py").chmod(0o600)
            os.mkfifo(root / "unexpected.fifo", 0o600)
            with self.assertRaisesRegex(RuntimeError, "non-regular"):
                install_module._tree_hashes(root)

    def test_activation_failure_rolls_back_installed_code(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            with patch("install.compare_and_swap_provider", side_effect=RuntimeError("injected failure")):
                with self.assertRaises(RuntimeError):
                    install(
                        home,
                        project_root=project,
                        activate=True,
                        scope_platform="discord",
                        scope_user_id="owner-1",
                        scope_chat_id="chat-1",
                    )
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())
            self.assertFalse((home / "bytemem").exists())
            self.assertEqual(stat.S_IMODE((home / "config.yaml").stat().st_mode), 0o600)

    def test_import_failure_cleans_all_managed_artifacts(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            with patch("install.import_builtins", side_effect=RuntimeError("injected import failure")):
                with self.assertRaises(RuntimeError):
                    install(home, project_root=project, activate=False)
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())
            self.assertFalse((home / "bytemem").exists())

    def test_failed_reinstall_restores_existing_data_exactly(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            uninstall(home, deactivate=False, purge=False)
            root = home / "bytemem"
            before = {
                str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in root.rglob("*")
                if path.is_file() and not path.is_symlink()
            }
            with patch("install.import_builtins", side_effect=RuntimeError("injected import failure")):
                with self.assertRaises(RuntimeError):
                    install(home, project_root=project, activate=False)
            after = {
                str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in root.rglob("*")
                if path.is_file() and not path.is_symlink()
            }
            self.assertEqual(after, before)
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())

    def test_activation_failure_after_config_write_restores_key_and_cleans_files(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)

            def mutate_then_fail(path: Path, *, expected: str, replacement: str, mode: int) -> bool:
                changed = real_provider_cas(
                    path, expected=expected, replacement=replacement, mode=mode
                )
                if replacement == "bytemem":
                    raise RuntimeError("injected post-write failure")
                return changed

            with patch("install.compare_and_swap_provider", side_effect=mutate_then_fail):
                with self.assertRaises(RuntimeError):
                    install(
                        home,
                        project_root=project,
                        activate=True,
                        scope_platform="discord",
                        scope_user_id="owner-1",
                        scope_chat_id="chat-1",
                    )
            import yaml
            memory = yaml.safe_load((home / "config.yaml").read_text())["memory"]
            self.assertNotIn("provider", memory)
            self.assertTrue(memory["memory_enabled"])
            self.assertFalse((home / "plugins" / "bytemem").exists())
            self.assertFalse((home.parent / ".local" / "bin" / "bytemem").exists())
            self.assertFalse((home / "bytemem").exists())

    def test_unverified_config_rollback_retains_manifested_runtime(self) -> None:
        import yaml

        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            calls = 0

            def fail_then_refuse(path: Path, *, expected: str, replacement: str, mode: int) -> bool:
                nonlocal calls
                calls += 1
                if calls == 1:
                    real_provider_cas(path, expected=expected, replacement=replacement, mode=mode)
                    (home / "plugins" / "bytemem" / "config.py").unlink()
                    raise RuntimeError("injected post-activation failure")
                return False

            with patch("install.compare_and_swap_provider", side_effect=fail_then_refuse):
                with self.assertRaisesRegex(RuntimeError, "managed files were retained"):
                    install(
                        home,
                        project_root=project,
                        activate=True,
                        scope_platform="discord",
                        scope_user_id="owner-1",
                        scope_chat_id="chat-1",
                    )
            provider = yaml.safe_load((home / "config.yaml").read_text())["memory"]["provider"]
            self.assertEqual(provider, "bytemem")
            self.assertTrue((home / "plugins" / "bytemem" / "__init__.py").is_file())
            self.assertTrue((home.parent / ".local" / "bin" / "bytemem").is_file())
            state = json.loads((home / "bytemem" / "install.json").read_text())
            self.assertTrue(state["activation_recovery_required"])
            plugin = home / "plugins" / "bytemem"
            self.assertTrue((plugin / "config.py").is_file())
            for relative, digest in state["plugin_hashes"].items():
                self.assertEqual(hashlib.sha256((plugin / relative).read_bytes()).hexdigest(), digest)
            self.assertEqual(
                hashlib.sha256((home.parent / ".local" / "bin" / "bytemem").read_bytes()).hexdigest(),
                state["cli_hash"],
            )

    def test_install_refuses_existing_data_symlink_before_backup_or_import(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = self._home(tmp)
            root = home / "bytemem"
            root.mkdir()
            external = base / "external-backups"
            external.mkdir()
            (root / "backups").symlink_to(external, target_is_directory=True)
            with self.assertRaises(RuntimeError):
                install(home, project_root=project, activate=False)
            self.assertEqual(list(external.iterdir()), [])
            self.assertFalse((home / "plugins" / "bytemem").exists())

    def test_install_refuses_existing_plugin_symlink(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            plugins = home / "plugins"
            plugins.mkdir()
            (plugins / "bytemem").symlink_to(project / "bytemem", target_is_directory=True)
            with self.assertRaises(RuntimeError):
                install(home, project_root=project, activate=False)

    def test_activation_and_uninstall_restore_previous_provider_with_cas(self) -> None:
        import yaml

        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            config_path = home / "config.yaml"
            config = yaml.safe_load(config_path.read_text())
            config["memory"]["provider"] = "holographic"
            config_path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
            config_path.chmod(0o600)
            install(
                home,
                project_root=project,
                activate=True,
                scope_platform="discord",
                scope_user_id="owner-1",
                scope_chat_id="chat-1",
            )
            self.assertEqual(yaml.safe_load(config_path.read_text())["memory"]["provider"], "bytemem")
            result = uninstall(home, deactivate=True, purge=False)
            self.assertTrue(result["deactivated"])
            self.assertEqual(yaml.safe_load(config_path.read_text())["memory"]["provider"], "holographic")
            self.assertFalse((home / "plugins" / "bytemem").exists())

    def test_uninstall_rejects_unsafe_or_oversized_manifest_without_removal(self) -> None:
        project = Path(__file__).resolve().parents[1]
        for mutation in ("mode", "size"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as tmp:
                home = self._home(tmp)
                install(home, project_root=project, activate=False)
                state_path = home / "bytemem" / "install.json"
                plugin = home / "plugins" / "bytemem"
                if mutation == "mode":
                    state_path.chmod(0o666)
                    message = "mode"
                else:
                    with state_path.open("ab") as handle:
                        handle.write(b" " * (1024 * 1024 + 1))
                    message = "size|large"
                with self.assertRaisesRegex(RuntimeError, message):
                    uninstall(home, deactivate=False, purge=False)
                self.assertTrue(plugin.is_dir())
                self.assertTrue(state_path.exists())

    def test_uninstall_manifest_reader_rejects_symlink_swap(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            state_path = home / "bytemem" / "install.json"
            target = home / "bytemem" / "manifest-target.json"
            target.write_bytes(state_path.read_bytes())
            target.chmod(0o600)
            plugin = home / "plugins" / "bytemem"
            real_open = os.open
            swapped = False

            def swap_before_descriptor_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
                nonlocal swapped
                if not swapped and Path(path) == state_path:
                    swapped = True
                    state_path.unlink()
                    state_path.symlink_to(target)
                return real_open(path, flags, *args, **kwargs)

            with patch("install.os.open", side_effect=swap_before_descriptor_open):
                with self.assertRaisesRegex(RuntimeError, "safely open|symlink"):
                    uninstall(home, deactivate=False, purge=False)
            self.assertTrue(swapped)
            self.assertTrue(plugin.is_dir())
            self.assertTrue(state_path.is_symlink())

    def test_uninstall_rejects_unsafe_runtime_modes_without_removal(self) -> None:
        project = Path(__file__).resolve().parents[1]
        for target_kind in ("plugin", "cli"):
            with self.subTest(target_kind=target_kind), tempfile.TemporaryDirectory() as tmp:
                home = self._home(tmp)
                result = install(home, project_root=project, activate=False)
                target = (
                    Path(result["plugin_dir"]) / "__init__.py"
                    if target_kind == "plugin"
                    else Path(result["cli_path"])
                )
                target.chmod(0o777)
                with self.assertRaisesRegex(RuntimeError, "differs from manifest"):
                    uninstall(home, deactivate=False, purge=False)
                self.assertTrue((home / "plugins" / "bytemem").is_dir())
                self.assertTrue(Path(result["cli_path"]).is_file())

    def test_uninstall_rejects_unmanifested_empty_plugin_directory(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            result = install(home, project_root=project, activate=False)
            unexpected = Path(result["plugin_dir"]) / "unexpected-empty-directory"
            unexpected.mkdir(mode=0o700)
            with self.assertRaisesRegex(RuntimeError, "differs from manifest"):
                uninstall(home, deactivate=False, purge=False)
            self.assertTrue(Path(result["plugin_dir"]).is_dir())
            self.assertTrue(Path(result["cli_path"]).is_file())
            self.assertTrue((home / "bytemem" / "install.json").is_file())

    def test_uninstall_revalidates_runtime_immediately_before_removal(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            result = install(home, project_root=project, activate=False)
            plugin = Path(result["plugin_dir"])

            def mutate_runtime(_config_path: Path) -> str:
                (plugin / "unexpected-after-first-validation").mkdir(mode=0o700)
                return "builtin"

            with patch("uninstall._read_provider", side_effect=mutate_runtime):
                with self.assertRaisesRegex(RuntimeError, "changed during uninstall"):
                    uninstall(home, deactivate=False, purge=False)
            self.assertTrue(plugin.is_dir())
            self.assertTrue(Path(result["cli_path"]).is_file())
            self.assertTrue((home / "bytemem" / "install.json").is_file())

    def test_uninstall_allows_only_narrow_direct_python_cache(self) -> None:
        project = Path(__file__).resolve().parents[1]
        for safe_cache in (True, False):
            with self.subTest(safe_cache=safe_cache), tempfile.TemporaryDirectory() as tmp:
                home = self._home(tmp)
                result = install(home, project_root=project, activate=False)
                cache = Path(result["plugin_dir"]) / "__pycache__"
                cache.mkdir(mode=0o700)
                cache_tag = str(sys.implementation.cache_tag)
                name = (
                    f"__init__.{cache_tag}.pyc"
                    if safe_cache
                    else f"unexpected.{cache_tag}.pyc"
                )
                bytecode = cache / name
                bytecode.write_bytes(b"\0" * 16)
                bytecode.chmod(0o600)
                if safe_cache:
                    outcome = uninstall(home, deactivate=False, purge=False)
                    self.assertTrue(outcome["removed_plugin"])
                else:
                    with self.assertRaisesRegex(RuntimeError, "differs from manifest"):
                        uninstall(home, deactivate=False, purge=False)
                    self.assertTrue(Path(result["plugin_dir"]).is_dir())

    def test_uninstall_rejects_manifest_cli_path_outside_managed_destination(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            victim = Path(tmp) / "victim"
            victim.write_text("do not delete")
            state_path = home / "bytemem" / "install.json"
            state = json.loads(state_path.read_text())
            state["cli_path"] = str(victim)
            state["cli_hash"] = hashlib.sha256(victim.read_bytes()).hexdigest()
            state_path.write_text(json.dumps(state))
            state_path.chmod(0o600)
            with self.assertRaises(RuntimeError):
                uninstall(home, deactivate=False, purge=False)
            self.assertTrue(victim.is_file())
            self.assertTrue((home.parent / ".local" / "bin" / "bytemem").is_file())
            self.assertTrue((home / "plugins" / "bytemem").is_dir())

    def test_uninstall_compare_and_swap_preserves_subsequent_provider_choice(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            with patch("uninstall._read_provider", return_value="holographic"), patch("uninstall._run_hermes") as run:
                result = uninstall(home, deactivate=True, purge=False)
            run.assert_not_called()
            self.assertTrue(result["config_unchanged_because_provider_changed"])

    def test_uninstall_revalidates_after_scheduled_job_callback(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            result = install(home, project_root=project, activate=False)
            record_scheduled_job(home, "job-123")
            plugin = Path(result["plugin_dir"])

            def inject_runtime(
                _home: Path,
                _args: list[str],
                _mode: int,
            ) -> None:
                directory = plugin / "unexpected-after-job-removal"
                directory.mkdir(mode=0o700)
                injected = directory / "payload.bin"
                injected.write_bytes(b"do-not-delete")
                injected.chmod(0o600)

            with patch("uninstall._read_provider", return_value="holographic"), patch(
                "uninstall._run_hermes", side_effect=inject_runtime
            ):
                with self.assertRaisesRegex(RuntimeError, "changed during uninstall"):
                    uninstall(home, deactivate=True, purge=False)
            self.assertTrue(plugin.is_dir())
            self.assertTrue((plugin / "unexpected-after-job-removal" / "payload.bin").is_file())
            state = json.loads((home / "bytemem" / "install.json").read_text())
            self.assertIsNone(state["scheduled_job_id"])

    def test_uninstall_removes_exact_manifest_scheduled_job(self) -> None:
        project = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            home = self._home(tmp)
            install(home, project_root=project, activate=False)
            record_scheduled_job(home, "job-123")
            with patch("uninstall._read_provider", return_value="holographic"), patch("uninstall._run_hermes") as run:
                result = uninstall(home, deactivate=True, purge=False)
            run.assert_called_once_with(home.resolve(), ["cron", "remove", "job-123"], 0o600)
            self.assertTrue(result["removed_scheduled_job"])


if __name__ == "__main__":
    unittest.main()
