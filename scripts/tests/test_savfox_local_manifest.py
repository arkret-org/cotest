import importlib.util
import json
import os
from pathlib import Path
import tempfile
import tomllib
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "test_savfox_local.py"
SPEC = importlib.util.spec_from_file_location("savfox_local", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
local = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(local)

PREPARE = importlib.util.spec_from_file_location(
    "prepare_native", SCRIPT.with_name("prepare-native-conformance.py")
)
assert PREPARE is not None and PREPARE.loader is not None
native = importlib.util.module_from_spec(PREPARE)
PREPARE.loader.exec_module(native)


class LocalManifestTests(unittest.TestCase):
    def test_rebase_checked_sibling_dependencies_only(self):
        source = """
[workspace.dependencies]
arkret = { version = "0.3.0", path = "../../arkret-org/arkret-rust-sdk/crates/sdk", features = [
    "mls", "client"
] }
garth = { path = "../../arkret-org/garth", default-features = false }
savfox-server = { path = "crates/server" }
"""
        paths = {"arkret": local.ROOT / "arkret-rust-sdk/crates/sdk", "garth": local.ROOT / "garth"}
        deps = tomllib.loads(local.local_manifest(source, paths))["workspace"]["dependencies"]
        self.assertEqual(deps["arkret"]["path"], paths["arkret"].as_posix())
        self.assertEqual(deps["arkret"]["features"], ["mls", "client"])
        self.assertEqual(deps["garth"], {"path": paths["garth"].as_posix(), "default-features": False})
        self.assertEqual(deps["savfox-server"], {"path": "crates/server"})
        with self.assertRaisesRegex(ValueError, "does not match"):
            local.local_manifest(source.replace("/crates/sdk", "/crates/schema"), paths)
        with self.assertRaisesRegex(ValueError, "unknown Arkret package"):
            local.local_manifest(source, {"arkret": paths["arkret"]})

    def test_local_runner_selects_both_arkret_adapters(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "Cargo.toml").write_text("[workspace]\n")
            with (
                patch.object(local, "metadata", return_value={"target_directory": temp, "packages": []}),
                patch.object(local.subprocess, "check_output", return_value=b"Cargo.toml\0"),
                patch.object(local.subprocess, "run") as run,
            ):
                local.run(root, offline=True)
            self.assertEqual([call.args[0] for call in run.call_args_list], [
                ["cargo", "test", "--target-dir", temp, "-p", package,
                 "--lib", "--no-default-features", "--features", "arkret", "--offline", "arkret"]
                for package in ("savfox-channels", "savfox-server")
            ])

    def test_native_binaries_use_their_own_package_and_features(self):
        targets = {
            "COTEST_SAVFOX_BINDING_WORKER": ("savfox-channels", "arkret", "example", "arkret_binding_worker"),
            "COTEST_SAVFOX_GATEWAY": ("savfox-cli", "arkret", "bin", "savfox"),
            "COTEST_SAVFOX_MLS_GATEWAY_HOST": ("savfox-server", "arkret-conformance", "example", "arkret_gateway_conformance"),
        }
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, clear=True):
            root = Path(temp).resolve()
            commands = []

            def capture(command, output):
                self.assertIn("--locked", command)
                if command[1] == "metadata":
                    output.write_text(json.dumps({"target_directory": str(root)}))
                    return
                self.assertEqual(command[1], "build")
                kind = "example" if "--example" in command else "bin"
                name = command[command.index(f"--{kind}") + 1]
                commands.append((command[command.index("-p") + 1],
                                 command[command.index("--features") + 1], kind, name))
                (root / name).touch()
                output.write_text(json.dumps({
                    "reason": "compiler-artifact", "target": {"name": name, "kind": [kind]},
                    "executable": str(root / name),
                }))

            with patch.object(native, "capture", capture):
                native.prepare(root, root, sdk=False, binding=True, gateway=True)
            self.assertCountEqual(commands, targets.values())
            self.assertEqual(json.loads((root / "environment.json").read_text()), {
                key: str(root / name) for key, (_, _, _, name) in targets.items()
            })

    def test_local_sources_preserve_features_other_patches_and_build_profile(self):
        source = """
[workspace.dependencies]
arkret = { version = "0.3.0", git = "https://github.com/arkret-org/arkret-rust-sdk.git", rev = "a2", features = [
    "mls", "client"
] }
garth = { git = "https://github.com/arkret-org/garth.git", rev = "b3" }
arkret-bridge-runtime = { git = "https://github.com/arkret-org/bridges.git", rev = "c4" }
glory = "=0.14.2"
[patch.crates-io]
other = { git = "https://example.com/other", rev = "ddd" }
[patch."https://github.com/arkret-org/garth.git"]
arkret = { git = "https://github.com/arkret-org/arkret-rust-sdk.git", rev = "a2" }
[patch."https://github.com/arkret-org/bridges.git"]
garth = { git = "https://github.com/arkret-org/garth.git", rev = "b3" }
[profile.test]
debug = false
"""
        paths = {name: Path("local tree") / name for name in (
            "arkret", "garth", "arkret-bridge-runtime",
        )}
        result = tomllib.loads(local.local_manifest(source, paths))
        branch_source = source.replace('.git"', '"')
        for revision in ("a2", "b3", "c4"):
            branch_source = branch_source.replace(f'rev = "{revision}"', 'branch = "main"')
        self.assertEqual(tomllib.loads(local.local_manifest(branch_source, paths)), result)
        with self.assertRaisesRegex(ValueError, "unexpected Arkret Git dependency"):
            local.local_manifest(branch_source.replace('branch = "main"', 'branch = "other"'), paths)
        deps = result["workspace"]["dependencies"]
        for name, path in paths.items():
            self.assertEqual(deps[name]["path"], path.as_posix())
            self.assertNotIn("rev", deps[name])
        self.assertEqual(deps["arkret"]["features"], ["mls", "client"])
        self.assertEqual(deps["glory"], "=0.14.2")
        self.assertEqual(set(result["patch"]), {"crates-io"})
        self.assertEqual(result["patch"]["crates-io"]["other"]["rev"], "ddd")
        self.assertFalse(result["profile"]["test"]["debug"])

    def test_unexpected_arkret_source_is_not_silently_accepted(self):
        with self.assertRaises(ValueError):
            local.local_manifest(
                'extra = { git = "https://github.com/arkret-org/other.git" }', {}
            )
