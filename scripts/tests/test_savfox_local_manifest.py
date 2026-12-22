import importlib.util
from pathlib import Path
import tomllib
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "test_savfox_local.py"
SPEC = importlib.util.spec_from_file_location("savfox_local", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
local = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(local)


class LocalManifestTests(unittest.TestCase):
    def test_local_sources_preserve_features_other_patches_and_build_profile(self):
        source = """
[workspace.dependencies]
arkret = { version = "0.3.0", git = "https://github.com/arkret-org/arkret-rust-sdk.git", rev = "a2", features = [
    "mls", "client"
] }
garth = { git = "https://github.com/arkret-org/garth.git", rev = "b3" }
arkret-bridge-runtime = { git = "https://github.com/arkret-org/bridges.git", rev = "c4" }
glory = "=0.13.0"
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
        deps = result["workspace"]["dependencies"]
        for name, path in paths.items():
            self.assertEqual(deps[name]["path"], path.as_posix())
            self.assertNotIn("rev", deps[name])
        self.assertEqual(deps["arkret"]["features"], ["mls", "client"])
        self.assertEqual(deps["glory"], "=0.13.0")
        self.assertEqual(set(result["patch"]), {"crates-io"})
        self.assertEqual(result["patch"]["crates-io"]["other"]["rev"], "ddd")
        self.assertFalse(result["profile"]["test"]["debug"])

    def test_unexpected_arkret_source_is_not_silently_accepted(self):
        with self.assertRaises(ValueError):
            local.local_manifest(
                'extra = { git = "https://github.com/arkret-org/other.git" }', {}
            )
