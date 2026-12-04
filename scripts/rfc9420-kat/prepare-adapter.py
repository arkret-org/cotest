"""Prepare isolated tests of the exact locked OpenMLS production sources."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("workspace", type=Path)
parser.add_argument("dependency_graph", type=Path)
parser.add_argument("corpus", type=Path)
parser.add_argument("output", type=Path)
parser.add_argument("--wasm-test-version", required=True)
args = parser.parse_args()
root, output = args.workspace.resolve(), args.output.resolve()
assert output.is_relative_to(root / "cotest/artifacts")
assert not output.exists()
graph = json.loads(args.dependency_graph.read_text(encoding="utf-8-sig"))
packages = [package for package in graph["packages"] if package["name"] == "openmls"]
assert len(packages) == 1
package = packages[0]
source = Path(package["manifest_path"]).parent.resolve()
git = lambda *arguments: subprocess.check_output(["git", "-C", str(source), *arguments])
revision = git("rev-parse", "HEAD").decode().strip()
assert package["source"].endswith("#" + revision)
assert not git("diff", "--binary", "HEAD")
repository = Path(git("rev-parse", "--show-toplevel").decode().strip()).resolve()
relative_package = source.relative_to(repository)
fixture_path = root / "arkret-spec/spec/v1/artifacts/fixtures/mls-rfc9420-kat-fixture.json"
fixture_bytes = fixture_path.read_bytes()
fixture = json.loads(fixture_bytes)
assert fixture["case_selector"]["cipher_suite"] == 1
corpus = args.corpus.resolve()
assert corpus.name == fixture["corpus"]["commit"]
hashes = {item["path"]: item["sha256"] for item in fixture["corpus"]["files"]}
for name, expected in hashes.items():
    assert Path(name).name == name
    assert hashlib.sha256((corpus / name).read_bytes()).hexdigest() == expected
output.mkdir()
archive = output / "locked-source.zip"
subprocess.run(["git", "-C", str(repository), "archive", "--format=zip",
                "--output=" + str(archive), revision], check=True)
checkout = output / "source"
checkout.mkdir()
with zipfile.ZipFile(archive) as source_zip:
    for item in source_zip.infolist():
        assert (checkout / item.filename).resolve().is_relative_to(checkout)
    source_zip.extractall(checkout)
target = checkout / relative_package
assert (checkout / "Cargo.lock").is_file()
# The upstream workspace also contains unrelated interactive applications.
# Keep the MLS implementation and provider components; seed shared versions
# from the actual SDK lock rather than resolving a new production dependency set.
members = ["openmls", "traits", "openmls_rust_crypto", "libcrux_crypto", "memory_storage",
           "basic_credential", "openmls_test", "sqlite_storage", "serialization_helpers",
           "arkret-kat-feature-bridge"]
workspace_manifest = checkout / "Cargo.toml"
original_manifest = workspace_manifest.read_bytes()
workspace_text, replacements = re.subn(
    r"(?ms)^(\[workspace\]\s*members\s*=\s*)\[.*?\]",
    lambda match: match[1] + json.dumps(members), original_manifest.decode(), count=1)
assert replacements == 1
workspace_manifest.write_text(workspace_text, encoding="utf-8", newline="\n")
seed_lock = root / "arkret-rust-sdk/Cargo.lock"
(checkout / "Cargo.lock").write_bytes(seed_lock.read_bytes())
test_manifest = target / "Cargo.toml"
original_test_manifest = test_manifest.read_bytes()
test_text, test_replacements = re.subn(
    r'(?m)^(wasm-bindgen-test\s*=\s*(?:\{\s*version\s*=\s*)?)"[^"\n]+"',
    lambda match: match[1] + '"=' + args.wasm_test_version + '"',
    original_test_manifest.decode())
assert test_replacements == 2
test_text += '\n[dev-dependencies.arkret-kat-feature-bridge]\npath = "../arkret-kat-feature-bridge"\n'
test_manifest.write_text(test_text, encoding="utf-8", newline="\n")
# Reproduce the SDK's enabled production dependency features. The bridge has
# no implementation; it only prevents unrelated SDK consumers' unified Cargo
# features from silently disappearing in the isolated test build.
graph_packages = {dependency["id"]: dependency for dependency in graph["packages"]}
graph_nodes = {node["id"]: node for node in graph["resolve"]["nodes"]}
normal_roots = [dependency["id"] for dependency in graph["packages"]
                if dependency["name"] in ["openmls", "openmls_rust_crypto", "openmls_basic_credential"]]
assert len(normal_roots) == 3
pending, normal_ids = list(normal_roots), set()
while pending:
    identifier = pending.pop()
    if identifier in normal_ids:
        continue
    normal_ids.add(identifier)
    pending.extend(edge["pkg"] for edge in graph_nodes[identifier]["deps"]
                   if any(kind["kind"] is None for kind in edge["dep_kinds"]))
bridge = checkout / "arkret-kat-feature-bridge"
(bridge / "src").mkdir(parents=True)
bridge_text = '[package]\nname = "arkret-kat-feature-bridge"\nversion = "0.0.0"\nedition = "2021"\npublish = false\n\n[dependencies]\n'
bridge_dependencies = {}
for index, identifier in enumerate(sorted(normal_ids)):
    dependency = graph_packages[identifier]
    if dependency["name"] == "openmls":
        continue
    entry = {"package": dependency["name"], "version": "=" + dependency["version"],
             "default-features": False, "features": graph_nodes[identifier]["features"]}
    if dependency["source"].endswith("#" + revision):
        relative = Path(dependency["manifest_path"]).parent.resolve().relative_to(repository)
        entry["path"] = (checkout / relative).relative_to(checkout).as_posix()
        entry["path"] = "../" + entry["path"]
    else:
        assert dependency["source"] == "registry+https://github.com/rust-lang/crates.io-index"
    bridge_text += f"p{index} = {{ " + ", ".join(json.dumps(key) + " = " + json.dumps(value) for key, value in entry.items()) + " }\n"
    bridge_dependencies[identifier] = entry
(bridge / "Cargo.toml").write_text(bridge_text, encoding="utf-8", newline="\n")
(bridge / "src/lib.rs").write_text("//! Cargo feature unification only; no protocol implementation.\n", encoding="utf-8")
common = r'''
//! Fixed-corpus adapter; all protocol operations use unchanged OpenMLS code.
use openmls_traits::{crypto::OpenMlsCrypto, types::{Ciphersuite, HashType}, OpenMlsProvider};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use tls_codec::Deserialize as _;

fn exact<T: DeserializeOwned + Serialize>(value: &Value) -> Result<T, String> {
    let typed: T = serde_json::from_value(value.clone()).map_err(|e| e.to_string())?;
    if serde_json::to_value(&typed).map_err(|e| e.to_string())? != *value {
        return Err("unsupported or non-roundtripping corpus field".into());
    }
    Ok(typed)
}

fn suite(name: &str, value: &Value) -> u16 {
    if name != "messages.json" { return value["cipher_suite"].as_u64().unwrap().try_into().unwrap(); }
    use crate::{framing::{MlsMessageIn, MlsMessageBodyIn}, key_packages::KeyPackage};
    let bytes = hex::decode(value["mls_key_package"].as_str().unwrap()).unwrap();
    let MlsMessageBodyIn::KeyPackage(key) = MlsMessageIn::tls_deserialize_exact(bytes).unwrap().extract() else {
        panic!("message corpus lacks its KeyPackage suite selector");
    };
    let key: KeyPackage = key.into();
    u16::from(key.ciphersuite())
}

pub(crate) fn rows<T: DeserializeOwned + Serialize>(name: &str) -> Vec<(usize, T)> {
    let hashes: std::collections::BTreeMap<String, String> = serde_json::from_str(HASHES).unwrap();
    let expected = hashes.get(name).expect("unregistered corpus file");
    let directory = std::path::PathBuf::from(std::env::var_os("ARKRET_RFC9420_CORPUS").expect("fixed corpus path"));
    let bytes = std::fs::read(directory.join(name)).unwrap();
    let provider = crate::test_utils::OpenMlsRustCrypto::default();
    provider.crypto().supports(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519).unwrap();
    assert!(provider.crypto().supported_ciphersuites().contains(&Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519));
    let digest = hex::encode(provider.crypto().hash(HashType::Sha2_256, &bytes).unwrap());
    assert_eq!(&digest, expected, "corpus hash must match before JSON parsing");
    let values: Vec<Value> = serde_json::from_slice(&bytes).unwrap();
    let mut selected = Vec::new();
    for (index, value) in values.iter().enumerate() {
        if suite(name, value) != 1 { continue; }
        let typed = exact::<T>(value).unwrap();
        let mut unsupported = value.clone();
        unsupported.as_object_mut().unwrap().insert("unsupported_corpus_field".into(), Value::Bool(true));
        assert!(exact::<T>(&unsupported).is_err(), "unknown field guard did not reject");
        selected.push((index, typed));
    }
    assert!(!selected.is_empty(), "no matching MTI cases");
    println!("[arkret-rfc9420-input] {name} matching={} sha256={digest} unsupported_field_rejected=1", selected.len());
    selected
}
'''
common += "\nconst HASHES: &str = r#\"" + json.dumps(hashes, separators=(",", ":")) + "\"#;\n"
common_path = target / "src/arkret_fixed_corpus.rs"
assert not common_path.exists()
common_path.write_text(common, encoding="utf-8", newline="\n")
lib = target / "src/lib.rs"
with lib.open("a", encoding="utf-8", newline="\n") as stream:
    stream.write("\n#[cfg(test)]\nmod arkret_fixed_corpus;\n")
wrappers = {
    "src/ciphersuite/tests_and_kats/kat_crypto_basics.rs": r'''
#[test]
fn arkret_fixed_corpus_crypto_basics() {
    let provider = OpenMlsRustCrypto::default();
    for (index, test) in crate::arkret_fixed_corpus::rows::<CryptoBasicsTestCase>("crypto-basics.json") {
        let ciphersuite = Ciphersuite::try_from(test.cipher_suite).unwrap();
        let expected = hex_to_bytes(&test.sign_with_label.signature);
        let signed = ParsedSignWithLabel {
            key: SignatureKeyPair::from_raw(ciphersuite.signature_algorithm(), hex_to_bytes(&test.sign_with_label.r#priv), hex_to_bytes(&test.sign_with_label.r#pub)),
            content: hex_to_bytes(&test.sign_with_label.content), label: test.sign_with_label.label.clone(),
            signature: expected.clone().into(),
        };
        assert_eq!(signed.clone().sign(&signed.key).unwrap().0.as_slice(), expected);
        run_test_vector(test, &provider).unwrap();
        println!("[arkret-rfc9420-case] crypto-basics.json:{index}");
    }
}
''',
    "src/schedule/tests_and_kats/kats/key_schedule.rs": r'''
#[test]
fn arkret_fixed_corpus_key_schedule() {
    let provider = OpenMlsRustCrypto::default();
    for (index, test) in crate::arkret_fixed_corpus::rows::<KeyScheduleTestVector>("key-schedule.json") {
        run_test_vector(test, &provider).unwrap();
        println!("[arkret-rfc9420-case] key-schedule.json:{index}");
    }
}
''',
    "src/group/tests_and_kats/kats/messages.rs": r'''
#[test]
fn arkret_fixed_corpus_messages() {
    use crate::extensions::Extension;
    use crate::messages::proposals_in::ProposalIn;
    for (index, test) in crate::arkret_fixed_corpus::rows::<MessagesTestVector>("messages.json") {
        // The fixed corpus tests syntax independently of protocol semantics.
        // Decode every wire field with its production codec; keep placement
        // and uniqueness admission in the ordinary typed ProposalIn validator.
        let mut reinit = test.re_init_proposal.as_slice();
        let group_id = GroupId::tls_deserialize(&mut reinit).unwrap();
        let version = ProtocolVersion::tls_deserialize(&mut reinit).unwrap();
        let ciphersuite = Ciphersuite::tls_deserialize(&mut reinit).unwrap();
        let extensions = Vec::<Extension>::tls_deserialize(&mut reinit).unwrap();
        assert!(reinit.is_empty());
        let mut encoded = group_id.tls_serialize_detached().unwrap();
        encoded.extend(version.tls_serialize_detached().unwrap());
        encoded.extend(ciphersuite.tls_serialize_detached().unwrap());
        encoded.extend(extensions.tls_serialize_detached().unwrap());
        assert_eq!(encoded, test.re_init_proposal);
        let external = ExternalInitProposal::tls_deserialize_exact(&test.external_init_proposal).unwrap();
        assert_eq!(external.tls_serialize_detached().unwrap(), test.external_init_proposal);
        let extensions = Vec::<Extension>::tls_deserialize_exact(&test.group_context_extensions_proposal).unwrap();
        assert_eq!(extensions.tls_serialize_detached().unwrap(), test.group_context_extensions_proposal);
        if index == 0 {
            let mut semantic = 5u16.to_be_bytes().to_vec();
            semantic.extend_from_slice(&test.re_init_proposal);
            assert!(ProposalIn::tls_deserialize_exact(&semantic).is_err());
            println!("[arkret-rfc9420-semantic-guard] misplaced_group_context_extension_refused=1 wire_codec_only=1");
        }
        run_test_vector(test).unwrap();
        println!("[arkret-rfc9420-case] messages.json:{index}");
    }
}
''',
    "src/group/mls_group/tests_and_kats/kats/welcome.rs": r'''
#[test]
fn arkret_fixed_corpus_welcome() {
    for (index, test) in crate::arkret_fixed_corpus::rows::<WelcomeTestVector>("welcome.json") {
        run_test_vector(test).unwrap();
        println!("[arkret-rfc9420-case] welcome.json:{index}");
    }
}
''',
    "src/treesync/tests_and_kats/kats/kat_treekem.rs": r'''
#[test]
fn arkret_fixed_corpus_treekem() {
    let provider = OpenMlsRustCrypto::default();
    for (index, test) in crate::arkret_fixed_corpus::rows::<TreeKemTest>("treekem.json") {
        run_test_vector(test, &provider);
        println!("[arkret-rfc9420-case] treekem.json:{index}");
    }
}
''',
}
changed = {}
for name, addition in wrappers.items():
    path = target / name
    original = path.read_bytes()
    with path.open("ab") as stream:
        stream.write(addition.encode())
    assert path.read_bytes().startswith(original)
    changed[name] = {"original_sha256": hashlib.sha256(original).hexdigest(),
                     "adapter_addition_sha256": hashlib.sha256(addition.encode()).hexdigest(),
                     "combined_sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
for name, expected in hashes.items():
    data = (corpus / name).read_bytes()
    (target / "test_vectors" / name).write_bytes(data)
manifest = {"runtime_evidence_credit": 0, "sdk_claim_issued": False,
            "package_source": package["source"], "revision": revision,
            "original_package": str(source), "isolated_package": str(target),
            "fixture_sha256": hashlib.sha256(fixture_bytes).hexdigest(),
            "build_workspace_members": members,
            "original_workspace_manifest_sha256": hashlib.sha256(original_manifest).hexdigest(),
            "test_workspace_manifest_sha256": hashlib.sha256(workspace_manifest.read_bytes()).hexdigest(),
            "sdk_seed_lock_sha256": hashlib.sha256(seed_lock.read_bytes()).hexdigest(),
            "wasm_test_version": args.wasm_test_version,
            "original_test_manifest_sha256": hashlib.sha256(original_test_manifest).hexdigest(),
            "test_manifest_sha256": hashlib.sha256(test_manifest.read_bytes()).hexdigest(),
            "feature_bridge_files": {path.relative_to(checkout).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                                     for path in bridge.rglob("*") if path.is_file()},
            "production_dependency_feature_bridge": bridge_dependencies,
            "source_archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "corpus_commit": fixture["corpus"]["commit"], "corpus_hashes": hashes,
            "append_only_test_adapters": changed,
            "helper_sha256": hashlib.sha256(common_path.read_bytes()).hexdigest(),
            "lib_sha256": hashlib.sha256(lib.read_bytes()).hexdigest()}
(output / "prepared-inputs.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(json.dumps({"prepared": str(target), "runtime_evidence_credit": 0,
                  "corpus_files": len(hashes), "test_adapters": len(wrappers)}))
