use std::collections::{BTreeMap, BTreeSet, VecDeque};

use cargo_metadata::{DependencyKind, MetadataCommand};
use serde_json::{Value, json};

use crate::Result;

const LIGHT: &str = "cotest-test-support";
const ROOT: &str = "cotest";
const CLIENT: &str = "cotest-inkson-client-tests";
const RUNNER: &str = "cotest-push-rule-core-runner";
const PUSH: &str = "push_rule_core_consistency";
const BINS: &[&str] = &["cotest-provision", "cotest-wire"];
const TESTS: &[&str] = &[
    "account_blocklist_production_live",
    "calendar_rsvp_convergence",
    "conformance_vectors",
    "invite_frozen_prestate_live",
    "kanban_identity_boundary",
    "productivity_contracts",
    "snapshot_head_disclosure",
    "websocket_live",
];

#[derive(Default)]
struct Package<'a> {
    name: &'a str,
    bins: BTreeSet<&'a str>,
    tests: BTreeSet<&'a str>,
    edges: Vec<(&'a str, DependencyKind)>,
}

type Graph<'a> = BTreeMap<&'a str, Package<'a>>;
fn family(name: &str, roots: &[&str]) -> bool {
    roots
        .iter()
        .any(|root| name == *root || name.strip_prefix(root).is_some_and(|s| s.starts_with('-')))
}

fn ui(name: &str) -> bool {
    name == "inkson" || name.starts_with("dioxus") || family(name, &["glory", "sapid"])
}

fn paths<'a>(graph: &Graph<'a>, name: &'a str) -> Result<BTreeMap<&'a str, Vec<&'a str>>> {
    let roots: Vec<_> = graph
        .iter()
        .filter(|(_, p)| p.name == name)
        .map(|(&id, _)| id)
        .collect();
    let &[root] = roots.as_slice() else {
        return Err(format!("expected exactly one {name}").into());
    };
    let mut result = BTreeMap::from([(root, vec![name])]);
    let mut queue = VecDeque::from([root]);
    while let Some(id) = queue.pop_front() {
        for &(target, kind) in &graph[id].edges {
            // The selected package's tests compile its own dev edges only.
            if (kind == DependencyKind::Development && id != root) || result.contains_key(target) {
                continue;
            }
            let mut path = result[id].clone();
            path.push(graph.get(target).ok_or("unresolved dependency")?.name);
            result.insert(target, path);
            queue.push_back(target);
        }
    }
    Ok(result)
}

fn evaluate(graph: &Graph) -> Result<Value> {
    let light = paths(graph, LIGHT)?;
    let root = paths(graph, ROOT)?;
    let client = paths(graph, CLIENT)?;
    let runner = paths(graph, RUNNER)?;
    let owners: Vec<_> = graph
        .values()
        .filter(|p| p.tests.contains(PUSH))
        .map(|p| p.name)
        .collect();
    if owners != [RUNNER] {
        return Err(format!("{PUSH} must belong exclusively to {RUNNER}").into());
    }
    let mut violations = vec![];
    for (id, path) in light.iter().chain(&runner) {
        let name = graph[id].name;
        let forbidden = if path[0] == LIGHT {
            name == ROOT || family(name, &["coland"])
        } else {
            name != RUNNER && family(name, &[ROOT, "coauth", "coland", "flagon", "floria"])
        };
        if forbidden || ui(name) {
            violations.push(json!({"package":name,"path":path}));
        }
    }
    violations.sort_by(|a, b| a["package"].as_str().cmp(&b["package"].as_str()));
    let mut root_forbidden: Vec<_> = root
        .keys()
        .map(|id| graph[id].name)
        .filter(|n| ui(n))
        .collect();
    root_forbidden.sort();
    let package = |name: &str| graph.values().find(|p| p.name == name).unwrap();
    let missing_binaries: Vec<_> = BINS
        .iter()
        .filter(|n| !package(LIGHT).bins.contains(**n))
        .collect();
    let missing_client_targets: Vec<_> = TESTS
        .iter()
        .filter(|n| !package(CLIENT).tests.contains(**n))
        .collect();
    let missing_client_dependencies: Vec<_> = [ROOT, "inkson"]
        .into_iter()
        .filter(|n| !client.keys().any(|id| graph[id].name == *n))
        .collect();
    let vacuous = !missing_client_dependencies.is_empty() || !missing_client_targets.is_empty();
    let passed = !vacuous
        && violations.is_empty()
        && root_forbidden.is_empty()
        && missing_binaries.is_empty();
    Ok(json!({
        "status": if passed { "passed" } else { "failed" },
        "light_edge_package": LIGHT,
        "light_edge_crates": light.len(),
        "runner_package": RUNNER,
        "runner_crates": runner.len(),
        "root_package": ROOT,
        "root_crates": root.len(),
        "client_package": CLIENT,
        "client_crates": client.len(),
        "violations": violations,
        "missing_binaries": missing_binaries,
        "root_forbidden": root_forbidden,
        "missing_client_targets": missing_client_targets,
        "missing_client_dependencies": missing_client_dependencies,
        "vacuous": vacuous,
    }))
}

pub fn check(args: &[&str]) -> Result<()> {
    let mut command = MetadataCommand::new();
    command.other_options(vec!["--locked".into()]);
    let mut json = false;
    let mut args = args.iter();
    while let Some(&arg) = args.next() {
        match arg {
            "--json" => json = true,
            "--manifest-path" => {
                command.manifest_path(*args.next().ok_or("expected manifest path")?);
            }
            _ => return Err(format!("unknown argument {arg}").into()),
        }
    }
    let data = command.exec()?;
    let mut graph = Graph::new();
    for node in &data.resolve.as_ref().ok_or("missing resolved graph")?.nodes {
        let pkg = &data[&node.id];
        graph.insert(
            &node.id.repr,
            Package {
                name: pkg.name.as_str(),
                bins: pkg
                    .targets
                    .iter()
                    .filter(|t| t.is_bin())
                    .map(|t| t.name.as_str())
                    .collect(),
                tests: pkg
                    .targets
                    .iter()
                    .filter(|t| t.is_test())
                    .map(|t| t.name.as_str())
                    .collect(),
                edges: node
                    .deps
                    .iter()
                    .flat_map(|dep| {
                        dep.dep_kinds
                            .iter()
                            .map(|kind| (dep.pkg.repr.as_str(), kind.kind))
                    })
                    .collect(),
            },
        );
    }
    let verdict = evaluate(&graph)?;
    if json || verdict["status"] != "passed" {
        println!("{}", serde_json::to_string_pretty(&verdict)?)
    } else {
        println!(
            "package graph passed: {} light, {} runner, {} root, {} client crates",
            verdict["light_edge_crates"],
            verdict["runner_crates"],
            verdict["root_crates"],
            verdict["client_crates"]
        )
    }
    if verdict["status"] != "passed" {
        std::process::exit(1)
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use DependencyKind::{Build, Development, Normal};

    use super::*;
    fn clean() -> Graph<'static> {
        let mut graph: Graph = [
            LIGHT,
            ROOT,
            CLIENT,
            RUNNER,
            "inkson",
            "garth",
            "glory-core",
            "coland-storage",
            "sapid",
            "dioxus-core",
            "coauth-backend",
        ]
        .into_iter()
        .map(|name| {
            (
                name,
                Package {
                    name,
                    ..Default::default()
                },
            )
        })
        .collect();
        let client = graph.get_mut(CLIENT).unwrap();
        client.tests.extend(TESTS);
        client.edges.extend([(ROOT, Normal), ("inkson", Normal)]);
        graph.get_mut(RUNNER).unwrap().tests.insert(PUSH);
        graph.get_mut(LIGHT).unwrap().bins.extend(BINS);
        graph.get_mut(LIGHT).unwrap().edges.push(("garth", Normal));
        graph.get_mut(ROOT).unwrap().edges.push((LIGHT, Normal));
        graph
    }
    #[test]
    fn dev_depth_and_shortest_path() {
        let mut graph = clean();
        graph
            .get_mut("garth")
            .unwrap()
            .edges
            .push(("inkson", Development));
        assert_eq!(evaluate(&graph).unwrap()["status"], "passed");
        graph
            .get_mut("garth")
            .unwrap()
            .edges
            .push(("inkson", Build));
        assert_eq!(
            evaluate(&graph).unwrap()["violations"][0]["path"],
            json!([LIGHT, "garth", "inkson"])
        );
        graph
            .get_mut(LIGHT)
            .unwrap()
            .edges
            .push(("inkson", Development));
        assert_eq!(
            evaluate(&graph).unwrap()["violations"][0]["path"],
            json!([LIGHT, "inkson"])
        );
    }
    #[test]
    fn boundaries() {
        for (owner, target) in [
            (LIGHT, ROOT),
            (LIGHT, "coland-storage"),
            (ROOT, "glory-core"),
            (ROOT, "sapid"),
            (ROOT, "dioxus-core"),
            (RUNNER, LIGHT),
            (RUNNER, "coauth-backend"),
            (RUNNER, "inkson"),
        ] {
            let mut graph = clean();
            graph
                .get_mut(owner)
                .unwrap()
                .edges
                .push((target, Development));
            assert_eq!(evaluate(&graph).unwrap()["status"], "failed");
        }
    }
    #[test]
    fn target_ownership() {
        let mut graph = clean();
        graph.get_mut(LIGHT).unwrap().bins.remove("cotest-wire");
        assert_eq!(
            evaluate(&graph).unwrap()["missing_binaries"],
            json!(["cotest-wire"])
        );
        graph.get_mut(CLIENT).unwrap().tests.clear();
        assert_eq!(evaluate(&graph).unwrap()["vacuous"], true);
        graph.get_mut(ROOT).unwrap().tests.insert(PUSH);
        assert!(evaluate(&graph).is_err());
        assert!(evaluate(&Graph::new()).is_err());
        let mut duplicate = clean();
        duplicate.insert(
            "duplicate",
            Package {
                name: LIGHT,
                ..Default::default()
            },
        );
        assert!(evaluate(&duplicate).is_err());
    }
}
