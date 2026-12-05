import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

export async function importAtIssuingStation(station: string, delegation: string) {
  const topologyPath = process.env.COTEST_TOPOLOGY_PATH;
  const custody = process.env.COTEST_PROVISION_CUSTODY_ROOT;
  if (!topologyPath || !custody) throw new Error("Private admission needs the issuing Station operator");
  const topology = JSON.parse(await readFile(topologyPath, "utf8")) as {
    servers: { coland: { public_url: string; control?: {
      kind: string; executable_path?: string; config_path?: string; working_directory?: string;
    } } }[];
  };
  const control = topology.servers.find(server => new URL(server.coland.public_url).origin === new URL(station).origin)?.coland.control;
  if (control?.kind !== "process" || !control.executable_path || !control.config_path) {
    throw new Error("Private admission needs the runner-owned issuing Station process");
  }
  const directory = await mkdtemp(path.join(custody, "join-"));
  try {
    const file = path.join(directory, "delegation.json");
    await writeFile(file, delegation, { flag: "wx", mode: 0o600 });
    const { stdout } = await promisify(execFile)(control.executable_path, [
      "mls-join", "import-delegation", file, "--config", control.config_path, "--no-env-overrides",
    ], { cwd: control.working_directory, encoding: "utf8", windowsHide: true });
    return JSON.stringify(JSON.parse(stdout));
  } finally { await rm(directory, { recursive: true, force: true }); }
}

