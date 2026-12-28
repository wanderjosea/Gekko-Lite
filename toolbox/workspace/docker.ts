// Docker inyectable: ejecutar, inspeccionar por nombre y validar el ID.
import { execFileSync } from "node:child_process";
import { CliError } from "./base.ts";

export type InspectEntry = {
  Id?: string; Image?: string; NetworkSettings?: { Networks?: Record<string, unknown> };
  Config?: { Cmd?: string[] | null; Entrypoint?: string[] | null; User?: string };
  HostConfig?: {
    NetworkMode?: string; Privileged?: boolean; Init?: boolean; CapAdd?: string[]; CapDrop?: string[] | null; PidMode?: string; IpcMode?: string; UsernsMode?: string;
    Devices?: { PathOnHost: string; PathInContainer: string; CgroupPermissions: string }[]; SecurityOpt?: string[] | null; DeviceCgroupRules?: string[] | null;
    PortBindings?: Record<string, unknown> | null; PublishAllPorts?: boolean; ExtraHosts?: string[] | null; Dns?: string[] | null;
    DeviceRequests?: unknown[] | null; RestartPolicy?: { Name?: string };
  };
  State?: { Running?: boolean };
  Mounts?: { Type?: string; Source?: string; Destination?: string; RW?: boolean; Propagation?: string }[];
};

export function parseInspect(json: string): InspectEntry | null {
  try {
    const parsed = JSON.parse(json);
    return Array.isArray(parsed) && parsed.length === 1 && typeof parsed[0] === "object" && parsed[0] !== null ? parsed[0] : null;
  } catch {
    return null;
  }
}

export type RunResult = { code: number; out: string; err: string }; // code 127 + err "ENOENT" = el programa no existe
export type Run = (file: string, args: string[]) => RunResult;

export const realRun: Run = (file, args) => {
  try {
    return { code: 0, out: execFileSync(file, args, { timeout: 120_000, encoding: "utf-8", stdio: ["ignore", "pipe", "pipe"] }), err: "" };
  } catch (e) {
    const failure = e as NodeJS.ErrnoException & { status?: number | null; stdout?: string; stderr?: string };
    if (failure.code === "ENOENT") return { code: 127, out: "", err: "ENOENT" };
    return { code: failure.status ?? 1, out: failure.stdout ?? "", err: (failure.stderr || failure.message || "").trim() };
  }
};

export const firstLine = (text: string) => text.trim().split("\n")[0];
export const CONTAINER_ID = /^[0-9a-f]{64}$/;

export function requireContainerId(id: string, source: string): string {
  if (!CONTAINER_ID.test(id)) throw new CliError(`${source} no devolvió un ID de contenedor`);
  return id;
}

// `docker inspect` por nombre: la entrada y su JSON, o null si no existe. Cualquier otra falla es CliError.
export function inspectNamed(run: Run, name: string): { entry: InspectEntry; raw: string } | null {
  const inspected = run("docker", ["inspect", "--type", "container", name]);
  if (inspected.code !== 0) {
    if (/no such (object|container)/i.test(inspected.err)) return null;
    throw new CliError(`docker inspect ${name} falló: ${firstLine(inspected.err)}`);
  }
  const entry = parseInspect(inspected.out);
  if (entry === null) throw new CliError(`no se entiende la salida de 'docker inspect ${name}'`);
  return { entry, raw: inspected.out };
}
