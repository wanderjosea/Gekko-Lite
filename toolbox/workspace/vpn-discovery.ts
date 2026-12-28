import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { workspaceDir } from "./base.ts";
import { parseImageDefaults } from "./containers.ts";
import { CONTAINER_ID, type Run, inspectNamed } from "./docker.ts";
import { ipv4Int } from "./egress.ts";
import { netName } from "./exec.ts";
import { netAttachOk, rulesetValid } from "./operator.ts";
import { t } from "../panel/i18n.ts";
import { ovpnDevOk, ovpnDirectivesSafe, parseOvpnRemotes, readLastOvpn, validateOvpnPath } from "./vpn.ts";

const OVPN_MAX_BYTES = 256 * 1024;
const IPV4_TOKEN = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const safeLabel = (text: string): string => text.replace(/[\x00-\x1f\x7f-\x9f]/g, "?");

export type OvpCandidate = { path: string; sha256: string; primaryRemote: string; mtimeIso: string; label: string };

function realOrResolved(path: string): string {
  try { return realpathSync(path); } catch { return resolve(path); }
}

function displayPath(path: string, homeDir: string): string {
  const home = resolve(homeDir), full = resolve(path);
  return full === home ? "~" : full.startsWith(home + sep) ? "~/" + relative(home, full) : full;
}

function listOvpn(dir: string): string[] {
  try {
    return readdirSync(dir, { withFileTypes: true }).filter((entry) => entry.isFile() && entry.name.toLowerCase().endsWith(".ovpn"))
      .map((entry) => join(dir, entry.name)).sort((a, b) => a.localeCompare(b));
  } catch { return []; }
}

export function discoverOvpnCandidates(input: {
  root: string; ws: string; homeDir: string; activeOvpn?: string | null; maxFiles?: number;
}): OvpCandidate[] {
  const maxFiles = input.maxFiles ?? 64;
  if (!Number.isInteger(maxFiles) || maxFiles < 0) return [];
  const last = readLastOvpn(input.root);
  const ordered = [
    ...(input.activeOvpn ? [input.activeOvpn] : []), ...(last ? [last] : []),
    ...listOvpn(join(input.homeDir, "vpn")), ...listOvpn(join(input.homeDir, ".ovpn")),
    ...listOvpn(join(input.homeDir, "Downloads")), ...listOvpn(join(input.homeDir, "Descargas")), ...listOvpn(input.homeDir),
  ];
  const wsReal = realOrResolved(workspaceDir(input.root, input.ws));
  const seenPath = new Set<string>(), seenHash = new Set<string>(), out: OvpCandidate[] = [];
  let scanned = 0;
  for (const path of ordered) {
    const full = resolve(path), real = realOrResolved(full);
    if (safeLabel(full) !== full) continue;
    if (seenPath.has(real)) continue;
    seenPath.add(real);
    if (scanned++ >= maxFiles || (real + sep).startsWith(wsReal + sep)) continue;
    let fd: number;
    try { fd = openSync(full, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); } catch { continue; }
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size > OVPN_MAX_BYTES) continue;
      const bytes = readFileSync(fd);
      if (bytes.length > OVPN_MAX_BYTES) continue;
      const text = bytes.toString("utf8");
      const safe = ovpnDirectivesSafe(text), remotes = parseOvpnRemotes(text);
      if (!safe.ok || !ovpnDevOk(text) || remotes.length === 0) continue;
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      if (seenHash.has(sha256)) continue;
      seenHash.add(sha256);
      const remote = remotes[0], primaryRemote = `${remote.host}:${remote.port}/${remote.proto}`;
      const isActive = input.activeOvpn ? real === realOrResolved(input.activeOvpn) : false;
      const isLast = last ? real === realOrResolved(last) : false;
      const mtimeIso = stat.mtime.toISOString(), flags = isActive ? t(" [activa]") : isLast ? t(" [última]") : "";
      out.push({ path: full, sha256, primaryRemote: safeLabel(primaryRemote), mtimeIso,
        label: safeLabel(`${displayPath(full, input.homeDir)} · remote ${primaryRemote} · ${mtimeIso.slice(0, 16).replace("T", " ")}${flags}`) });
    } finally { closeSync(fd); }
  }
  return out;
}

export function extractNftEth0RemoteIps(rulesetText: string): string[] {
  const ips = new Set<string>();
  for (const match of rulesetText.matchAll(/oifname\s+"eth0"[^;\n]*\bip\s+daddr\s+((?:\d{1,3}\.){3}\d{1,3})\b[^;\n]*\baccept\b/g)) {
    if (ipv4Int(match[1]) !== null) ips.add(match[1]);
  }
  return [...ips].sort();
}

export type ReconnectVpnResult =
  | { ok: true; netId: string; vpnIp: string }
  | { ok: false; needsRecreate: boolean; reason: string };

const waitDefault = (ms: number) => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); };

export function reconnectWorkspaceVpn(input: {
  root: string; ws: string; image: string; ovpn: string; run: Run; maxWaitMs?: number; pollMs?: number; wait?: (ms: number) => void;
}): ReconnectVpnResult {
  const net = inspectNamed(input.run, netName(input.ws));
  if (!net || !CONTAINER_ID.test(net.entry.Id ?? "") || net.entry.State?.Running !== true) {
    return { ok: false, needsRecreate: true, reason: "net_missing" };
  }
  const netId = net.entry.Id!, wsDir = workspaceDir(input.root, input.ws);
  const imageResult = input.run("docker", ["image", "inspect", "--format", "{{.Id}}\t{{json .Config}}", input.image]);
  const image = parseImageDefaults(imageResult.out);
  if (imageResult.code !== 0 || !netAttachOk(net.entry, image, wsDir, input.ovpn)) {
    return { ok: false, needsRecreate: true, reason: "net_mismatch" };
  }
  const nftBefore = input.run("docker", ["exec", netId, "nft", "list", "ruleset"]);
  if (!rulesetValid(nftBefore, true, "scope")) return { ok: false, needsRecreate: false, reason: "ruleset_invalid" };
  let valid: string;
  try { valid = validateOvpnPath(wsDir, input.ovpn); }
  catch { return { ok: false, needsRecreate: true, reason: "ovpn_invalid" }; }
  let fd: number;
  try { fd = openSync(valid, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch { return { ok: false, needsRecreate: true, reason: "ovpn_invalid" }; }
  let bytes: Buffer;
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > OVPN_MAX_BYTES) return { ok: false, needsRecreate: true, reason: "ovpn_invalid" };
    bytes = readFileSync(fd);
    if (bytes.length > OVPN_MAX_BYTES) return { ok: false, needsRecreate: true, reason: "ovpn_invalid" };
  } finally { closeSync(fd); }
  const text = bytes.toString("utf8"), safe = ovpnDirectivesSafe(text);
  if (!safe.ok || !ovpnDevOk(text) || parseOvpnRemotes(text).length === 0) {
    return { ok: false, needsRecreate: true, reason: "ovpn_invalid" };
  }
  const hostSha = createHash("sha256").update(bytes).digest("hex");
  const mountedSha = input.run("docker", ["exec", netId, "sha256sum", "/vpn/target.ovpn"]);
  if (mountedSha.code !== 0 || mountedSha.out.trim().split(/\s+/)[0] !== hostSha) {
    return { ok: false, needsRecreate: true, reason: "ovpn_changed" };
  }
  const nftIps = new Set(extractNftEth0RemoteIps(nftBefore.out));
  for (const remote of parseOvpnRemotes(text)) {
    if (ipv4Int(remote.host) !== null) {
      if (!nftIps.has(remote.host)) return { ok: false, needsRecreate: true, reason: "remote_ip_rotated" };
      continue;
    }
    const resolved = input.run("getent", ["ahostsv4", remote.host]);
    const ips = [...new Set((resolved.out.match(IPV4_TOKEN) ?? []).filter((ip) => ipv4Int(ip) !== null))];
    if (resolved.code === 0 && ips.length > 0 && !ips.some((ip) => nftIps.has(ip))) {
      return { ok: false, needsRecreate: true, reason: "remote_ip_rotated" };
    }
  }
  input.run("docker", ["exec", netId, "pkill", "-TERM", "-x", "openvpn"]);
  const wait = input.wait ?? waitDefault, pollMs = input.pollMs ?? 100, stopDeadline = Date.now() + 2000;
  while (Date.now() < stopDeadline && input.run("docker", ["exec", netId, "pgrep", "-x", "openvpn"]).code === 0) wait(pollMs);
  if (input.run("docker", ["exec", netId, "pgrep", "-x", "openvpn"]).code === 0) {
    input.run("docker", ["exec", netId, "pkill", "-KILL", "-x", "openvpn"]);
  }
  const started = input.run("docker", ["exec", "-d", netId, "openvpn", "--config", "/vpn/target.ovpn", "--script-security", "1", "--log", "/tmp/openvpn.log"]);
  if (started.code !== 0) return { ok: false, needsRecreate: false, reason: "openvpn_start_failed" };
  const deadline = Date.now() + (input.maxWaitMs ?? 10_000);
  let vpnIp = "";
  while (Date.now() <= deadline) {
    const addr = input.run("docker", ["exec", netId, "ip", "-4", "-o", "addr", "show"]);
    const match = addr.code === 0 ? /\btun\S*\s+inet\s+((?:\d{1,3}\.){3}\d{1,3})(?=\/|\s)/.exec(addr.out) : null;
    if (match && ipv4Int(match[1]) !== null) { vpnIp = match[1]; break; }
    wait(pollMs);
  }
  if (!vpnIp) return { ok: false, needsRecreate: false, reason: "vpn_timeout" };
  const nftAfter = input.run("docker", ["exec", netId, "nft", "list", "ruleset"]);
  return rulesetValid(nftAfter, true, "scope") ? { ok: true, netId, vpnIp }
    : { ok: false, needsRecreate: false, reason: "ruleset_invalid_after" };
}

export function commentOutHitlEnvOvpn(input: { repoRoot: string; profileDir: string; credEnv: string; hitlEnv: string }): unknown {
  const out = execFileSync("python3", ["-I", "-B", join(input.repoRoot, "tools/setup_profile.py"), "comment-hitl-ovpn",
    input.profileDir, input.credEnv, input.hitlEnv], { input: "{}", encoding: "utf8", maxBuffer: 1024 * 1024 });
  return JSON.parse(out);
}
