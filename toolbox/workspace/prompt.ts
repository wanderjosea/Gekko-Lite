// Bloque del prompt del modelo sobre su workspace (en inglés: el prompt base también).
import type { EgressMode } from "./base.ts";
import { type ExecMode, toolboxName } from "./exec.ts";

export function pendingWorkspacePrompt(name: string): string {
  return "Workspace " + name + " starts pending. Only chat and read access to the repository KB are available until the operator activates it with Alt+W.";
}

// `osShells` (spec 059): el enrutamiento de `bash` a shells tmux también rige en `os` (workspace activo + tmux en el host, o
// opt-in headless). Debe decidirse con la MISMA condición que el guard; si no aplica, el texto de `os` no debe contradecirlo.
export function workspacePromptBlock(name: string | null, dir: string | null, mode: ExecMode = "os", container?: string, subagentsEnabled = false, egress: EgressMode = "scope", osShells = false): string {
  if (name === null || dir === null) {
    return `## Workspace

No workspace is set for this session. Do not create engagement directories. If the task needs one, ask the operator.
`;
  }
  const box = container ?? toolboxName(name);
  const shells = `- Where things run depends on the execution mode, and the operator can change it while Pi is open:
  - mode \`os\`: \`session_*\` shells are born on this host and start in the workspace directory. The \`bash\` tool runs at the repository root on the host, so use the absolute path or \`cd\` first.${osShells ? ` Anything that goes against a host in scope goes through \`session_new\`/\`session_send\` here too: the guard blocks a \`bash\` command that names an in-scope host in os mode, except registering findings with \`.claude/tools/findings.py\`. Keep \`bash\` for local work (repo, KB, git), and use \`write\`/\`edit\` to create or change a file that names the target.` : ""}
  - mode \`toolbox\`: \`session_*\` shells are born INSIDE the container \`${box}\` (Kali, root, its own network), in the workspace directory, and the \`bash\` tool also runs INSIDE the container (\`kb/\` is not mounted there, apart from the closed host exception for \`.claude/tools/findings.py\`). Native \`grep\` and \`read\` tools run on the HOST with read-only KB access: use \`grep\` on \`kb/README.md\` or \`kb/\` (excluding \`kb/research/\`), then \`read\` on \`kb/<category>/<note>.md\`. Anything that goes against the target goes through a shell (\`session_new\`, then the session tools), never through \`bash\`: the guard blocks a \`bash\` command that names an in-scope host, except registering findings with \`.claude/tools/findings.py\`.
- Mode in force at launch: \`${mode}\`. The result of \`session_new\` ends with \`lugar=os\` or \`lugar=toolbox\`: where that shell was born, and where its commands run.
- If \`session_new\` fails naming a toolbox state (\`levantando\`, \`caída\`), stop and tell the operator. Do not retry elsewhere and do not move the commands to \`bash\`.
- In toolbox mode the container sees only the workspace (read-write; \`exec\`, \`scope.txt\` and \`AUTHORIZATION.md\` are read-only there, and \`.pi-sessions\` is empty) and \`.claude/tools\` (read-only): write artifacts, scripts and loot inside the workspace directory.
- Keep the \`## Estado\` section of \`notes.md\` current. Render redacted CLI/HTTP captures with \`.claude/tools/evidence_shot.py\` into \`screenshots/generated/\`, then attach them with \`.claude/tools/findings.py add|set --screenshot\`.
- The guard counts as always in scope this HOST's own addresses and, in toolbox mode, the container's own address (its tun0 or eth0): a payload or listener may name it, with no change to \`scope.txt\`. The guard refreshes it every few seconds; if it is blocked right after the VPN reconnects, wait and retry once, then tell the operator.
- In toolbox mode the container's network is filtered from outside and you cannot change it: only the IPv4 addresses and ranges in \`scope.txt\` are reachable. Everything else is dropped, DNS and package mirrors included: name a target by IP, by the name the operator gave it in \`scope.txt\` (\`IP  # name\`, already in \`/etc/hosts\`), or put its vhost in \`/etc/hosts\` yourself, and do not \`apt install\`/\`pip install\`/\`git clone\` from there. The VPN, when there is one, is already up and runs outside your container: do not start \`openvpn\`, and do not try to add routes, interfaces or tunnels (\`ligolo-ng\` will not work); pivot through SOCKS (\`chisel\`, \`ssh -D\`). If something you need is unreachable, stop and tell the operator: only they add a host to \`scope.txt\`.
- Toolbox network egress has two modes (the operator can switch live in \`/gekko-policy\`; incompatible with VPN): \`scope\` (default, above: only \`scope.txt\`, no DNS/internet) and \`internet\` (public IPv4 and DNS are reachable from toolbox shells, while private/LAN/Tailscale/metadata/bridge ranges stay blocked unless in \`scope.txt\`). Egress mode in force at launch: \`${egress}\`. Mode \`internet\` does NOT widen authorized scope (\`scope.md\`): use domain names and the container's default DNS (do NOT pass literal DNS server IPs like \`@1.1.1.1\` or \`-r 8.8.8.8\` — the guard still blocks literal IPv4s outside \`scope.txt\`).
- The operator attaches to a toolbox shell with \`docker exec -it ${box} tmux attach -t '=session-name'\` (the \`=\` inside the quotes asks tmux for an exact name match).`;
  return `## Workspace

The operator selected the engagement workspace \`${name}\` for this session: \`${dir}\`
- It is already scaffolded. Do NOT create another engagement tree; work inside this directory.
- Layout: \`scope.txt\` (allowlist the broker loads), \`AUTHORIZATION.md\`, \`notes.md\`, \`scripts/\`, \`canaries/\`, \`loot/\`.
${shells}
- The environment variable \`GEKKO_WORKSPACE_DIR\` holds the workspace path and is available to every command, including those run by subagents.${!subagentsEnabled ? "" : mode === "toolbox" ? `
- The operator enabled the file-only subagents (\`Agent\` tool, one at a time, foreground, only \`subagent_type\`, \`prompt\`, \`description\`): knowledge-curator (writes kb/), content-strategist (writes content/) and code-auditor (read-only). They have no shell.` : `
- Subagents run WITHOUT the guard (operator enabled them with GEKKO_ALLOW_SUBAGENTS=1): put the workspace path in their prompt.`}
`;
}
