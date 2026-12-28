# Using Gekko with Pi

> Status: agent-harness runbook. Pi uses its native tools; Gekko does not insert a
> gateway of its own.

## Configuration

Follow the [first install guide](../install-update.md#first-install). Run
`./setup.sh` from the repository root, or add any provider later with `/gekko-endpoint`
(or `tools/gekko-endpoint.sh`) inside Pi. A Pi provider entry in `models.json` for an
OpenAI-compatible endpoint looks like this:

```json
{
  "baseUrl": "http://<endpoint-host>:<port>/v1",
  "apiKey": "${GEKKO_PROVIDER_KEY}",
  "api": "openai-completions"
}
```

**Important:** Pi does **not** interpolate environment variables in `baseUrl` (only
in `apiKey` and headers). `baseUrl` must be a **literal URL**: a `${GEKKO_LLM_URL}`
there stays unresolved and Pi fails with "url invalid". The key can stay as a
`${GEKKO_PROVIDER_KEY}` placeholder (interpolated at runtime, never written to the
file). `GEKKO_PROVIDER_KEY` defaults to `GEKKO_LLM_KEY`.

The model id is whatever your endpoint serves (`GEKKO_MODEL`, `<model-id>`).

The launcher reads credentials from `.gekko-state/env` (0600, ignored by Git) when missing from the environment.

## HITL

Start Pi from the repo root so it discovers `AGENTS.md` and the rest of the project
context:

```bash
./tools/pi-hitl.sh
```

Pi keeps `bash`, `read`, `edit` and `write`; HITL means the operator is present, not
that Pi asks for confirmation before every tool call. The operator talks to the model
and can open another terminal on the same machine. The launcher loads
`toolbox/shell-session.ts` for persistent tmux sessions.

## One launcher, two shell modes

`tools/pi-hitl.sh` keeps Pi, the guard and the report module on the host. Each
workspace stores its shell mode in `engagements/<name>/exec`: `toolbox` (the default) or
`os`. `os` runs `bash` on the host with no container and no egress filter, so it
requires `--dangerously-skip-containment` on the launcher's own command line (never from
the environment, tmux or a `.env` file).

In toolbox mode `bash`, `!command` and the persistent `session_*` shells run inside
`gekko-tb-<name>`. Only the workspace (writable) and `.claude/tools/` (read-only) are
mounted, at their absolute host paths. Pi itself and its read tools stay on the host;
the guard blocks from `bash` the commands that name scope hosts, except an isolated
invocation of the ledger CLI (`findings.py`), which runs on the host without a shell.
The model's container has no network of its own and no `NET_ADMIN`: it joins the
network namespace of a sidecar `gekko-net-<name>` whose nftables filter drops everything
except loopback and the IPv4/CIDR entries of `scope.txt` (optionally a VPN per workspace,
or a public-internet egress that still blocks private ranges and IPv6). See
[`pi-hitl.md`](../pi-hitl.md) §5 and the `REQ-EGR-*` requirements in
[`specs/guardrails/workspace.md`](../../specs/guardrails/workspace.md).

Build the image: `make -C toolbox build`. To attach:
`docker exec -it gekko-tb-<name> tmux attach`. The containers stay up when Pi exits;
stop them with `/gekko-toolbox off` or delete them with
`docker rm -f gekko-tb-<name> gekko-net-<name>`.

## OS mode

In `os` mode the persistent shells are also born on the host and have the operator
user's privileges. The guard is a pattern filter, not a containment barrier; the
operator must keep supervision and an explicit scope.

## Security limits

Native tool output reaches Pi directly. It does not automatically go through the
quarantine path. Treat banners, pages and target files as hostile data; use the
sanitizer deliberately when the workflow requires it. General immunity to prompt
injection is not claimed.

In pentesting the local model may need to see and use credentials. The operator
controls that decision. Secrets are not committed, do not enter the KB and are not
published in shared transcripts.

## Updating Pi

1. Change `PI_VERSION` (currently 1.12.0) in `toolbox/Dockerfile.pi` and
   `tools/setup-pi-lock.json`.
2. Rebuild the image.
3. Verify discovery of `AGENTS.md` and the native tools.
4. Test with and without `shell-session.ts`.
5. Run a smoke test against your model before adopting the version.
