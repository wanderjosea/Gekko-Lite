# Gekko-Lite architecture

Gekko-Lite runs an operator-led Pi session, a per-workspace network-isolated Kali
toolbox, a static Go operator bridge, and a local PostgreSQL-backed reporting
application. Pi can continue when the report server is unavailable. Claude Code and Codex use the same contract and files without the Pi extensions. See the
[installation guide](install-update.md) for prerequisites and recovery, and the
[living specification](../specs/SECURITY-GUARDRAILS-SPEC.md) for every proven
guarantee and known limit (`§4`).

## First launch & live configuration

```mermaid
flowchart TB
  Check["./setup.sh --check-only / --doctor"] --> Setup["./setup.sh installs Pi 1.12.0 if needed"]
  Setup --> Profile["tools/setup_profile.py applies profile & private env (0600)"]
  Profile -.->|optional| DB["Local PostgreSQL + operational role"]
  Profile --> Launch["./tools/pi-hitl.sh"]
  Launch -->|GEKKO_WORKSPACE=none| Generic["Generic session (no active engagement)"]
  Launch --> Menu["Workspace menu"]
  Menu --> New["New workspace (CTF / CLIENT)"]
  New --> Pending["Pending session (chat + read-only KB)"]
  Pending -->|Alt+W| Settings["Scope, toolbox/os, scope/VPN/internet & PG activation"]
  Menu --> Settings
  Settings --> Runtime["Contained toolbox session (default)"]
  Runtime -.->|live TUI / CLI without setup.sh| LiveCfg["/gekko-vpn · /gekko-endpoint (tools/gekko-endpoint.sh)"]
```

## Workspace storage activation

The installer prepares a database cluster for one repository root, and each
workspace activates PostgreSQL explicitly (at `Alt+W` creation when empty, or
via reviewed cutover from `Alt+W` / Reports when migrating legacy
`findings.jsonl`). Active ledger writes require PostgreSQL (`postgresql_required`);
there is no silent fallback to JSONL writes.

```mermaid
flowchart TB
  First["First Alt+W summary"] -->|new workspace, no file| Joint["Confirm setup and prepare PostgreSQL"]
  Joint --> Saved["Save active workspace and release lock"]
  First -->|existing file or recovery| Separate["Review one workspace"]
  Later["Alt+W after setup"] --> Separate
  Reports["Reports index"] -->|Migrate now| Separate
  Separate -->|confirm| Verify["Recheck installation, generation, directory and source"]
  Saved --> Verify
  Verify -->|changed| Stop["Keep source and request a new review"]
  Verify -->|unchanged| Cut["Journal and private copy if a file exists"]
  Cut --> Import["Transaction and import receipt"]
  Import --> Read["Verify active ledger and current counts"]
```

## Runtime (`toolbox` by default)

```mermaid
flowchart TB
  subgraph Host["Operator host"]
    Start["tools/pi-hitl.sh"] --> Pi["Pi 1.12.0 + TS extensions (jiti)"]
    Pi -->|tool_call / tool_result / session_compact| Guard["toolbox/gekko-guard.ts + toolbox/guard/*"]
    Pi -->|inference| Endpoints["Any provider configured in Pi (/gekko-endpoint)"]
    Pi --> Coord["gekko-coord.ts -> coord.py"]
    Guard -->|LOCAL_TOOLS confined| LocalFS["read/grep kb/ + read/write/edit <ws>"]
    Guard -->|closed execFile exception| CLI["findings.py (--screenshot, --quote-file)"]
    Guard -.->|--dangerously-skip-containment only| HostShell["Host bash / tmux (os mode, no egress filter)"]
    Guard -.->|opt-in| Notify["Telegram approval & notify daemon"]
    OpCLI["tools/gekko-op.sh -> gekko-op-go (FD 3 token)"] -->|SOCKS5 / HTTP CONNECT / forward / browser| Net
    Start -.->|loopback 127.0.0.1:4355| Web["findings_web.py + findings_web_pkg/*"]
    CLI --> Core["findings_pkg/* (ledger, media, images, report)"]
    Web --> Core
    Web -.->|isolated container| PDF["WeasyPrint PDF engine"]
  end

  subgraph Docker["Per-workspace Docker containment"]
    Box["gekko-tb-<ws> (bash, !cmd, session_* tmux, evidence_shot.py)"] -->|shared netns, no NET_ADMIN| Net["gekko-net-<ws> (nftables @scope / OpenVPN / internet)"]
  end

  Guard -->|toolbox bash & session_*| Box
  Guard -.->|checkToolbox nft drift watch + /gekko-vpn| Net

  subgraph Storage["Workspace & local database"]
    WS["engagements/<ws>/ (scope.txt, notes.md ## Estado, screenshots/, evidencia/)"]
    PG[("Local PostgreSQL via Unix socket")]
    KB["Sample kb/ (sealed by kb_manifest.py)"]
  end

  Box -->|rw <ws>, ro .claude/tools| WS
  Core -->|atomic rows + outbox effects| PG
  Core -->|O_NOFOLLOW + SHA-256 gallery| WS
  Coord --> PG
  LocalFS --> KB
```

## Ownership and boundaries

| Layer / Module | Path | Responsibility |
| --- | --- | --- |
| Installer & profile writer | `setup.sh`, `tools/setup_profile.py`, `tools/setup_onboarding.py` | Verifies toolchain (`Pi 1.12.0`, Node 22+, tmux, Pillow, Go/Docker), initializes local PostgreSQL, and acts as the single lock-protected writer for `models.json` and declarative env files. |
| HITL launcher | `tools/pi-hitl.sh` | Sanitizes inherited env without `eval`/`source`, seals `kb_manifest.py` (warning in the banner if notes are flagged/omitted), starts/attaches the Reports module, and launches Pi in `toolbox` mode by default. |
| Guard kernel & submodules | `toolbox/gekko-guard.ts`, `toolbox/guard/*` | Thin in-process hook kernel (~430 LOC) plus focused modules: `decide.ts`, `scope.ts`, `exec-control.ts` (nftables drift watch), `tui-host.ts` (`[GEKKO · POST-COMPACT]` continuity anchor), `tui-vpn.ts` (`/gekko-vpn`), `tui-endpoint.ts` (`/gekko-endpoint`), `tui-report.ts` (`/gekko-report`), `operator-tools.ts`, `source-contracts.ts`. |
| Panel & TUI sidebar | `toolbox/gekko-panel.ts`, `toolbox/panel/*`, `toolbox/gekko-sidebar.mjs` | Admission modes (`DEFAULT` / `AGGRESSIVE`), bruteforce/change classification, sanitized `panel.json` mirror, and out-of-process tmux sidebar rail. |
| Workspace & container engine | `toolbox/gekko-workspace.ts`, `toolbox/workspace/*` | Scaffolds `engagements/<ws>/` (including `notes.md` `## Estado`), enforces `LOCAL_TOOLS` path bounds, parses closed `findings.py` host exceptions (`bash-exec.ts`), and manages `gekko-net-<ws>` / `gekko-tb-<ws>`, `.ovpn` whitelisting (`vpn.ts`, `vpn-discovery.ts`), and endpoint probing (`endpoints.ts`). |
| Coordination | `toolbox/gekko-coord.ts`, `.claude/tools/coord.py` | A task board and a mailbox between Pi sessions of the same workspace. Results reach the model fenced as untrusted data and carry no authority over scope, mode or egress. |
| Telegram | `toolbox/gekko-telegram-approval.ts`, [`docs/telegram.md`](telegram.md) | Optional per-workspace alerts and approvals relayed through one daemon per user. |
| Static Go operator bridge | `tools/gekko-op.sh`, `tools/gekko-op-bin.sh`, `tools/gekko-op-go/*` | Zero-dependency static Go binary (`CGO_ENABLED=0`, policy token over FD 3, clean `ps`) providing same-UID `SOCKS5`, `HTTP/1.1 CONNECT` (`--http-port`), multi-port TCP `forward`, and disposable Chromium `browser` over `gekko-net-<ws>`. |
| Evidence renderer | `.claude/tools/evidence_shot.py` | Pure-Python + `Pillow` terminal/HTTP → PNG card renderer (`<= 2400x4000`, `<= 5 MiB`, zero metadata chunks, provenance footer, secret redaction active by default, zero network/subprocesses). |
| Findings domain & ledger | `.claude/tools/findings.py`, `.claude/tools/findings_pkg/*` | Auditable PostgreSQL spine, quote/corroboration enforcement, transactional outbox (`effects.py`) for `evidencia/` and `galeria.jsonl` (`via: "web" | "cli"`), CVSS 3.1/4.0 scoring, and Markdown/HTML projections. Every change to a finding records a history event (fields, revision, local seal, session); `findings.py history` shows it and `migration backup`/`restore` copy it to an isolated database. |
| Report web server & PDF | `.claude/tools/findings_web.py`, `.claude/tools/findings_web_pkg/*`, `toolbox/pdf/*` | Loopback web UI (`127.0.0.1:4355`), host map, attack graph, ATT&CK/OWASP coverage matrix, gallery, editorial builder, and isolated 1-click PDF export. This edition keeps no network record, so no address is tagged as the operator's side. |

## How to develop in Gekko-Lite (modular rules & invariants)

1. **Two speeds split by the trust boundary (`specs/SECURITY-GUARDRAILS-SPEC.md` §1):**
   - **Inside the trust boundary → spec-first (`/spec-new`):** `spec.md` → `plan.md` → `tasks.md` → implementation + `REQ-<AREA>-<NNN>` in `specs/guardrails/<area>.md` + executed selftest case (`req("REQ-…")` or `ok("REQ-…", …)`). Keep `.githooks/trust-boundary.txt` and `SECURITY-GUARDRAILS-SPEC.md` §1 1:1 identical. Tightening bugfixes may land code-first only with failing test + fix + REQ in the same commit; loosening always requires a spec and operator approval.
   - **Outside the boundary (`kb/`, prompts, `docs/`) → explore directly**, adding tests wherever new logic appears.
   - This edition ships only `specs/_template/` and the living spec; see [`specs/README.md`](../specs/README.md).
2. **Strict package DAG (no monoliths, no inverted imports):**
   - Keep `toolbox/gekko-guard.ts` as the thin registration/hook kernel; place new guard, workspace, or panel logic in focused modules under `toolbox/guard/`, `toolbox/workspace/`, or `toolbox/panel/`, and shared types in `toolbox/types/`.
   - `.claude/tools/findings_pkg/*` is the storage/domain layer and **must never import** from `findings_web_pkg/*` (the HTTP/view layer imports `findings_pkg`, one-way).
   - `toolbox/gekko-coord.ts` shares pure formatting via `toolbox/guard/coord-format.ts` rather than importing `gekko-guard.ts`, and `toolbox/workspace/onboarding.ts` must not be imported back by lower-level menu helpers.
3. **`jiti` / CommonJS live-reload invariant in `toolbox/`:**
   - Pi loads TypeScript extensions through `jiti` (`moduleCache: false` on `/reload`), which compiles ESM exports to CJS properties and copies primitives by value.
   - **Never write `export let`, `export var`, or `export { x }` where `x` is a `let`** anywhere in `toolbox/` (enforced by `source-contracts.ts` and a real `createJiti` test). Mutate `const` state objects/arrays *in-place*, and store cross-reload singletons (`GuardHostState`, `GuardExecState`) on `globalThis[Symbol.for(...)]`.
4. **Single-writer & FD-safe I/O discipline:**
   - Never use `eval`, `.` or `source` on configuration files. Profile/provider writes go exclusively through `tools/setup_profile.py` under `.gekko-profile.lock`.
   - Workspace file readers/writers in Python use `io_safe.web_open` (`O_NOFOLLOW`, owner checks, control-file name + `(st_dev, st_ino)` refusal); ledger + attachment writes stage together through `effects.py` under `_locked(ledger)`.
   - Never pass secrets, tokens, or inline scripts in `argv` (visible in `ps`); pass secrets via inherited FDs (`FD 3` in `gekko-op-go`), `stdin`, or `0600` files.
5. **Canonical vectors & verification gates:**
   - Cross-module security vectors (IPv4 obfuscation, DoS/destructive commands, injection/redaction patterns) live in `toolbox/vectors/*.json` so TypeScript, Python, and future Go binaries validate against the exact same corpus.
   - While iterating run `bash tools/check.sh --changed` (only the affected suites). Run the fast gate via `bash tools/check.sh` (`shellcheck` + `.githooks/test.sh` + `GEKKO_GUARD_SELFTEST=1` + `ws-test.sh`), plus `bash tools/report-test.sh`, `bash tools/tui-test.sh`, and `bash tools/toolbox-test.sh` (`0 SKIP`) serially (one heavy suite at a time).

## Language boundaries: TypeScript, Python and Go

Each runtime is used where it fits best, with clean process/JSON/PostgreSQL seams:
- **TypeScript (`toolbox/`)** runs in process inside Pi (extension API, TUI overlays, `/reload`). Pure policy corpora live in `toolbox/vectors/*.json` so other runtimes can share them.
- **Python + PostgreSQL (`.claude/tools/`)** owns the auditable ledger and file outbox (`findings_pkg`), the evidence cards (`evidence_shot.py`) and report rendering (`findings_web_pkg`). External tools integrate through `findings.py` or PostgreSQL, not through internal views.
- **Go (`tools/gekko-op-go/`, `CGO_ENABLED=0`)** owns standalone network binaries (`SOCKS5`, `HTTP/1.1 CONNECT`, TCP forwarders, FD-authenticated helpers). New network proxies or host-side daemons belong here, built static with the standard library.
