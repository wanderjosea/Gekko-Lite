# Gekko-Lite architecture

Gekko-Lite runs an operator-led Pi session and a local reporting application. They share
workspace files and, for ledger writes and multi-session coordination, a local PostgreSQL
database. The report server can be unavailable while Pi continues. This map covers the
Pi HITL path; Claude Code and Codex use the same contract and files without the Pi
extensions.

## First launch

```mermaid
flowchart TB
  Check["./setup.sh --check-only"] --> Setup["./setup.sh installs Pi if needed"]
  Setup --> Version{"Pi 1.12.0 on PATH?"}
  Version -->|Yes| Profile["Apply profile and private env"]
  Version -->|No| Stop["Check npm prefix and PATH, then retry"]
  Profile --> Launch["./tools/pi-hitl.sh"]
  Launch -->|GEKKO_WORKSPACE=none| Generic["Generic session"]
  Launch --> Menu["Workspace menu"]
  Menu --> Session["Create or open workspace"]
  Session --> Activate["Activate ledger for this workspace"]
  Init["Local PostgreSQL schema"] --> Activate
  Activate --> Writes["Ledger writes enabled"]
```

## Runtime

```mermaid
flowchart TB
  subgraph Host["Operator host"]
    Start["tools/pi-hitl.sh"] --> Pi["Pi + TypeScript extensions"]
    Pi --> Provider["Configured model provider (local or remote)"]
    Pi -->|tool events| Guard["gekko-guard"]
    Pi --> Coord["gekko-coord (tasks and mailbox)"]
    Guard --> Bash["Host Bash"]
    Guard -.->|opt-in per workspace| Notify["Local notification daemon"]
    Guard -->|os mode| Local["Host tmux"]
    Start -.->|optional start or attach| Web["Python report server on loopback"]
    CLI["findings.py"] --> Core["findings_pkg"]
    Web -->|edits| Core
    Web --> Views["Coverage and exploration views"]
    Op["tools/gekko-op.sh"] -.->|SOCKS5 on 127.0.0.1| OpBox
  end
  Notify -.-> Telegram["Telegram API"]
  subgraph Docker["Toolbox mode per workspace"]
    Box["gekko-tb / tmux"] -->|shares network namespace| Net["gekko-net / nftables egress filter"]
    OpBox["gekko-op (operator CLI)"] -->|shares network namespace| Net
  end
  Guard -->|toolbox mode| Box
  subgraph Files["Local workspace"]
    Scope["scope.txt"]
    Log["Pi session records"]
    Evidence["Evidence files"]
  end
  DB[("PostgreSQL (ledger, history, coordination)")]
  Guard -->|reads| Scope
  Views -->|reads| Scope
  Views -->|reads| Log
  Core -->|checks quote| Evidence
  Core -->|reads and writes| DB
  Coord -->|via coord.py| DB
  Web -->|reads| KB["Sample KB (kb/)"]
```

Arrows identify calls, dependencies and file access. A read arrow points to the source.
The provider box represents configuration on the host; inference may run elsewhere.

## Ownership and boundaries

| Component | Responsibility |
| --- | --- |
| Launcher (`tools/pi-hitl.sh`) | Picks the workspace, drops inherited variables it does not trust, registers the coordination session, attaches the report module when enabled and starts Pi with the model and extensions. |
| Guard (`toolbox/gekko-guard.ts`) | Handles Pi tool calls and results in process: scope, DoS, destructive, harness self-edit and session limits before a call; sanitizing and fencing after it. Other clients do not inherit these hooks, and it is not containment. |
| Workspace (`toolbox/gekko-workspace.ts`) | Selects host or container tmux. Pi and host `bash` stay on the host. In toolbox mode the model's container joins the network sidecar, whose nftables filter allows only loopback and `scope.txt` (or the optional `internet` egress). |
| [Telegram](telegram.md) | Optional per-workspace alerts. One daemon per user relays eligible replies to the originating TUI through a private local channel. |
| Operator access (`tools/gekko-op.sh`) | Attaches native host tools through a loopback-only, same-UID SOCKS5 bridge, and an isolated CLI container, to the sidecar's network without adding egress. |
| CLI and web editor (`findings.py`, `findings_web_pkg/`) | Share Python validation for status changes. The web form passes an expected row fingerprint to detect stale edits. |
| Ledger (`findings_pkg/ledger.py`, `postgres.py`) | Writes need a workspace active on PostgreSQL; JSONL stays readable for import checks. A transition to `confirmed` requires a corroboration description and a quote found verbatim in the artifact; human review decides whether the second signal is independent. |
| Coordination (`toolbox/gekko-coord.ts`, `coord.py`) | A task board and a mailbox between Pi sessions of the same workspace. Their results reach the model fenced as untrusted data and carry no authority over scope, mode or egress. |
| Analysis views (`findings_web_pkg/analysis_views.py`) | Combine scope, recorded commands and findings for coverage, map, graph and matrix. This edition keeps no network record, so no address is tagged as the operator's side. |

For tested guarantees and their limits, read the
[living specification](../specs/SECURITY-GUARDRAILS-SPEC.md).

## What survives an edit?

On PostgreSQL every change to a finding records a history event with its fields, its
revision, a local seal and the session that made it; `findings.py history` shows it, and
`migration backup`/`restore` copy it to an isolated database. Evidence files stay
separate on disk and are referenced by path and hash.
