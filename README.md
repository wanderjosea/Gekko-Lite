# Gekko-Lite

An opinionated workspace for AI-assisted red-teaming and security auditing.
It turns a general coding assistant into an **auditable, reproducible** security
operator: every finding is traceable to a command, payload or artifact, and
the report is generated from that record instead of being retyped.

> **Disclaimer.** Gekko-Lite is a reduced edition. For security reasons it does
> **not** include the full set of offensive techniques, payloads and skills of the
> complete (private) version. It ships the framework, the guardrails, the
> reporting and only a few skills and knowledge-base entries, as examples of how
> they are written.

This repository is the framework, not an engagement. Live target data
(`engagements/`), deliverables (`reports/`) and local labs (`labs/`) are
gitignored and never published.

## What it gives you

- **A contract and rules** (`CLAUDE.md` / `AGENTS.md`, `.claude/rules/`): scope as an
  allowlist, target output treated as untrusted data, brute-force off by default,
  DoS forbidden outright, a stricter layer for paying-client engagements.
- **Subagents and skills** (`.claude/agents/`, `.claude/skills/`): recon mapping,
  finding analysis, adversarial verification, PoC development (builds, never runs),
  coverage critique, report writing, and methodology loops for hosts/networks and for
  LLM targets.
- **A findings ledger** (`.claude/tools/findings.py`): one ledger per workspace,
  stored in a local PostgreSQL database with a sealed change history (the JSONL file
  stays readable for import). A finding is a *hypothesis* until a second, independent
  signal confirms it; only confirmed findings reach a report. See
  [`docs/install-update.md`](docs/install-update.md) to set it up.
- **A report module** (`.claude/tools/findings_web.py`): a local web view
  (`127.0.0.1` only) of every workspace's ledger. Findings list and detail, status
  changes (including *Remediated*), evidence, comments with attached screenshots,
  an optional per-finding chat with an OpenAI-compatible endpoint, and a report page
  with Technical and Executive templates (English / Spanish), Markdown and HTML
  downloads, a print view and an optional one-click PDF with a table of contents
  (local, isolated renderer). The report page is an editor with a live preview (A4 or
  Letter, reorderable sections, safe Markdown in prose), an issuer-brand library, the
  client's logo on the cover, per-finding screenshots, local report templates
  (`/plantillas`) and a local library of reusable finding texts.
- **Workspaces and shells**: each engagement is a workspace
  (`engagements/NAME/`) holding its scope, ledger and Pi sessions. The agent's shells
  are persistent tmux windows that you can watch and type into, and a workspace can run
  its shells on the host or inside its own toolbox container.
- **A Kali toolbox** (`toolbox/`): one target-agnostic Docker image; the target is
  passed at run time and never baked in. In toolbox mode the model's container has no
  network of its own: it leaves through a sidecar whose nftables filter allows only
  `scope.txt` by default, with an optional per-workspace VPN or public-internet egress.
  `tools/gekko-op.sh` attaches your own tools (Burp, a browser, an isolated CLI) to that
  same filtered network.
- **Multi-model coordination**: Pi sessions on the same workspace share a task board and a
  mailbox (`/gekko-coord`); their content reaches the model fenced as untrusted data and
  has no authority over scope, mode or egress.
- **`gekko-guard`** (`toolbox/gekko-guard.ts`): a Pi extension that enforces the
  model-facing rules as code. See the next section for what that does and does not
  mean.
- **Spec-anchored development** (`specs/`): everything that decides what the model
  may do, or what the operator sees about security state, is spec-first. Each
  requirement is a `MUST` plus a `WHEN/THEN` with at least one executed test case, and
  the selftest gate fails on a requirement without a case or a case without a
  requirement.

## Architecture

**Running a tool call** (Pi checks every call in code; Claude Code and Codex rely on the
rules; the container is the hard boundary for all three):

```mermaid
flowchart TB
    Op(["Operator"]) --> H["Agent harness<br/>Claude Code · Codex · Pi"]
    H -->|"Pi"| G["gekko-guard<br/>checks every tool call<br/>fences every result"]
    H -->|"Claude Code / Codex<br/>(rules only)"| TB
    G --> TB["Toolbox container<br/>egress filter from scope.txt · hard boundary"]
    TB --> T(["Authorized target"])
    H -.->|"model"| LLM["OpenAI-compatible endpoint"]
```

**From findings to the client report:**

```mermaid
flowchart LR
    A["Agent + shells"] -->|"findings"| W["Workspace<br/>findings.jsonl"]
    W --> R["Report module<br/>127.0.0.1 only"]
    R --> D["Technical / Executive<br/>Markdown · HTML · PDF"]
    R -.->|"optional chat"| LLM["OpenAI-compatible endpoint"]
```

- **Agent harness:** the contract (`CLAUDE.md` / `AGENTS.md`), rules, subagents and skills.
  The endpoint is set with `GEKKO_LLM_URL` and `GEKKO_LLM_KEY`.
- **gekko-guard** (Pi only, best-effort): before a call it checks scope, DoS, destructive
  actions, brute-force, loops and call caps; after a result it sanitizes and fences the
  output as untrusted. It also drives the TUI panel.
- **Toolbox container** `gekko-tb-NAME`: only the workspace is mounted; no network of its
  own: it joins the sidecar `gekko-net-NAME`, whose nftables filter allows only `scope.txt`
  (optional per-workspace VPN or `internet` egress that still blocks private ranges).
- **Workspace** `engagements/NAME/`: `scope.txt`, `findings.jsonl`, tmux shells.
- **Report module:** `findings.py` → `findings_web.py`, en / es; status changes (including
  *Remediated*), evidence, comments with screenshots, the «Adjuntos» gallery, brands,
  the report editor and an optional chat with the Provider.
- **Spec and gates:** every requirement has an executed test case; selftests and
  `.githooks` run them.
- **Subagents:** recon-mapper, finding-analyzer, finding-verifier, coverage-critic,
  exploit-developer, report-writer, code-auditor, code-reviewer, knowledge-curator,
  content-strategist.
- **Skills:** pentest-cycle, ai-redteam-cycle, agent-harness-audit, engagement-init,
  toolbox-up, spec-new, tui-design.
- **Git hooks:** no `engagements/` in git, secret scan, no AI attribution, and a change to
  the trust boundary must touch the living spec.

## What is enforced where

The same workspace runs under different harnesses. What *forces* the rules differs:

| | Pi | Claude Code | Codex |
|---|---|---|---|
| Contract and rules | `AGENTS.md` | `CLAUDE.md` + `.claude/rules/` | `AGENTS.md` + agent profiles in `.codex/agents/` |
| Scope / DoS / destructive actions | Blocked **in code** before execution (`gekko-guard` broker, best-effort and pattern-based) | Asked of the model (contract + rules + skills); `.claude/settings.json` permissions. No code broker | Asked of the model. No hook guard (retired) |
| File protection / formatting | none | `.claude/hooks` (protected paths, format after edit) | none |
| Target output | Sanitized and fenced by the output firewall | Model is told to treat it as data; `sanitize_target_content.py` is available | Same as Claude Code |
| Loop and call caps | Per-session limits in the extension | Not enforced | Not enforced |
| Operator panel | TUI panel and status bar | None | None |
| Hard boundary | Toolbox container and its egress filter | Toolbox container and its egress filter | Toolbox container and its egress filter |

`gekko-guard` is a **best-effort, pattern-based broker**. It blocks the *tested forms*
of out-of-scope targets, DoS and destructive commands, and it has known bypasses.
It is **not a containment boundary**. The real boundary is the
toolbox container plus its egress filter, which drops everything outside `scope.txt` by
default. Workspaces in `os` mode run shells on the host with no filter: there the boundary
is whatever you set up yourself (VPN or host firewall), or nothing. Under Claude Code and
Codex the extension is not loaded, so the contract and rules govern, backed by the same
container.

## Getting started

1. Read `CLAUDE.md` and `.claude/rules/`.
2. Enable the commit guards: `git config core.hooksPath .githooks`.
3. Install and configure: [`docs/install-update.md`](docs/install-update.md) (Pi profile,
   local PostgreSQL for the ledger, updates and recovery).
4. Build the toolbox: see `toolbox/README.md`.

**Claude Code.** Open the repo root; the contract, rules, agents and skills load
automatically.

**Pi.** Point it at any OpenAI-compatible endpoint and launch through the single
launcher, which loads `gekko-guard`, the shell extension and the report module:

```bash
git clone https://github.com/wanderjosea/Gekko-Lite.git && cd Gekko-Lite
export GEKKO_LLM_URL="http://<host>:<port>/v1"
read -rsp 'API key: ' GEKKO_LLM_KEY && export GEKKO_LLM_KEY && echo
./setup.sh            # once: writes the Pi provider config, nothing secret in the repo
./tools/pi-hitl.sh    # choose or create a workspace; scope lives in engagements/NAME/scope.txt
```

Details: [`docs/pi-hitl.md`](docs/pi-hitl.md), [`docs/integration/pi.md`](docs/integration/pi.md)
and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

**Codex / other harnesses.** Contract (`AGENTS.md`) and agent profiles only, no hook guard. See `PORTING.md` for what ports directly and what
needs adaptation.

## Knowledge base and autonomous runs

`kb/` ships a **sample** knowledge base: a few example entries showing the format
(one topic per file, terse, command-first). Bring your own; `@agent-knowledge-curator`
normalizes and indexes new material. Every KB read reaches the model fenced as untrusted
content: this edition has no hash-verified KB playbook. The autonomous benchmark runner
used in the private edition is not included in Lite.

## Features included

Control panel and hardened guard, TUI panel (card rail and status bar), mandatory
workspaces (CTF or client type), shell mirror, single launcher with shells on the host or
in the toolbox, the toolbox egress filter with per-workspace VPN or internet egress,
operator access to the toolbox network, multi-model coordination, and the report module
(status from the web, per-finding chat, templates and the template editor, downloads,
print view and optional PDF, screenshots and gallery, *Remediated* with comments, brands,
the report editor, the findings library and read-only KB pages). Not included: the full
KB, the hash-verified KB playbook, the network record behind the full edition's map
tags, and the autonomous runner. The per-feature specs (spec, plan, tasks, evidence) stay in the private
workspace; the living guardrails spec ships in `specs/`.

## Tests

| Gate | Command |
|---|---|
| Guard, panel, workspace and the requirement-trace gate | `GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types toolbox/gekko-guard.ts` |
| Ledger, report module, sanitizer, HTTP views and downloads | `bash tools/report-test.sh` |
| Ledger only | `python3 .claude/tools/findings.py selftest` |
| Launcher and workspace menu (real launcher, fake `pi`) | `bash tools/ws-test.sh` |
| Toolbox and egress filter with real Docker | `bash tools/toolbox-test.sh` |
| Commit and push hooks | `bash .githooks/test.sh` |

## Safety

For **authorized** security testing, CTFs and research only. Brute-force is off by
default and can be authorized per engagement; DoS is forbidden and no approval makes
it in scope. See `.claude/rules/scope.md`. You are responsible for complying with all
applicable laws.

## License

MIT, see [LICENSE](LICENSE). Made by Gekko, [gekkosec.com](https://gekkosec.com).
