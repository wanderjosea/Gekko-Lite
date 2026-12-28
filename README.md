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
  signal confirms it; only confirmed findings reach a report. Visual evidence
  (browser captures or proof cards from `.claude/tools/evidence_shot.py`) attaches to
  findings. See [`docs/install-update.md`](docs/install-update.md) to set it up.
- **A report module** (`.claude/tools/findings_web.py`): a local web view
  (`127.0.0.1` only) of every workspace's ledger. Findings list and detail, status
  changes (including *Remediated*), evidence, comments with attached screenshots,
  an optional per-finding chat with an OpenAI-compatible endpoint, and a report page
  with Technical and Executive templates (English / Spanish), Markdown and HTML
  downloads, a print view and an optional one-click PDF with a table of contents
  (local, isolated renderer). The report page is an editor with a live preview (A4 or
  Letter, reorderable sections, safe Markdown in prose), an issuer-brand library, the
  client's logo on the cover, per-finding screenshots, local report templates and a local library of reusable finding texts.
- **Workspaces and shells**: each engagement is a workspace
  (`engagements/NAME/`) holding its scope, ledger and Pi sessions. The agent's shells
  are persistent tmux windows that you can watch and type into, and a workspace can run
  its shells on the host or inside its own toolbox container.
- **A Kali toolbox** (`toolbox/`): one target-agnostic Docker image; the target is
  passed at run time and never baked in. In toolbox mode the model's container has no
  network of its own: it leaves through a sidecar whose nftables filter allows only
  `scope.txt` by default, with an optional per-workspace VPN or public-internet egress.
  `tools/gekko-op.sh` (`socks`, `forward`, disposable `browser`) attaches your own tools
  (Burp, ZAP, a browser, an isolated CLI) to that same filtered network.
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

[Install from scratch](docs/install-update.md) · [Architecture and data flow](docs/ARCHITECTURE.md)

**Pi sessions and isolation**

```mermaid
flowchart TB
    Setup["setup.sh"] --> Profile["Pi profile and verified options"]
    Profile --> Start["tools/pi-hitl.sh"]
    Start --> Pi["Pi on host"]
    Start -->|name and type| Restricted["Restricted profile"]
    Restricted -->|Alt+W and confirmation| Active["Active workspace"]
    Active -->|reopen| Pi
    Pi --> Model["Configured provider"]
    Pi --> Guard["gekko-guard"]
    Guard --> Host["Host Bash and OS mode sessions"]
    Guard --> Box["Toolbox mode sessions"]
    Box --> Net["gekko-net per workspace"]
    Scope["scope.txt"] -->|default policy| Net
```

**Finding storage and reporting**

```mermaid
flowchart LR
    CLI["findings.py"] --> Core["Shared validation"]
    Web["Reports on loopback"] --> Core
    Core -->|active workspace| DB[("Local PostgreSQL")]
    Core -->|checks quotes| Files["Local evidence"]
    TUI["Alt+W"] --> Review["Review one workspace"]
    Web -->|Migrate now| Review
    Legacy["Existing JSONL"] -.-> Review
    Review -->|confirm and verify| DB
    Web --> Output["Reports and optional PDF"]
```

- **Agent harness:** the contract (`CLAUDE.md` / `AGENTS.md`), rules, 10 subagents and skills.
  With an own server, setup configures the provider `provider` with `GEKKO_LLM_URL`, `GEKKO_MODEL` and
  `GEKKO_PROVIDER_KEY` (defaults to `GEKKO_LLM_KEY` on first install); `/gekko-endpoint`
  switches to any provider Pi supports.
- **gekko-guard** (Pi only, best-effort): before a call it checks scope, DoS, destructive
  actions, brute-force, loops and call caps; after a result it sanitizes and fences the
  output as untrusted. It also drives the TUI panel.
- **Toolbox container** `gekko-tb-NAME`: mounts the workspace and read-only helpers, with no network of its
  own: it joins the sidecar `gekko-net-NAME`, whose nftables filter allows only `scope.txt`
  (optional per-workspace VPN or `internet` egress that still blocks private ranges).
- **Workspace** `engagements/NAME/`: `scope.txt`, evidence and logs. Active ledger writes go to PostgreSQL.
- **Report module:** `findings.py` → `findings_web.py`, en / es; status changes (including
  *Remediated*), evidence, comments with screenshots, the «Attachments» gallery, brands,
  the report editor and an optional chat with the provider.
- **Spec and gates:** every requirement has an executed test case; the [guard gate](#tests) checks the [area index](specs/SECURITY-GUARDRAILS-SPEC.md#3-requirements).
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

### Pi

Read `CLAUDE.md` and `.claude/rules/`. Setup asks for an own OpenAI-compatible server (URL ending
in `/v1`, API key and model ID); press Enter to skip it and connect any provider Pi supports with
`/login` or `/gekko-endpoint`.

```bash
git clone https://github.com/wanderjosea/Gekko-Lite.git
cd Gekko-Lite
git config core.hooksPath .githooks
./setup.sh --revision
./setup.sh --check-only
./setup.sh
pi --version
GEKKO_WORKSPACE=none ./tools/pi-hitl.sh --dangerously-skip-containment
```

Expect Pi 1.12.0. Send a synthetic message in the generic session to verify the
model. Setup stores credentials in `.gekko-state/env` (0600, ignored by Git). See the
[installation guide](docs/install-update.md) for prerequisites and recovery.
For an existing installation, [keep the previous Pi prefix](docs/install-update.md#upgrade-from-pi-1100-to-1120)
and run `./setup.sh --update`: workspaces, ledgers, keys and settings are kept. Review the
executable path and start a new session.
Use **1** for a generic Pi session, **2** to add the pinned extensions, **3** for local
PostgreSQL, or **4** for both. Review each optional install before approving it. Run
`./setup.sh` again to finish a skipped step. Check the database with
`./setup.sh --postgres-status` and the installation with `./setup.sh --compat-check`.
[The diagram](docs/ARCHITECTURE.md#first-launch--live-configuration) shows how these checks relate to
workspace activation.

For daily use run `./tools/pi-hitl.sh`. Choose **n**, enter a name and select **CTF** or
**CLIENT**. Choose **Later** to chat and read the KB, then use **Alt+W** to review
scope, execution mode and network before activating. New workspaces run their shells in the
toolbox container; the `os` mode (host shells, no egress filter) needs
`--dangerously-skip-containment` on the launcher command line. Client authorization remains
a separate requirement.

The interface is in English by default; switch to Spanish with `F3` -> `Idioma / Language` in the TUI
or the gear menu in Reports. `.gekko-state/pi-hitl.env` is parsed as data (`KEY="value"` lines, see
`tools/pi-hitl.env.example`), never run as a shell script.

With PostgreSQL ready, **Confirm and prepare PostgreSQL** can also create the first empty
ledger. You can defer it and finish in **Alt+W**. For an existing file, including an empty
one, review the import separately in **Alt+W** or choose **Migrate now** in
[Reports](http://127.0.0.1:4355/). Check the workspace name and record count before
confirming. The original file stays private.
[Activation and recovery](docs/install-update.md#activate-a-workspace) cover interrupted
imports and session recovery.

Inside Pi: `/gekko-browser`, `/gekko-burpsuite`, `/gekko-zap` and `/gekko-proxy` open your tools on the
workspace network, `/gekko-agents on` enables three file-only subagents, `/gekko-endpoint` selects the model or provider, `/gekko-vpn` swaps the
per-workspace VPN profile and `/gekko-report` starts the Reports module on 127.0.0.1. `tools/gekko-op.sh`
opens `socks`, `forward` and disposable `browser` access to the toolbox network. See
[Pi HITL](docs/pi-hitl.md) for configuration and recovery. The [Docker
toolbox](toolbox/README.md), PDF export and [Telegram](docs/telegram.md) have separate
setup steps.

The side panel supports boxed and flat sections. [Telegram notifications and PIN
approvals](docs/telegram.md) are optional and off by default. Review what leaves the
machine before enabling them.

### Other clients

**Claude Code.** Open the repo root to load the contract, rules, agents and skills.

**Codex / other harnesses.** Contract (`AGENTS.md`) and agent profiles only, no hook guard. See `PORTING.md` for what ports directly and what
needs adaptation.

## Knowledge base and autonomous runs

`kb/` ships a **sample** knowledge base: a few example entries showing the format
(one topic per file, terse, command-first). Bring your own; `@agent-knowledge-curator`
normalizes and indexes new material. Every KB read reaches the model fenced as untrusted
content, except an unchanged committed entry opened with `read`, which the launcher's manifest
seals as a verified playbook. The autonomous benchmark runner of the private edition is not included in Lite.

## Features included

Control panel and hardened guard, TUI panel (card rail and status bar), mandatory
workspaces (CTF or client type), shell mirror, single launcher with shells on the host or
in the toolbox, the toolbox egress filter with per-workspace VPN or internet egress,
operator access to the toolbox network, multi-model coordination, and the report module
(status from the web, per-finding chat, templates, downloads,
print view and optional PDF, screenshots and gallery, *Remediated* with comments, brands,
the report editor, the findings library and read-only KB pages). Not included: the full
KB and the autonomous runner. The per-feature specs (spec, plan, tasks, evidence) stay in the private
workspace; the living guardrails spec ships in `specs/`.

## Tests

| Gate | Command |
|---|---|
| Guard, panel, workspace and requirement trace (Pi 1.12.0 on `PATH`) | `GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types toolbox/gekko-guard.ts` |
| Ledger, report module, sanitizer, HTTP views and downloads | `bash tools/report-test.sh` |
| TUI with isolated tmux | `bash tools/tui-test.sh` |
| Ledger only | `python3 .claude/tools/findings.py selftest` |
| Launcher and workspace menu (real launcher, fake `pi`) | `bash tools/ws-test.sh` |
| Toolbox and egress filter with real Docker | `bash tools/toolbox-test.sh` |
| Commit and push hooks | `bash .githooks/test.sh` |
| Integral gate (shellcheck, hooks, guard selftest, workspace menu; Pi 1.12.0 on `PATH`) | `bash tools/check.sh` (`--changed` while iterating, `--full` before a push) |

## Safety

For **authorized** security testing, CTFs and research only. Brute-force is off by
default and can be authorized per engagement; DoS is forbidden and no approval makes
it in scope. See `.claude/rules/scope.md`. You are responsible for complying with all
applicable laws.

## License

MIT, see [LICENSE](LICENSE). Made by Gekko, [gekkosec.com](https://gekkosec.com).
