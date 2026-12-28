# SECURITY-GUARDRAILS-SPEC — what trust-boundary behavior is proven TODAY

**Status:** LIVING

This is the living statement of what the gate proves today about Gekko's trust
boundary: each requirement says exactly what its selftest cases exercise; the proven
inputs are exactly the ones in its WHEN/THEN; a requirement does not mean full
coverage of its class of behavior. This public edition ships this index and the area files in `specs/guardrails/`: the
per-feature change records stay in the private workspace and are reconciled into it. If the code and this spec diverge, it is a bug in one of
the two.

## What this boundary is NOT

- **It is not containment.** The guard is a net for a cooperative model and for
  injection, not a barrier against a model that obfuscates. Its own header says so
  (`toolbox/gekko-guard.ts:25-31`): "NO es boundary de contención (corre en el
  proceso de Pi); eso lo da el contenedor + el egress allowlist" (it is NOT a
  containment boundary (it runs in Pi's process); the container + the egress
  allowlist provide that) and "es una red para modelo-cooperativo + inyección, no
  para un modelo que ofusca IPs — el egress allowlist del contenedor es el backstop
  duro" (it is a net for a cooperative model + injection, not for a model that
  obfuscates IPs — the container's egress allowlist is the hard backstop).
- **The hard guarantee is the container + the egress filter**, not any REQ in
  this file. In toolbox mode `gekko-tb-<ws>` has no network of its own and no
  `NET_ADMIN`: it joins the sidecar `gekko-net-<ws>`, whose nftables filter drops
  everything but loopback and `scope.txt` by default (REQ-TBX-003, REQ-EGR-001..007;
  the optional per-workspace `internet` egress loosens it, REQ-EGR-005). Mode `os` has
  no filter: there the hard guarantee is whatever the operator sets up (VPN or host
  firewall), or nothing. A MUST in §3 describes what a function does with the proven inputs; it does not promise that the whole class of actions is blocked.
- **Classifiers and pattern lists are not exhaustive** (scope by IPv4
  regex, DoS, destructive, injection, admission classes, redaction). The code
  declares it: `gekko-guard.ts:190-192` (DoS, "lista no-exhaustiva …
  best-effort"), `:203-204` (destructive, "best-effort") and `gekko-panel.ts:74-77`
  ("NOT an exhaustive classifier"). They fail in both directions: variants that
  get through and benign text that gets blocked or altered.
- **"Pure function"** in a requirement means that only the exported function has a
  case; the wiring of the Pi handler that calls it (or skips it) is not
  proven.
- **File laundering.** `write`/`edit` are local file operations exempt from the DoS, destructive and scope stages (`LOCAL_TOOLS`): a script naming an out-of-scope host is written without a block and later run with `bash x.sh`. In toolbox mode the egress filter, not the guard, stops the traffic.
- **`panel.json` is a mirror, not an authority.** The rail draws whatever that
  file says if it has the valid shape and its guard is coherent (REQ-TUI-001):
  nothing authenticates who wrote it (limit of REQ-TUI-020). What the operator sees
  in the rail is not evidence of the guard's state; the decision is made in the Pi process.

## 1. Scope — the trust boundary

The trust boundary is everything that decides what the model can do, or what the
operator sees about security state. Files:

- `toolbox/gekko-guard.ts`
- `toolbox/guard/*`
- `toolbox/agents/*` and `toolbox/gekko-subagent-selftest.ts`, with the definitions `.pi/agents/{knowledge-curator,content-strategist,code-auditor}.md` (file subagents, REQ-BRK-014)
- `toolbox/gekko-panel.ts`
- `toolbox/panel/*`
- `toolbox/gekko-banner.ts`
- `toolbox/shell-session.ts`
- `toolbox/gekko-sidebar.mjs`
- `toolbox/gekko-notify.ts`
- `toolbox/gekko-notify.test.ts`
- `toolbox/gekko-status.ts`
- `toolbox/gekko-approval.ts`
- `toolbox/gekko-approval.test.ts`
- `toolbox/gekko-approval-client.ts`
- `toolbox/gekko-approval-client.test.ts`
- `toolbox/telegram-port-contract.test.ts`
- `.claude/tools/sanitize_target_content.py`
- `.claude/tools/findings.py`
- `.claude/tools/evidence_shot.py`
- `.githooks/*`
- `.githooks/trust-boundary.txt`
- `.github/*`
- `tools/pi-hitl.sh`
- `tools/pi-pending.py`
- `tools/tui-onboarding-test.sh`
- `tools/tui-test.sh`
- `tools/gekko-sidebar.sh`
- `setup.sh`
- `tools/setup_profile.py`
- `tools/setup_compat.py`
- `tools/setup-capabilities.json`
- `tools/setup_onboarding.py`
- `tools/setup_onboarding_selftest.py`
- `tools/setup-pi-lock.json`
- `tools/setup_profile_selftest.py`
- `tools/setup_compat_selftest.py`
- `.claude/tools/findings_pg_selftest.py`
- `.claude/tools/findings_pg_acceptance.py`
- `.claude/tools/findings_pg_setup_acceptance.py`
- `toolbox/gekko-panel-selftest.ts`
- `toolbox/gekko-workspace.ts`
- `toolbox/workspace/*`
- `toolbox/gekko-workspace-selftest.ts`
- `toolbox/pi-core-selftest.ts`
- `toolbox/gekko-workspace.test.ts`
- `toolbox/gekko-telegram-ui.test.ts`
- `toolbox/gekko-telegram-approval.ts`
- `toolbox/gekko-telegram-approval.test.ts`
- `toolbox/gekko-telegram-approval-e2e.test.ts`
- `toolbox/gekko-coord.ts`
- `.claude/tools/coord.py`
- `.claude/tools/coord_pg_selftest.py`
- `.claude/tools/findings_web.py`
- `tools/report-test.sh`
- `tools/toolbox-test.sh`
- `tools/ws-test.sh`
- `.claude/tools/kb_manifest.py`
- `.claude/tools/kb_manifest_selftest.py`
- `toolbox/gekko-harness-selftest.ts`
- `toolbox/gekko-onboarding-selftest.ts`
- `tools/pi-config-warnings.sh`
- `.claude/tools/findings_selftest.py`
- `.claude/tools/findings_web_selftest.py`
- `.claude/tools/findings_web_*_selftest.py`
- `.claude/tools/findings_web_tests/*`
- `.claude/tools/findings_fixtures.py`
- `toolbox/gekko-guard-selftest.ts`
- `.claude/tools/findings_pdf_double.py`
- `tools/report-test-serve.py`
- `tools/pdf-*.py`
- `tools/pdf-test.sh`
- `toolbox/Dockerfile.pdf`
- `toolbox/pdf/*`
- `toolbox/Makefile`
- `.claude/tools/findings_pkg/*`
- `.claude/tools/findings_web_pkg/*`
- `tools/gekko-op.sh`
- `tools/gekko-op-bin.sh`
- `tools/gekko-op-go/*`
- `toolbox/gekko-endpoint-cli.ts`
- `tools/gekko-endpoint.sh`
- `toolbox/vectors/*`
- `toolbox/types/*`
- `tools/check.sh`

The canonical list the hook reads:

```trust-boundary
toolbox/gekko-guard.ts
toolbox/guard/*
toolbox/agents/*
toolbox/gekko-subagent-selftest.ts
.pi/agents/knowledge-curator.md
.pi/agents/content-strategist.md
.pi/agents/code-auditor.md
toolbox/gekko-panel.ts
toolbox/panel/*
toolbox/gekko-banner.ts
toolbox/shell-session.ts
toolbox/gekko-sidebar.mjs
toolbox/gekko-notify.ts
toolbox/gekko-notify.test.ts
toolbox/gekko-status.ts
toolbox/gekko-approval.ts
toolbox/gekko-approval.test.ts
toolbox/gekko-approval-client.ts
toolbox/gekko-approval-client.test.ts
toolbox/telegram-port-contract.test.ts
.claude/tools/sanitize_target_content.py
.claude/tools/findings.py
.claude/tools/evidence_shot.py
.githooks/*
.githooks/trust-boundary.txt
.github/*
tools/pi-hitl.sh
tools/pi-pending.py
tools/tui-onboarding-test.sh
tools/tui-test.sh
tools/gekko-sidebar.sh
setup.sh
tools/setup_profile.py
tools/setup_compat.py
tools/setup-capabilities.json
tools/setup_onboarding.py
tools/setup_onboarding_selftest.py
tools/setup-pi-lock.json
tools/setup_profile_selftest.py
tools/setup_compat_selftest.py
.claude/tools/findings_pg_selftest.py
.claude/tools/findings_pg_acceptance.py
.claude/tools/findings_pg_setup_acceptance.py
toolbox/gekko-panel-selftest.ts
toolbox/gekko-workspace.ts
toolbox/workspace/*
toolbox/gekko-workspace-selftest.ts
toolbox/pi-core-selftest.ts
toolbox/gekko-workspace.test.ts
toolbox/gekko-telegram-ui.test.ts
toolbox/gekko-telegram-approval.ts
toolbox/gekko-telegram-approval.test.ts
toolbox/gekko-telegram-approval-e2e.test.ts
toolbox/gekko-coord.ts
.claude/tools/coord.py
.claude/tools/coord_pg_selftest.py
.claude/tools/findings_web.py
tools/report-test.sh
tools/toolbox-test.sh
tools/ws-test.sh
.claude/tools/kb_manifest.py
.claude/tools/kb_manifest_selftest.py
toolbox/gekko-harness-selftest.ts
toolbox/gekko-onboarding-selftest.ts
tools/pi-config-warnings.sh
.claude/tools/findings_selftest.py
.claude/tools/findings_web_selftest.py
.claude/tools/findings_web_*_selftest.py
.claude/tools/findings_web_tests/*
.claude/tools/findings_fixtures.py
toolbox/gekko-guard-selftest.ts
.claude/tools/findings_pdf_double.py
tools/report-test-serve.py
tools/pdf-*.py
tools/pdf-test.sh
toolbox/Dockerfile.pdf
toolbox/pdf/*
toolbox/Makefile
.claude/tools/findings_pkg/*
.claude/tools/findings_web_pkg/*
tools/gekko-op.sh
tools/gekko-op-bin.sh
tools/gekko-op-go/*
toolbox/gekko-endpoint-cli.ts
tools/gekko-endpoint.sh
toolbox/vectors/*
toolbox/types/*
tools/check.sh
```

This is the canonical list: `.githooks/trust-boundary.txt`, which `.githooks/pre-commit` reads, holds the same entries and the gate compares both.

## 2. Rules

a. **A requirement** = stable id `REQ-<AREA>-<NNN>` + a MUST sentence + WHEN/THEN + at
   least one executed selftest case (marked with `req("REQ-…")` in
   `toolbox/gekko-guard-selftest.ts`, `toolbox/gekko-harness-selftest.ts`, `toolbox/gekko-panel-selftest.ts`, `toolbox/gekko-onboarding-selftest.ts` or `toolbox/gekko-workspace-selftest.ts`). Spec 008
   cases use no marker: an `ok()` whose message starts with `008-AC<n>:` counts
   toward `REQ-TUI-0nn`. Python cases count per line: the gate
   runs `python3 -I .claude/tools/findings.py selftest`, `python3 -I .claude/tools/findings_web.py selftest`, `python3 -I tools/pdf-install-test.py selftest` and `bash tools/gekko-op-bin.sh <tmp>/op-bin selftest`
   and adds one case to the id of each `ok REQ-<AREA>-<NNN> <description>` line in its output.
b. **Reverse reconciliation.** A fix found while exploring may enter the code first
   ONLY if it tightens the boundary (more restrictive), with the failing test
   first and this spec updated in the SAME commit. Anything that loosens it
   (allowing something previously blocked) goes through a feature spec with operator
   approval.
c. **The gate fails** if this file is missing or unreadable, if a heading
   containing `REQ` is not exactly `### REQ-<UPPERCASE>-<digits> — …`, if an
   id is duplicated, if a requirement has zero executed `ok()` under its marker, if a selftest
   marker names an id that is not here, or if an `ok()` runs before any
   marker. It also fails if any of the four external selftests exits ≠ 0, is missing or
   cannot be run. It does not fail on an `ok(true)`.
   It also fails if a line of an area file or §4 is longer than 1 200 characters (rule d).
d. **Shape of a requirement.** Heading, the MUST sentences, `- **WHEN**`, `- **THEN**`,
   `- Code:` and `- Limit:`. The `- Limit:` line says what the cases do NOT prove or
   what the requirement leaves open; this edition keeps each limit next to its
   requirement instead of a separate list of known gaps. Prefer one sentence per line:
   Markdown joins them when rendering and each clause becomes one line of `git diff`
   and `grep`. Each requirement must fit in 3,800 bytes. The gate also checks that every area file is linked below.

## 3. Requirements

- [Guard and admission](guardrails/guard.md)
- [Shell sessions](guardrails/shells.md)
- [Panel and TUI](guardrails/panel.md)
- [Workspace and isolation](guardrails/workspace.md)
- [Installation](guardrails/setup.md)
- [Findings ledger](guardrails/ledger.md)
- [Reports](guardrails/reports.md)
- [Session coordination](guardrails/coord.md)
- [Telegram](guardrails/telegram.md)

## 4. Note on the mechanical trace

The line `REQ trace: N requisitos, M casos` proves exactly this: each
`### REQ-…` heading of the area files has at least one EXECUTED `ok()` under its
`req("REQ-…")` marker (or, for `REQ-TUI-0nn`, with a message that starts with
`008-AC<n>:`), every marker names an id that exists here and no `ok()` ran without a
marker. It does NOT prove that the case is sufficient for the requirement, nor that
the `ok()` checks anything (an `ok(true)` counts), nor that the requirement's text
describes what the case exercises: that is checked by reading, and the line is printed even if other cases
have failed;
the gate passes only with exit code 0, passing guard, panel and workspace tests, and a complete `REQ trace`.

The trace covers only the guard's gate (`GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types toolbox/gekko-guard.ts`,
run from the repo root, which includes the panel selftest, the workspace selftest and the Python
selftests of the ledger, the report module, PDF installation and the SOCKS5 bridge: their `ok REQ-…` lines count
as cases, §2a). The hooks are covered by `.githooks/test.sh` and the Python sanitizer by its
own selftest; they are not counted here. The process cases of `tools/report-test.sh`
(the standalone command and the `grep` of the prompts) and those of `tools/ws-test.sh` (the real launcher with a
fake `pi`) do not count either. `.githooks/pre-commit` runs `tools/report-test.sh` when the commit touches
`.claude/tools/findings.py`, `.claude/tools/findings_web.py`, `.claude/tools/sanitize_target_content.py` or a file of `.claude/tools/report-templates/` (spec 021 T12, «plantilla sola» cases of `.githooks/test.sh`) and rejects if it fails or if it is missing: it runs
against the working tree, not against what is staged, depends on the hooks being active
(`git config core.hooksPath .githooks`) and is skipped with `--no-verify`; there is no CI that repeats it. The rule of `.githooks/pre-commit` checks that this index or an area file is
staged in the same commit as a touched file of §1 (added, modified,
deleted, renamed, copied; override: exact `GEKKO_SPEC_UNCHANGED=1`); deleting or
renaming the index or an area file is blocked with no override. It does not require that a requirement change, nor
that the file keep its content or remain a regular file.
