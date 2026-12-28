# Workspace and isolation

[Trust boundary and rules](../SECURITY-GUARDRAILS-SPEC.md)

### REQ-WS-001 — Valid workspace name confined to `engagements/`
`validWorkspaceName` MUST accept only `[A-Za-z0-9][A-Za-z0-9._-]{0,30}` without `..` and different from `none`.
`confined` MUST return false when the workspace's real path does not fall inside the real path of `<root>/engagements/`.
- **WHEN** valid names of 1 and 31 characters; names with `/`, `..`, space, leading dot, leading hyphen, 32 characters, empty and `none`; `confined` with a double `realpath` that returns one path inside and another outside (a symbolic link that escapes).
- **THEN** only the first ones are valid; `confined` is true inside and false outside.
- Code: `toolbox/gekko-workspace.ts` `validWorkspaceName`, `workspaceDir`, `confined`
- Limit: pure function. The 31-character cap exists because the panel's `redactSummary` masks runs of 32+ characters. Confinement matters because the firewall treats what lives under `engagements/` as untrusted (`touchesLoot`).

### REQ-WS-002 — The launcher only writes targets the broker counts
`parseTargets` MUST accept IPv4 and CIDR.
It MUST keep as a label the non-IP token that follows an IP.
It MUST return as a name to resolve a non-IP token with no IP before it.
It MUST reject `IP:port`, IPv6, octets >255 and octets with a leading zero.
Every non-comment line of `scopeFileText` and of `replaceScopeText` MUST be accepted by the broker's `parseScopeLine`.
- **WHEN** `parseTargets` with IPs and CIDRs separated by space and by comma, `IP label`, a bare name, `IP:port`, an IPv6, `300.1.1.1` and `010.0.0.1`; and each entry of `scopeEntries(scopeFileText(…))` and of `scopeEntries(replaceScopeText(…))` is passed to the broker's real rule.
- **THEN** the expected targets, labels, names and rejections; all the written entries are accepted by the broker.
- Code: `toolbox/gekko-workspace.ts` `parseTargets`, `scopeLine`, `scopeFileText`, `scopeEntries`; `toolbox/gekko-guard.ts` `parseScopeLine`
- Limit: the broker understands neither ports nor names: an authorized `host:port` target is written as an IP and the broker covers the whole IP. The editor draft goes through the same `parseTargets` (REQ-WS-014).

### REQ-WS-003 — A workspace's scaffolding never overwrites
Creation MUST produce `scope.txt`, `notes.md`, `AUTHORIZATION.md`, `loot/creds.md`, `scripts/` and `canaries/`.
Creation MUST NOT modify a file that already exists.
The interactive classification MUST create only `workspace-type` (mode `0600`), holding the type and the UTC date on one line.
Non-interactive creation is unchanged.
Reading the type MUST be limited to 64 bytes of a regular file, without following links.
- **WHEN** `scaffoldPlan` for a name and two targets; the CLI `new` over a temporary directory that already contains `notes.md` and `scope.txt` with their own content; and `tools/ws-test.sh` classifies a synthetic earlier workspace, copies the directory and tries an invalid, an oversized and a linked type file.
- **THEN** the plan lists the six paths; after `new`, the two previous files keep their content byte for byte and the ones that were missing exist; the copy keeps its type, earlier documents stay identical and invalid records show as «Sin clasificar» ("unclassified").
- **THEN** if the type cannot be saved the operator is told and the valid value read back, if any, is shown; an earlier record is never overwritten.
- Code: `toolbox/gekko-workspace.ts` `scaffoldPlan`, CLI `new`; `toolbox/workspace/menu.ts`; `tools/ws-test.sh`
- Limit: it does not verify permissions or owner of what it creates. `AUTHORIZATION.md` is created as a template: nobody checks that it is filled in or the testing window.

### REQ-WS-004 — Replacing the scope keeps the previous entries as a dated comment
`replaceScopeText` MUST leave each previous entry as a comment line that includes the date and the original text.
It MUST keep the previous comments and MUST add the new entries.
- **WHEN** a `scope.txt` with two entries and a comment is replaced by a new entry with date `2026-11-14`.
- **THEN** `scopeEntries` of the result is only the new entry; the text contains the two previous ones commented with `2026-11-14` and the original comment.
- Code: `toolbox/gekko-workspace.ts` `replaceScopeText`, `scopeEntries`
- Limit: pure function. The replacement happens before Pi starts (a restart loads the file as it is, REQ-SCP-002), so it does not go through the confirmation of hosts added live. It applies to `r`; `e` (edit) only comments out what was removed, with `editScopeText` (REQ-WS-014).

### REQ-WS-005 — Menu: last used by default, only real workspaces, name resolved only with confirmation
The picker MUST ask only for the name and the type in `n) new`.
The category is administrative and MUST NOT change the scope, the execution configuration or the authorization requirements.
`pickFlow` MUST choose the last used with an empty line and MUST NOT offer it if it is no longer in the list.
It MUST create a workspace only with a valid name.
It MUST write the IP of a resolved name only if the operator confirms.
It MUST return null (creating nothing) if the input runs out.
When resolving a name, `resolveNames` MUST offer all its distinct A addresses and, on confirmation, create one entry per address with the name as label.
With more than 8 addresses it MUST NOT ask or add any, MUST say so and MUST continue with the remaining targets.
- **WHEN** `pickFlow` with a double `io`: (a) empty line with the last used present; (b) last used absent from the list; (c) `n`, an invalid name, a valid one and a type (`1` CTF, `2` CLIENT, an invalid option, cancel); (d) a host name that the double resolves, answered with `n` and then with `s`; (e) end of input; (f) choosing an existing one and replacing its scope; (g) `liveShells` returns null.
- **WHEN** a name with two addresses (one repeated), with 8 and with 9, confirmed with `s` and with `n`.
- **THEN** (a) returns the last used; (b) does not choose it by default and asks again; (c) rejects the invalid one and calls `create` once with the valid one, empty or another option repeats only the question, cancelling writes nothing; (d) without confirmation `create` does not receive that IP, with confirmation it does; (e) null and zero calls to `create`; (f) `replaceScope` once; (g) the menu is drawn without a count.
- **THEN** the distinct addresses are shown, `s` creates one entry per address (the same pairs `scopePairs` reads back), `n` none, 9 does not ask and 8 does.
- **THEN** for a workspace without a type, Enter keeps the earlier behaviour and `t` assigns one; CLIENT adds the privacy notice once; `AUTHORIZATION.md` is never used to classify or shown as verified.
- Code: `toolbox/gekko-workspace.ts` `pickFlow`, `PickIo`, `resolveNames`; `toolbox/workspace/menu.ts`
- Limit: pure flow with injected I/O. Listing only directories with `scope.txt`, counting live shells by `#{session_path}` and resolving through the system live in the real `io` of the CLI, covered by `tools/ws-test.sh`, not the gate. Drawing, order, filter and which list a number refers to: REQ-WS-013.

### REQ-WS-006 — A shell is born in the workspace or is not born
`newSessionArgs` without a workspace MUST return `new-session -d -s <name> -x 220 -y 50 -e IGNOREEOF=10 -e TMOUT=0`.
With a workspace it MUST add `-c <dir>` at the end.
`cwdVerdict` MUST fail when the directory tmux reports is not the workspace's real path.
- **WHEN** `newSessionArgs("x", undefined)` and `newSessionArgs("x", "/ws")`; `cwdVerdict` with an equal path, with a different path (`$HOME`), and without a workspace.
- **THEN** `["new-session","-d","-s","x","-x","220","-y","50","-e","IGNOREEOF=10","-e","TMOUT=0"]` and the same plus `-c /ws`; verdict ok, not ok, and ok.
- Code: `toolbox/gekko-workspace.ts` `newSessionArgs`, `cwdVerdict`; `toolbox/shell-session.ts` `session_new`
- Limit: pure functions. That `session_new` uses them, checks the directory first and kills the session when the verdict fails is tested by `toolbox/tests/handler-harness.ts` (real tmux), outside the gate.
  A `.bashrc` that does `cd` makes every creation with a workspace fail.
  It only affects `session_*`: the `bash` tool stays in Pi's directory.

### REQ-WS-007 — The launcher does not start Pi without a workspace and derives scope, findings and sessions from it
`tools/pi-hitl.sh` MUST resolve and check the workspace before the tmux relaunch.
It MUST fail without an interactive terminal when `GEKKO_WORKSPACE` is not defined.
It MUST then obtain from one `launch-prepare` call, and export, `GEKKO_WORKSPACE`, `GEKKO_WORKSPACE_DIR`, `GEKKO_SCOPE`, `GEKKO_FINDINGS` and `PI_CODING_AGENT_SESSION_DIR`.
Before starting, `provider-launch.ts` MUST query the effective catalog once with `pi --list-models`, always with `PI_OFFLINE=1`, keeping no copy of the catalog.
It MUST query `pi auth check --no-refresh --json` only to explain a refusal.
The requested provider/model pair MUST exist exactly: otherwise an explicit selection is refused with a reason and an action, with no substitution.
Without an explicit selection and with the default absent from `models.json` (also with no provider connected), it MUST open the TUI without `--provider` and `--model`.
A built-in provider needs no `GEKKO_LLM_URL`, `GEKKO_LLM_KEY` or `models.json`.
A valid existing pair MUST reach Pi's argv unchanged.
A `baseUrl` with credentials or control characters MUST be rejected without being shown.
The query MUST work even when the current directory no longer exists.
Removing the default provider MUST also remove `GEKKO_PROVIDER`/`GEKKO_MODEL` from `pi-hitl.env`.
- **WHEN** the selftest reads `tools/pi-hitl.sh` and applies regular expressions over its text; and `tools/ws-test.sh` uses temporary profiles and a fake Pi with a ready built-in provider without `GEKKO_LLM_*`, none ready, a known one without credential, a nonexistent model and an own provider.
- **THEN** the invocation of `gekko-workspace.ts` appears before Pi; the error, the five exports and the clean relaunch exist; the built-in and the own provider keep provider/model, the empty TUI omits both and the others fail before Pi with an action.
- Code: `tools/pi-hitl.sh`; `toolbox/gekko-workspace.ts` CLI; `toolbox/workspace/provider-launch.ts`
- Limit: text regex only. The real behaviour (menu, error without a terminal, variables Pi receives, stale value in the tmux server, banner) is tested by `tools/ws-test.sh` with a fake `pi`, outside the gate.
  With `none`, an old `GEKKO_SCOPE` inherited from the tmux server can still slip in.
  `--list-models` proves local availability, not inference or remote validity of the credential.
  Pi and its extensions are trusted code of the operator's profile.
  A tmux server created by the launcher keeps that terminal's environment, credentials included.

### REQ-WS-008 — The model's prompt names the real workspace and how to pass it to a subagent
In pending mode, `pendingWorkspacePrompt` MUST announce only chat and KB reading.
After activation, the next turn MUST replace that notice with the active session's instructions (REQ-WS-019).
`workspacePromptBlock` with an active workspace MUST include the absolute path, that the `session_*` shells are born there, that `bash` runs at the repo root, that another tree must not be created and the name of the variable `GEKKO_WORKSPACE_DIR`.
Only when the operator enabled subagents (REQ-BRK-008) it MUST add: in `os`, the order to pass the path when delegating, saying they run WITHOUT the guard; in `toolbox`, only the three file agents of REQ-BRK-014.
Without a workspace it MUST NOT name any path.
- **WHEN** `workspacePromptBlock("acme", "/r/engagements/acme")` without and with the subagents switch (also in toolbox mode) and `workspacePromptBlock(null, null)`.
- **THEN** the first contains the path, `GEKKO_WORKSPACE_DIR` and the mentions of `session_` and `bash`, and does not tell the model to delegate; with the switch in `os` it carries «Subagents run WITHOUT the guard (operator enabled them with GEKKO_ALLOW_SUBAGENTS=1): put the workspace path in their prompt.» and in `toolbox` it names the three agents and does not say «WITHOUT the guard»; the second does not contain `engagements/`.
- Code: `toolbox/workspace/prompt.ts` `workspacePromptBlock`, `pendingWorkspacePrompt`; `tools/pi-hitl.sh` (generated prompt)
- Limit: it is text for the model: it does not force anything.

### REQ-WS-009 — The panel state belongs to a launch, not to a workspace
`tools/pi-hitl.sh` MUST publish the panel state in a file of its own per launch (the launcher's pid at the end of the name: `panel.<workspace>.<pid>.json`, or `panel.<pid>.json` with `none`).
It MUST delete on launch the state files whose pid no longer lives.
`tools/gekko-sidebar.sh` MUST pass the path of that file inside the `window-resized` hook command.
- **WHEN** the selftest reads `tools/pi-hitl.sh` and `tools/gekko-sidebar.sh` and applies regular expressions over their text.
- **THEN** the two `panel_default` assignments carry `$$` before `.json`, the cleanup `kill -0 "$pid" … || rm -f` exists, and the `set-hook … window-resized` includes `GEKKO_PANEL_STATE='$GEKKO_PANEL_STATE'`; removing any of the three things makes the contract fail.
- Code: `tools/pi-hitl.sh`; `tools/gekko-sidebar.sh`
- Limit: text regex only; the behaviour is tested by `tools/ws-test.sh` with a fake `pi`, outside the gate.
  In an active start, a `GEKKO_PANEL_STATE` already in the environment still rules.
  The pid is recycled: the file of a dead launch survives while another process uses that pid.
  The cards' fold state (`panel.ui.json`) is still one per directory.

### REQ-WS-010 — The shell is born with `IGNOREEOF=10` and `TMOUT=0`
`newSessionArgs` MUST include exactly one `-e IGNOREEOF=10` and one `-e TMOUT=0`, in that order, with and without a workspace.
This keeps a reflexive `Ctrl+D` at the prompt from closing the agent's shell and keeps bash from closing it for inactivity.
- **WHEN** `newSessionArgs("x", undefined)` and `newSessionArgs("x", "/ws")`.
- **THEN** both carry exactly two `-e`, the first followed by `IGNOREEOF=10` and the second by `TMOUT=0`, and keep `-d` and `-s x`.
- Code: `toolbox/gekko-workspace.ts` `newSessionArgs`; `toolbox/shell-session.ts` `session_new`
- Limit: pure function. Survival of a `Ctrl+D` is tested by `toolbox/tests/handler-harness.ts` with real tmux, outside the gate.
  `IGNOREEOF` is read only by bash and does not protect a program running inside or a typed `exit`.
  `TMOUT=0` does not override a `readonly TMOUT` from `/etc/profile` or `/etc/bash.bashrc`, nor remote timeouts of what runs inside (`ssh` keepalives, the remote shell's `TMOUT`).

### REQ-WS-011 — A workspace whose directory is a symbolic link is refused
`checkWorkspace` and `createWorkspace` (and with them `check`, `mode`, `scope`, `prompt`, `toolbox`, `touch`, `new` and the menu) MUST refuse a workspace whose directory —its last component— is a symbolic link (`lstat`, live or dangling).
The refusal MUST come before reading `scope.txt`, creating anything and touching a container, with a message that says to replace the link with the real directory.
A link in `engagements/` or higher up MUST keep being accepted.
- **WHEN** `engagements/alfa -> beta` (a real workspace) goes through each CLI command and through `new` with and without `--exec`; a dangling link goes through `new`; `engagements` itself is a link to another real tree and `check` and `mode` are requested.
- **THEN** each command exits ≠ 0 with `enlace simbólico` ("symbolic link") and `directorio real` ("real directory"), without output and without creating or modifying anything (the target workspace keeps its content, the dangling link's target is not created); with the link in `engagements/` they exit 0.
- Code: `toolbox/gekko-workspace.ts` `refuseLinkedWorkspace`, `checkWorkspace`, `scaffoldInto`; `tools/pi-hitl.sh` (uses `check` before Pi); `tools/ws-test.sh`
- Limit: `lstat` and the later use are not atomic: a link placed between them is not detected. A link inside the workspace (`scope.txt`, `exec`) is covered by REQ-TBX-001. An existing workspace that is a link stops starting: the operator replaces it with the real directory.

### REQ-WS-012 — The launcher warns on exit if the container is still running
In launches that start with an active mode, `tools/pi-hitl.sh` MUST print `[pi-hitl] contenedor activo: gekko-tb-<ws> (y su red gekko-net-<ws>); apagar: docker rm -f gekko-tb-<ws> gekko-net-<ws>` ("container active: …; shut down: …") when Pi ends, inside and outside tmux.
The notice MUST also name `gekko-op-<ws>` when the operator container is running, alone or together with `gekko-tb-<ws>`.
It MUST print only when `docker inspect` says a container is running at that moment (not according to the launch's mode: it can be brought up with Pi open).
There MUST be ONE exit path per branch (inside tmux, `cleanup_after_pi` prints the notice at the start, before silencing the output; outside, `trap … EXIT`).
The launcher MUST NOT replace the process with Pi via `exec` and MUST keep Pi's exit code.
The query MUST go behind `command -v docker` and `timeout`, with no query for no workspace (`none`).
The banner MUST say that the mode it shows is that of the launch (`shells    os (al lanzar)`, "at launch").
- **WHEN** the selftest reads `tools/pi-hitl.sh` and applies regular expressions over its text, mutating one clause at a time; and `tools/ws-test.sh` launches with a fake `docker` that says running / stopped / absent, and without a `docker` binary, inside tmux and outside, with a fake `pi` that exits with code 7, and with a workspace saved in `toolbox` without asking.
- **THEN** the text contract is met and each mutation makes it fail; the notice comes out (with the container name) only when it is running, also if the launch's mode was `os`; without docker nothing comes out and it does not hang; Pi's code arrives intact; the banner says `(al lanzar)`.
- Code: `tools/pi-hitl.sh` `notify_running_toolbox`, `cleanup_after_pi`, banner
- Limit: text regex only in the gate; the behaviour is tested by `tools/ws-test.sh`, outside the gate.
  Inside tmux the HUP/TERM/INT exits also warn; outside tmux only Pi's normal exit triggers the notice.
  The notice is information: it shuts nothing down.
  `docker inspect` with the daemon down prints nothing.

### REQ-WS-013 — Menu: every workspace in columns, by recent use, with a text filter
The list and the selection MUST show `[CTF]`, `[CLIENT]` or `[Sin clasificar]` without altering the name.
Colour is applied after computing the columns and omitted with `NO_COLOR`.
`pickFlow`'s menu MUST list every workspace in columns filled downwards (no line wider than `columns()` when one column fits; one cell per line if two do not).
The order MUST be: last used first, then by last use descending (`usedAt`), then unrecorded ones alphabetically, case-insensitive.
An answer MUST resolve in this order: Enter = last used; exact name (always wins over the filter); number, against the LAST drawn list (outside it is an invalid option); `n` = new.
Any other text filters by case-insensitive "contains" across ALL workspaces: one match enters directly, several are drawn numbered from 1 and become the last drawn list, none warns `sin coincidencias.` and leaves the list unchanged.
- **WHEN** the selftest drives `pickFlow` with a fake `PickIo` (`usedAt`, `columns`) and calls `menuGrid` with different lists and widths, with mixed types, with and without colour.
- **THEN** the grid numbers downwards, does not exceed the width and falls back to one column; the order is as described; filter, exact name and number resolve as stated; with 16 names at width 100 the menu takes fewer than 16 lines; names keep position, number and selection with and without colour; an assigned type is not asked again.
- Code: `toolbox/gekko-workspace.ts` `menuGrid`, `menuOrder`, `pickFlow`, `recordLastUsed`, `realPickIo`
- Limit: pure flow with injected I/O; the real terminal width and the last-use files (`.gekko-state/last-used/<name>`) are covered by `tools/ws-test.sh`, not the gate. Width is string `length`: double-width characters misalign the grid.

### REQ-WS-014 — Scope by editor: the draft goes through the same validator, and editing only comments out what was removed
On `e` at the targets question (new workspace or `r`) or at `¿Mantener este scope?`, the launcher MUST open the editor on a draft.
It MUST pass what was saved through the same validator as the targets line: `parseDraft` strips `#…` per line, drops empty lines, joins with commas (one line = one target; a name alone on its line is a name to resolve, not the label of the IP above) and calls `parseTargets`.
Rejections are listed with their reason and the editor reopens with what the operator saved.
Names ask the same `¿añadir? [s/N]`; an empty draft is zero targets.
An editor that does not run or exits ≠ 0 MUST warn, write nothing and go back to the question.
When editing an existing scope, an old line MUST be kept as is if its IP+label pair is still in the draft, and otherwise MUST be commented as `# (reemplazado <date>) <line>`.
New entries go at the end without duplicates.
A draft identical to the offered one MUST answer `sin cambios.` and not write.
Every live line written MUST be accepted by the broker.
- **WHEN** the selftest drives `pickFlow` with a fake `PickIo` whose `edit` returns saved drafts (valid, with rejections, with names, `null`, empty, identical) and calls `scopeTargets`, `draftText`, `parseDraft` and `editScopeText`.
- **THEN** `replaceScope` and `editScope` receive the saved draft's targets (labels included); a rejection is explained and the second draft is what was saved first; a `null` editor warns without writing; the identical draft calls neither `editScope` nor `replaceScope`; removed lines are commented with a date, kept lines are not moved or duplicated, and every live line is accepted by the real `scopeAccepts`.
- Code: `toolbox/gekko-workspace.ts` `scopeTargets`, `draftText`, `parseDraft`, `editScopeText`, `editTargets`, `askTargets`, `enterExisting`, `editInPrivateDir`, `realPickIo`
- Limit: launching the editor and the draft directory under `.gekko-state/` are covered by `tools/ws-test.sh`, not the gate. A launcher killed by a signal with the editor open leaves the draft directory. An editor that returns before saving gives «sin cambios» (no changes). `$VISUAL`/`$EDITOR` come from the operator's environment and run via `sh -c` before Pi starts.

### REQ-WS-015 — The launcher drops inherited variables it does not want, and the banner states the switches and the Pi configuration
`tools/pi-hitl.sh` MUST drop (`drop_inherited`) `GEKKO_EGRESS_SCOPE`, `GEKKO_EGRESS`, `GEKKO_EGRESS_HOSTS`, `DOCKER_HOST`, `DOCKER_CONTEXT`, `DOCKER_CONFIG`, `NODE_OPTIONS`, `BASH_ENV`, `ENV`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_EXEC_PATH` and every `GIT_CONFIG*`.
It MUST drop them before the first `node` and again after each environment file.
It MUST also drop `GEKKO_PG_ADMIN_PASSWORD`, `GEKKO_PG_ADMIN_ROLE` and `PGPASSWORD`.
Declarative environment files MUST additionally forbid `GEKKO_EXEC` and `GEKKO_PYTHON`.
The normal profile MUST respect `GEKKO_WS_ROOT`, `VISUAL`, `EDITOR` and `PI_CODING_AGENT_DIR`.
The launcher MUST normalise `GEKKO_WS_ROOT` to an absolute path.
In a pending onboarding, Pi uses a temporary copy of `models.json`, the extensions of REQ-WS-019 and a banner with the name, «Configuración pendiente» ("setup pending") and Alt+W.
It MUST refuse to start if `toolbox/gekko-guard.ts` is missing, empty or lacks `export default function gekkoGuard`, or if a `toolbox/guard/` module it imports is missing or exports nothing.
The normal banner MUST list each `GEKKO_ALLOW_*` exported as `1`/`true`/`yes`, the subagents state, the real path of `pi` (`readlink -f`, no control characters) and, in `toolbox` mode, the effective egress (`sólo scope`, `VPN (<file>)` or `internet`), and MUST warn when `GEKKO_DNS` is set.
It MUST warn, without refusing, about what `tools/pi-config-warnings.sh` finds: extensions, system prompts or `mcp.json` in `.pi/`, global Pi extensions, `packages` or `extensions` differing from `HEAD`, and how many harness files differ from `HEAD` (naming the guard when it is one).
When relaunching inside `tmux new-session` it MUST propagate `GEKKO_OVPN` only if the invoking shell had it (else `-u GEKKO_OVPN`).
On an `internet` + `GEKKO_OVPN` clash coming from `pi-hitl.env` it MUST say which file set it.
The banner MUST warn, without refusing, how many `kb/` notes `kb_manifest.py` flags or omits.
- **WHEN** the launcher text and mutated copies; the real launcher with a fake `pi` and those variables inherited or seeded in an environment file; the guard missing, empty or one byte; a directory name with `ESC`; and throwaway repos for the warnings.
- **THEN** Pi sees none of the dropped variables and does see the operator's own; an invalid guard prevents starting; each warning appears only in its case; the warnings script is silent when the tree equals `HEAD`.
- Code: `tools/pi-hitl.sh` (`drop_inherited`, guard check, `flag_on`, `env_warnings`, `banner`); `tools/pi-config-warnings.sh`; `toolbox/gekko-workspace-selftest.ts` `hygieneViolations`; `tools/ws-test.sh`
- Limit: the guard check is by shape, not by load: a guard that throws while loading is not detected (Pi continues without it). The text contract is a regex; the process contract lives in `tools/ws-test.sh`, outside the gate.
  A `BASH_ENV` already ran at line 1 of the launcher itself.
  A planted `.pi/extensions` is only warned about and still loads.
  It does not inspect `packages`, `shellPath` or `shellCommandPrefix` of Pi's global settings.
  Dropping `GIT_CONFIG_*` also hides an operator's own setting from the model's `git commit`.

### REQ-WS-016 — The network record is written by the launcher and the guard, one parser per output, failing closed
The launcher with an active workspace, after resolving the mode, and the guard, after a successful mode change or scope push, MUST append one line to `<root>/.gekko-state/net.<ws>.jsonl` with the same function, `captureNetRecord`.
In `os` mode it MUST read `ip -4 -json addr` and `route` of the host.
In `toolbox` mode it MUST read them from the sidecar `gekko-net-<ws>`, where the model has no shell, never from `gekko-tb-<ws>`; the timeout is 3 s.
Each output MUST have one parser and the line MUST come only from validated fields (IPv4, prefix 0–32, interface `[A-Za-z0-9_.-]{1,15}`).
Any other shape, more than 64 addresses or more than 256 routes writes no line.
The write MUST NOT follow links and MUST go to a regular `0600` file; past 1 MiB only the new line remains.
A failure MUST NOT prevent starting or changing mode, and the launcher prints nothing.
The model MUST NOT be able to write the record with `write`, `edit` or the shell forms of REQ-BRK-010.
The report module MUST read only the last 256 KiB without following links, skip lines over 16 KiB and discard whole any line with an invalid field.
- **WHEN** real, broken and hostile `ip` outputs and outputs at the caps; linked files, directories and nearly full files; the guard and the launcher with success and with failure; the model's write attempts; and hostile lines on read.
- **THEN** one line is written per successful change and none if anything fails, and the reader yields only whole, valid records.
- Code: `toolbox/workspace/net-record.ts` `captureNetRecord`; `toolbox/guard/exec-control.ts`; `tools/pi-hitl.sh`; `.claude/tools/findings_web_tests/addresses.py`
- Limit: **the model's `bash` runs on the host with the operator's user**: it can write the record by a form the guard does not read, or plant an `ip` in `PATH`, and mislabel an address, which stays visible.
  The gate uses fake `ip` and `docker`; the real sidecar is covered by `tools/toolbox-test.sh`.
  Only `tun`, `tap` and `wg` count as a tunnel.
  It is not refreshed when the VPN reconnects by itself.

### REQ-WS-017 — Per-workspace network choice in toolbox (`scope` / `vpn` / `internet`) and `*.<fqdn>` wildcards in `scope.txt`
Creation through the menu MUST defer the network to Alt+W.
For an active workspace in `toolbox`, `enterExisting` MUST show its network and offer `n` before starting Docker.
`Enter`/`s` keep `scope`, `v` keeps VPN `.ovpn` suggesting `last-ovpn`, and `i` keeps `internet`.
End of input aborts the change.
The `new` CLI MUST accept `--egress scope|internet` (default `scope`) and `--ovpn <path>` (only with `--exec toolbox`, mutually exclusive with `--egress internet`, validated before creating), rejecting invalid combinations.
The `egress` and `ovpn` CLIs MUST return what is stored (empty/`scope` for `none`) and fail closed on a non-regular, invalid or contradictory file.
`scopeWildcard` MUST accept only `*.<fqdn>` (lowercased, a base valid per `scopeName`, total length ≤ 253).
`parseTargets` and `parseDraft` MUST accept that form without DNS resolution (without swallowing the next token as a label) and reject any other token with `*`.
`scopeTargets` and `editScopeText` MUST keep live wildcards without duplicating them and comment out the removed ones with a date.
A wildcard MUST NEVER enter `egressEntry`, `scopePairs` or `parseScopeLine`.
- **WHEN** `pickFlow` reopens in `toolbox` and changes with `n` (`s`, `v` with `last-ovpn` and an invalid path, `i`, end of input, with and without a VPN conflict) or reopens in `os`; `new` with valid and invalid `--egress`/`--ovpn`; `parseTargets`/`scopeWildcard`/`parseDraft`/`editScopeText` over valid wildcards and fifteen invalid forms; and `tools/ws-test.sh` over the real menu and CLI.
- **THEN** each mode stores its configuration cleanly, invalid input is rejected without creating or destroying anything, and only `*.<fqdn>` wildcards are written and edited without DNS and never reach the filter, `/etc/hosts` or `parseScopeLine`.
- Code: `toolbox/gekko-workspace.ts` `enterExisting`, `scopeWildcard`, `parseTargets`, `parseDraft`, CLI `new`, `egress`, `ovpn`
- Limit: `scopeWildcard` validates the base with `scopeName` and no public-suffix list, so a two-label public suffix typed by hand would be accepted. A wildcard only matters to the guard's name checks: the egress filter works on IPs.

### REQ-WS-018 — The launcher reads environment and preparation as framed data and fails closed
`parse-env` MUST open `pi-hitl.env` and the credentials file with `O_NOFOLLOW|O_NONBLOCK`.
It MUST accept only regular UTF-8 files of up to 65536 bytes and interpret only declarative `GEKKO_*` or `NO_COLOR` assignments.
It MUST refuse `GEKKO_PYTHON`, drop the dangerous variables of REQ-WS-015 and run no shell.
The main file MUST override the initial environment and the credentials file MUST only fill keys absent from both.
`launch-prepare` MUST resolve mode, network, toolbox, `0700` sessions, network record, scope and prompt before opening coordination, in one call that keeps the workspaces root and the repo root separate.
For `none`, reading the scope MUST follow the same semantics as the guard.
Both commands MUST emit tab-separated records only after finishing their work and end with `OK\t1`.
The launcher MUST validate the sentinel, the keys and the enums before exporting, with no `source` or `eval`.
- **WHEN** valid, duplicated, linked, FIFO, over-64 KiB and shell-substitution files; `GEKKO_PYTHON`, dangerous variables and values with an unescaped quote; and a `none` preparation with different roots, a linked scope and a safe or linked prompt.
- **THEN** only the allowed data reaches Pi, every unsafe input fails without a partial frame, the scope shown equals the one the guard reads, an unsafe prompt does not open coordination, and the preparation creates the prompt and the sessions before the final frame.
- Code: `toolbox/gekko-workspace.ts` CLI `parse-env`, `launch-prepare`; `tools/pi-hitl.sh`; `tools/ws-test.sh`
- Limit: the parser contains no shell, so it does not reproduce every expansion. The allowed variables remain the operator's authority and `launch-prepare` does not roll back directories already created if a later step fails.

### REQ-WS-019 — Tools in the pending TUI
A pending session MUST prevent tool use except reading regular files under the real KB root once the guard is verified.
It MUST reject paths with symbolic links and files with more than one hard link.
The launcher MUST hold the input until the guard confirms that only `read` is announced.
The temporary profile MUST load only `shell-session.ts`, `gekko-guard.ts` and `gekko-banner.ts`.
The pending state MUST exclude coordination, delegation and startup services, and any extra Pi arguments.
The Alt+W mode change MUST be limited to the operator in a TUI context, with no turns, queued messages or running tools.
`shell-session.ts` MUST refuse to start shells while activation is pending.
While onboarding is pending, Alt+T and `/gekko-telegram` MUST stay inactive: startup opens no approval channel and starts no notifier.
- **WHEN** tools are injected before and after startup, an unexpected tool set, writes, shell commands, outside paths, links, session changes or a mode call outside the panel.
- **THEN** the startup signal requires the right selection and unauthorized attempts are blocked; the execution-path check keeps Alt+W's boundary; guard blocks leave a trace; the panel shows «pendiente» ("pending") with no executable mode.
- **THEN** activation replaces the prompt notice, keeps the conversation and keeps the active text on Pi reload; if Pi refuses to enable tools, the session returns to that state and keeps only `read` or closes.
- Code: `toolbox/gekko-guard.ts`, `tools/pi-pending.py`; cases in `toolbox/gekko-harness-selftest.ts`
- Limit: in-process controls and a path check before reading. They are not process isolation and do not cover a concurrent replacement of the file by another local user. The real Pi session with a local provider is verified apart, in `tools/tui-onboarding-test.sh`.

### REQ-WS-020 — Validity of the confirmation and exclusion between sessions
The picker's configuration changes, Alt+W, Alt+P, `/gekko-toolbox off` and `/gekko-internet` MUST re-check the values and the version under per-workspace exclusion after the dialog and before modifying files or replacing containers.
Creation and the Toolbox start MUST respect the exclusion without the child process waiting for its parent.
- **WHEN** another session saves, replaces or modifies and restores the scope or network during the review, the chosen VPN file changes, or the lock stays busy.
- **THEN** the earlier confirmation is rejected without applying or replacing resources and a new review is required.
- **THEN** an Alt+W failure keeps the scope removals even if an addition was rejected in the same edit.
- **THEN** in active workspaces Alt+W MUST save removals before applying the mode and additions only after verifying it; if the mode change fails, the next start keeps the removals without the new additions.
- **THEN** if the final check detects a file replacement, the session MUST keep the removals, discard the failed additions in memory and push the resulting scope to the filter before releasing the lock, with the error handling of REQ-EGR-003.
- **THEN** the Toolbox CLI shares the parent's locked descriptor during activation, and releasing the lock after a failure allows a retry.
- Code: `toolbox/workspace/onboarding.ts`; `toolbox/gekko-onboarding-selftest.ts`
- Limit: cooperative exclusion. Whoever controls the host can write without taking the lock.

### REQ-WS-021 — Alt+W draft, scope and network
The TUI MUST show name, type, scope, execution and network.
It MUST separate the draft from the saved state and from this session's permissions.
Before writing it reviews additions, removals and network changes and confirms the effective set.
OS warns about local execution.
- **WHEN** the scope is edited, cancelled or corrected, names are resolved, Toolbox is chosen, or incompatible networks and containers are detected.
- **THEN** only confirmed resolutions are added, the history of removals is kept, wildcards and VPN are validated, and Toolbox's default network stays restricted to the scope.
- **THEN** a VPN together with internet, foreign resources and replacements without a specific confirmation are rejected; cancelling keeps the data.
- Code: `toolbox/workspace/onboarding.ts`; `toolbox/gekko-onboarding-selftest.ts`

### REQ-WS-022 — Explicit activation and recovery
The first activation MUST require a valid non-empty scope, an explicit mode, an idle session and confirmation of the summary.
The type grants no permissions.
The local state becomes active only after checking persistence, the execution result and the tools.
No other pending session adopts the activation without confirmation.
- **WHEN** saving, Docker or tool enabling fails, the process is interrupted, or the complete configuration is confirmed.
- **THEN** a failure during onboarding keeps the session pending or closes it and allows a retry.
- **THEN** a failed Toolbox start never selects OS; a successful confirmation enables the current session and keeps the configuration on reopening; mounted files keep their inodes.
- Code: `toolbox/workspace/onboarding.ts`; `toolbox/gekko-onboarding-selftest.ts`
- Limit: Docker and the files are not one transaction: already started resources and partial data can remain. The activation decision is saved last.

### REQ-WS-023 — Operator activation of PostgreSQL
Onboarding, the record, the mailbox query and closing MUST use the same data root, including `GEKKO_WS_ROOT`.
Executed scripts MUST come from the repository regardless of that root.
With an initialised local installation, the TUI MUST offer to prepare findings and mailbox at onboarding and allow resuming it in Alt+W, placing `PostgreSQL · Hallazgos y buzón` next to the configurable options before the closing actions (`Guardar` and `Cancelar`).
It MUST use the existing migration flow, once the onboarding lock is released, without installing PostgreSQL, changing session or altering permissions.
- **WHEN** a pending migration is detected with an available installation and a valid source.
- **THEN** the TUI identifies the workspace, warns of the storage change and of the JSONL copy if any, and demands explicit confirmation.
- **THEN** only the verified source is handed to the CLI; postponing, not being idle or a failed check prevent starting the migration; availability is announced only after verifying the result; without an installation, onboarding keeps its steps.
- **WHEN** an onboarding session has a valid `pending` decision, a ready installation and a `new` source with zero rows.
- **THEN** the summary MUST anticipate preparing the empty record and the mailbox, and only then may both actions be confirmed together; cancelling keeps the pending state and postponing completes only onboarding.
- **THEN** an empty file, a missing decision or a recovery from `applying` requires a separate review.
- **WHEN** `active` was saved.
- **THEN** the TUI MUST release the lock, re-check identity, root and idleness and hand over the original revision; a PostgreSQL failure keeps the onboarding; the TUI explains when to reopen or, in a degraded session, to use `/gekko-coord replace-session` and verify `active` with `/gekko-coord status`.
- **THEN** the import MUST NOT change the identity or resend messages.
- Code: `toolbox/workspace/onboarding.ts`, `toolbox/gekko-onboarding-selftest.ts`, `tools/tui-onboarding-test.sh`, `.claude/tools/coord_pg_selftest.py`

### REQ-WS-024 — Onboarding identity and mode resolution
The launcher MUST resolve the pending onboarding before preparing services and before assuming OS mode.
- **WHEN** a valid onboarding mark lacks a local decision, is truncated or is a link.
- **THEN** without a decision the mode is `pending`, and a defective mark makes the resolution fail; a legacy workspace with no mark and no decision keeps its mode.
- Code: `toolbox/gekko-workspace.ts`, `tools/pi-hitl.sh`
- Limit: the identity and the local storage do not protect against an operator who controls the host.

### REQ-WS-025 — LLM endpoint manager (`/gekko-endpoint` and `gekko-endpoint.sh`) under a single profile lock
`probeOpenAiEndpoint` MUST query only `<baseUrl>/models` with a 3000 ms total wall-clock deadline, zero redirects (a 3xx fails closed without following `Location`) and a cut at 256 KiB.
The `Authorization: Bearer` header MUST be sent only over `https:` or to `localhost` or a literal IPv4 of `127/8`, `10/8`, `172.16/12`, `192.168/16` and `100.64/10`.
Over `http://` to a name or public IP it MUST be omitted and a `401`/`403` MUST explain it.
Every write of `models.json`, `modealias.json`, `.gekko-state/env` and `pi-hitl.env` MUST go through `tools/setup_profile.py` (`endpoint-apply`, `endpoint-remove`, `comment-hitl-ovpn`) under `.gekko-profile.lock`.
The secret goes by stdin, never by argv, and `operation_pending`, links and foreign files are rejected.
`keyVar` MUST match `^GEKKO_[A-Z0-9_]{1,32}_KEY$`, MUST NOT be reserved by another provider or collide with another `apiKey`, and `models.json` MUST carry only `${keyVar}`, never a literal secret.
The in-memory key MUST enter only through `setProviderKeyInProcessEnv`.
In toolbox mode the model MUST NOT read or write `.gekko-state/env`, `pi-hitl.env` or `~/.pi/agent/{models,modealias}.json`, nor invoke these scripts (REQ-OP-006).
Choosing `Sin clave (motor local)` ("no key, local engine") MUST replace the stored key with `local` and MUST NOT keep the previous secret, in any language.
`/gekko-endpoint` MUST list the providers of `ctx.modelRegistry`, own and built-in, with their credential state.
A built-in provider without credential MUST connect through Pi's own `/login <provider>`; Gekko MUST NOT ask for or store its key.
«Use in this session» MUST call `pi.setModel` and report a `false`.
The default and the subagent model MUST be saved with `endpoint-apply` and `select`, which writes only `GEKKO_PROVIDER`/`GEKKO_MODEL` or the `sub-128k` alias.
Setting the default MUST NOT change the alias, and the alias MUST take from the target model `contextWindow` (rejected if Pi does not report it), `maxTokens` (never larger), `reasoning` and `input`.
When an own provider's URL changes keeping its key, `endpoint-apply` MUST reject with `key_url_changed` unless `keepKeyForNewUrl`, and the TUI MUST ask for confirmation naming both URLs before any request, the probe included.
A new own provider MUST NOT take a name Pi already lists (TUI) nor one with an `auth.json` entry (`login_name_taken`; unreadable, `auth_unreadable`), because Pi would send the `/login` key to its URL.
Cancelling a dialog MUST NOT change disk, environment or session, in both languages.
- **WHEN** a local server answers with hostile IDs, 401, 302, more than 256 KiB or slow drip; a provider is applied or removed with a collision, a reserved key, `$`/backtick, `operation_pending` or links; models are chosen, set or cancelled; a provider URL is edited keeping its key; a name Pi lists is added.
- **THEN** each hostile case fails closed with a sanitised diagnostic and no echo of the key, the profile keeps `GEKKO_LLM_URL`/`GEKKO_LLM_KEY` and `doctor` validates the mutated profile; only what was chosen changes, and without confirmation no request leaves for the new URL.
- Code: `toolbox/workspace/endpoints.ts` `runEndpointsSelftest`; `toolbox/guard/tui-endpoint.ts`; `toolbox/gekko-endpoint-cli.ts`; `tools/gekko-endpoint.sh`; `tools/setup_profile.py`
- Cases: `tools/setup_profile_selftest.py`, `tools/ws-test.sh`, `toolbox/gekko-guard-selftest.ts`.
- Limit: Pi's `ctx.ui.input` does not mask the key in the TUI; `tools/gekko-endpoint.sh --prompt-key` uses `read -s`. A model id with `@` or `~` works only in the session. Pi does not expose each provider's environment variable: see `pi --help`.

### REQ-TBX-001 — The workspace's mode: stored in a file, OS if missing, error if not understood
`parseExecMode` MUST return `os` when there is no file, the mode when the text is exactly `os` or `toolbox` (with spaces or a line break around), and `null` for any other text.
The `mode` command MUST print the mode and exit 0, or exit ≠ 0 with a message when the content is not understood.
`new` without `--exec` MUST NOT write the file; with `--exec` MUST write it, and MUST reject a value that is neither `os` nor `toolbox`.
The launcher and the CLI MUST NOT read a mode file (`exec`) or scope file (`scope.txt`) that is not a regular file (symbolic link, FIFO): they fail with a reason, without staying reading.
`writeExecMode` MUST store the mode (Pi stores it after an operator confirmation).
If `exec` does not exist it creates it exclusively, without following links.
If it exists, it opens it without following links, requires a regular file and writes IN PLACE (same inode: the container mounts it by inode, REQ-TBX-007; no rename or temporary file).
`writeExecMode` MUST refuse a value that is neither `os` nor `toolbox`.
- **WHEN** `parseExecMode` with `null`, `os`, `toolbox`, variants with spaces and line break, and invalid values (`OS`, `docker`, empty, two words); a workspace without a file, with each mode and with invalid content goes through `mode`; `new` with and without `--exec`; `exec` and `scope.txt` replaced by a symbolic link and by a FIFO go through `mode`, `check` and `scope`; `writeExecMode` over a temporary directory: without a file, with an existing one (also to a shorter value), with an invalid mode, with a symbolic link (live and dangling) and with a FIFO.
- **THEN** `os` without a file; each valid mode; `null` and exit ≠ 0 for the invalid; `new` leaves or not the file depending on the option; the non-regular files exit ≠ 0 with their reason; `writeExecMode` creates, rewrites keeping the inode number, leaves no remains, and refuses link, FIFO (without blocking) and invalid mode without touching anything.
- Code: `toolbox/gekko-workspace.ts` `parseExecMode`, `readRegularFile`, `writeExecMode`, CLI `mode`, `new`, `check`, `scope`
- Limit: the file is text that anyone with access to the workspace can change (in toolbox, no longer from the container: REQ-TBX-007).
  The write in place is not atomic: a reader sees the new text, never an empty one; a process that dies halfway leaves one of the two texts or their mix, which `parseExecMode` rejects.
  `readRegularFile` opens with `O_NOFOLLOW` and verifies the descriptor: it covers the CLI, not the guard, which reads `scope.txt` on its own.

### REQ-TBX-002 — Interactive creation defers execution until activation
The menu MUST create with name and type without choosing execution.
The first activation MUST require an explicit choice between OS and Toolbox.
The `new` CLI keeps its default mode and its options.
- **WHEN** both fields are completed, the flow is cancelled before finishing, the configuration is postponed, or an earlier workspace is opened.
- **THEN** only a complete creation publishes the pending state with an empty scope and no `exec`; the mode of an earlier workspace does not change.
- Code: `toolbox/gekko-workspace.ts`, `toolbox/gekko-workspace-selftest.ts`
- Limit: `tools/ws-test.sh` exercises the real menu and `tools/tui-onboarding-test.sh` checks the activation in Pi.

### REQ-TBX-003 — The workspace's container: name, minimal mounts and never adopting a different one
`toolboxRunArgs` MUST create `gekko-tb-<ws>` detached from the process, with `--init`, `--network container:<sidecar ID>`, `--cap-drop=MKNOD` and as only mounts the workspace (write), `.claude/tools` (read-only) and those of REQ-TBX-007.
It MUST NOT carry `NET_ADMIN`, `/dev/net/tun` or the `.ovpn`.
`netRunArgs` MUST create the sidecar `gekko-net-<ws>` with `--init`, `NET_ADMIN`, `--cap-drop=MKNOD` and `/dev/net/tun`, with no mounts except the `.ovpn` read-only, whose path is absolute.
`toolboxPlan` MUST create if it does not exist, start if stopped, reuse if running and refuse if it differs from what is expected, with the `docker rm -f` in the message.
Before the ACL, starting or reusing MUST require in both containers: the configured image, unprivileged, `CapDrop` exactly `MKNOD`, isolated PID, user and IPC, no added security options, devices, ports, hosts, DNS or restart policy, `rprivate` binds, and `sleep infinity` with the image's entrypoint and user.
It MUST additionally require, in the sidecar, a single bridge network and only `NET_ADMIN` and `/dev/net/tun:rwm`; in the model's container, the validated sidecar's network, none of its own, and no capability or device.
`ensureToolbox` MUST apply the default ACL to the workspace and its first-level directories, and return the 64-hex ID that later `docker start` and `exec` use.
Without docker, image, permission or ACL it MUST exit ≠ 0 with the reason, creating nothing.
- **WHEN** the arguments with and without `.ovpn`; the plan in each state; `inspect` outputs that differ in a single field each time, also old containers, ones joined to another network or orphans; and each docker or `setfacl` failure.
- **THEN** the arguments are the exact ones and name neither the repo nor another workspace, and any difference is refused without ACL or `start`.
- Code: `toolbox/gekko-workspace.ts` `toolboxRunArgs`, `netRunArgs`, `toolboxPlan`, `ensureToolbox`
- Limit: the gate uses an injected docker; the real one is tested by `tools/toolbox-test.sh`. The model runs as root in its container, with `NET_RAW` and without creating interfaces or routes. A path with `:` is rejected.
  Adoption checks one instant: it does not protect against whoever uses docker afterwards.
  Using the ID is not enough, because docker also resolves a name equal to the ID: the guarantee comes from comparing the `inspect` ID (REQ-TBX-009), which operations on already created shells do not repeat.
  tmpfs options and resource limits are not compared.

### REQ-TBX-004 — In toolbox mode tmux is invoked inside the container, and without a container it is not invoked
`tmuxCommand` MUST return `tmux <args>` in `os` mode and `docker exec <container> tmux <args>` in `toolbox` mode, without altering the arguments.
It MUST fail in `toolbox` mode when there is no container name.
- **WHEN** `tmuxCommand` in each mode with arguments carrying spaces, `;` and quotes; and in `toolbox` mode without a container or with an empty name.
- **THEN** the executable and the arguments are the expected ones, one per element and untouched; without a container it throws.
- Code: `toolbox/gekko-workspace.ts` `tmuxCommand`; `toolbox/shell-session.ts` `tmux`; `toolbox/gekko-guard.ts` shell refresh
- Limit: pure function; the handler harness and `tools/toolbox-test.sh` verify the Docker path.
  The container name comes from Pi's process environment.
  Each `tmux()` call of `shell-session.ts` receives the place of the shell it operates on and uses the current mode only without it (REQ-TBX-011).
  Deliberate exception: the mirror window of a toolbox shell, its mark and its closing (`new-window`, `set-option -w`, `kill-window`) always go to the host's tmux, with the place `os` forced, and the attaching client runs inside the container (REQ-TMUX-017).

### REQ-TBX-005 — The guard blocks the `bash` that names a scope host (always in toolbox; in `os` with a workspace and tmux, or by opt-in), except the ledger CLI
In `toolbox` mode, a `bash` naming an approved scope entry MUST be blocked, unless it is exactly an invocation of the ledger CLI.
The mode that counts is the current one at each call, also during `levantando` ("coming up") and `caída` ("down").
`ledgerCliOnly` MUST accept only `[python3 ]<path to findings.py> add|set|list|render …` without `;`, `&`, `|`, `$`, backtick, `<`, `>`, backslash or line break.
`toolboxBashBlock` MUST decide with the scope the guard already has approved in memory, without the always-admitted local addresses, and MUST NOT reread `scope.txt`: no state of the file on disk lets an approved host through.
It MUST also cover the exact FQDNs of the scope (a line that is only an FQDN, or the label of an IP), case-insensitively and with a label boundary on both sides, and any subdomain of a `*.<fqdn>` wildcard, but not its root domain or foreign domains.
A name MUST NOT add addresses to the scope.
In `os` mode it MUST apply with an active workspace and `tmux` on the host, or without a workspace only with `GEKKO_OS_SHELLS_ONLY=1` and `tmux`; both are read once at load and the model does not change them.
Without `tmux` it MUST NOT apply in `os`, and the operator MUST see it in the panel detail and in a notice at session start.
The scope, DoS and destructive decisions MUST NOT change with the mode.
The reason MUST send the model to `session_*` for the target and to `write` or `edit` for files, without repeating the command; in `os` it does not say «toolbox».
If the blocked `bash` is a ledger `add` or `set`, the reason MUST say why the exception does not apply and name the `-file` forms (REQ-LED-024).
`write` and `edit` MUST NOT go through this block.
- **WHEN** valid ledger invocations and attempts to chain, substitute or redirect; the real handler with `scope.txt` deleted, empty, broken or changed with the same mtime; each mode and state with real mode changes, with and without `tmux`, workspace and opt-in; exact names, look-alikes, subdomains and wildcards; `write` and `edit` with a payload.
- **THEN** only the clean ledger and what does not name the target pass through `bash`, with the matching reason, and `session_send`, `write`, `edit` and loopback continue; the block follows the current mode from the moment of the change, using the REAL `changeToToolbox()` and `changeToOs()`.
- Code: `toolbox/gekko-workspace.ts` `ledgerCliOnly`; `toolbox/gekko-guard.ts` `toolboxBashBlock`, `loadScope` (`approved`), `changeToToolbox`, `changeToOs`; `toolbox/guard/os-shells.ts`
- Limit: recognition is textual: a name built in parts or encoded, a subdomain of an exact FQDN and IPs that `TARGET_RE` does not read escape.
  In `os` it is a flow rule, NOT containment: a script created with `write` and run by `bash`, or a variable, skips it. Hard containment is `toolbox` mode with its filter (REQ-EGR-001..007).
  The exception lets any `findings.py` argument through, also a ledger outside the workspace.

### REQ-TBX-006 — The model's prompt says the mode and, in toolbox, where each thing runs
`workspacePromptBlock` with a workspace MUST describe both modes, the same in both, say which one rules at launch and that the operator can change it.
For `toolbox` it MUST say: the container `gekko-tb-<ws>`; that the shells and `bash` run inside (without `kb/`, except `findings.py` by host exception) and the native `grep` and `read` tools run on the host for the KB; that what goes against the target goes through a shell; that it sees only the workspace, with `exec`, `scope.txt` and `AUTHORIZATION.md` read-only; that its network is filtered to the scope, with no DNS or mirrors; that the VPN runs outside, the pivot goes through SOCKS and only the operator widens the scope; that in toolbox the container's own address is always in scope (REQ-SCP-005) and what to do if it is blocked right after a VPN reconnect; that `.pi-sessions` looks empty; and how to attach.
It MUST say that `session_new` reports `lugar=` and that, if it fails naming a toolbox state, the model stops and warns the operator, without retrying elsewhere.
It MUST say that a target can be named by its `scope.txt` label, already in `/etc/hosts`.
It MUST describe the `scope` and `internet` egress, say which rules, that `internet` does not widen `scope.md` and that the default DNS is used with no literal DNS server IPs.
For `os` it MUST say that what goes to a scope host goes through `session_new`/`session_send`, with the ledger and `write`/`edit` exceptions, only if that routing can apply (`hostHasTmux()` or `on`), whatever the launch mode.
The `prompt <ws> <mode> [egress]` CLI MUST receive the mode already resolved and reject a missing or invalid mode, egress or routing value.
- **WHEN** the block and the CLI for each mode, egress and routing, for `none` and with invalid values.
- **THEN** the texts differ only in what rules at launch, `none` names no container and invalid input exits ≠ 0.
- Code: `toolbox/workspace/prompt.ts` `workspacePromptBlock`, CLI `prompt`
- Limit: it does not prove the model follows it. After a live change the prompt is stale, which is why it points to `lugar=`. In headless mode the guard does not know the container's own address (limit of REQ-SCP-005) and blocks it even if the prompt says otherwise.

### REQ-TBX-007 — The container does not change what decides mode, scope and authorization and does not see Pi's session store
The container MUST receive `<ws>/exec`, `<ws>/scope.txt` and —only if it is a regular file— `<ws>/AUTHORIZATION.md` mounted read-only over themselves, and an empty tmpfs on `<ws>/.pi-sessions`.
`ensureToolbox` MUST fail without calling docker when `exec` or `scope.txt` are not regular files (lstat, without following links) or when `<ws>/.pi-sessions` is not a directory: it never lets docker create a directory in their place.
The launcher MUST create `<ws>/.pi-sessions` on the host before bringing the container up.
Adoption MUST require exactly that set of mounts (AUTHORIZATION.md mounted if and only if today it is a regular file).
- **WHEN** `toolboxRunArgs` with and without AUTHORIZATION.md; the mounts check with each piece absent, writable, on another path or of another type; `ensureToolbox` with a container without the tmpfs, with AUTHORIZATION.md mounted or not, and with `exec`, `scope.txt` or `.pi-sessions` absent, links, FIFOs, directories or files; and, with real docker (`tools/toolbox-test.sh`): a file written on the host in `.pi-sessions` is not seen from the container and one written from the container does not appear on the host; from the container, deleting, overwriting, truncating and replacing by rename each of `exec`, `scope.txt` and `AUTHORIZATION.md` fails and the host copies stay intact; and the workspace by ACL remains writable by the container.
- **THEN** the arguments and the adoption match the expected set; each absence or wrong type exits ≠ 0 with a reason and without `docker run`; in real docker each attempt fails and the host files keep their content and their inode.
- Code: `toolbox/gekko-workspace.ts` `toolboxRunArgs`, `toolboxMountsOk`, `ensureToolbox`; `tools/pi-hitl.sh` (creates `.pi-sessions`)
- Limit: files are mounted by inode: a host edit that replaces the file by rename is not seen by the container until it is recreated (`docker rm -f`); in-place edits are.
  An `AUTHORIZATION.md` created or deleted after the container exists makes adoption refuse until it is recreated.
  Other workspace files (`notes.md`, `loot/`, `scripts/`, the ledger) stay writable by the container, which runs as root with `NET_ADMIN`: this is not containment of them.
  The tmpfs masks the path; a container process can still write (in memory, 1 MiB) inside it.
  Whoever uses docker as the operator is outside this limit.

### REQ-TBX-008 — Identity and names of the shells in toolbox
`socketDir` MUST resolve according to the place the caller asks for: in `toolbox`, always `<GEKKO_WORKSPACE_DIR>/.gekko-sockets`, ignoring an inherited `GEKKO_TMUX_DIR`; in `os`, the inherited `GEKKO_TMUX_DIR` or `<tmp>/gekko-sockets` if they fall outside the workspace by real path, and otherwise it MUST throw.
«Inside» is decided by real paths (a directory that does not exist yet is resolved by its nearest existing parent), not by the name `engagements`.
`shell-session` MUST refuse, before using it, a sockets directory that is a symbolic link.
In both modes `session_new` MUST reject a name outside `^[A-Za-z0-9_@][A-Za-z0-9_@-]{0,63}$` without creating anything.
In toolbox the attach command MUST name `gekko-tb-<ws>`, not the ID, with the socket in POSIX quotes and the exact target `-t '=<name>'` (REQ-TMUX-018).
The identity of an own shell MUST include the tmux server's `#{start_time}`, so that a restarted server with the same pid is not taken for the original.
- **WHEN** `socketDir` with each place, launch mode, `GEKKO_TMUX_DIR` (outside, inside, the workspace itself, a sibling with the same prefix, via a symbolic link that points to the workspace or leaves it) and workspace (also given by a link); the name pattern with valid and invalid ones; and, in the handler harness with real tmux (`toolbox/tests/handler-harness.ts`, both modes): `session_new` with a hostile name in toolbox, a sockets directory replaced by a symbolic link, and a restarted server that reuses the pid.
- **THEN** the path and the names are the expected ones (and it throws when there is no room outside the workspace); the handler fails with a reason without creating a session or listing; a shell whose server restarted is not handled.
- Code: `toolbox/gekko-workspace.ts` `socketDir`, `SHELL_NAME_RE`; `toolbox/shell-session.ts` `assertSockDirNotLink`, `ours`
- Limit: it matters because a host tmux with its socket in the container's mount lets the container execute on the host. The wiring is tested by the harness, outside the gate. No check covers the race between resolving and using. The panel record identifies the server only by pid.

### REQ-TBX-009 — `session_new` in toolbox proceeds only with the toolbox `lista`, and never creates the shell elsewhere
`execSessionDecision` MUST always accept in `os` mode and, in `toolbox`, only with the state `lista` ("ready").
In `toolbox` with another state, `null` or absent it MUST refuse with a note in Spanish that names the state and the reason, says the shell was not created and tells the model to warn the operator without creating it by another route.
The reason comes out without controls or tmux styling and at most 160 characters.
`execStateAtLoad` MUST give `lista` in `toolbox` with a lowercase 64-hex ID and `caída` with a reason otherwise, only when there is no written state; in `os` it does not touch it.
Before creating, `session_new` MUST check the identity with `docker inspect --type container` on the ID: only the exact output `<id> true` passes (`containerIdentityVerdict`).
Any other output, an error or an expired deadline is a FAIL without creating anything in the container or on the host, with and without a TUI.
After loading, nobody MUST reread the `exec` file: `session_start` does not change the mode, the ID or the state.
With a TUI, in `toolbox` and `lista`, the 3 s timer MUST call `checkToolbox`, also without shells: the same `inspect`, asynchronous and with a 3 s deadline; anything other than `<ID> true` moves the state to `caída` with a reason and redraws.
`checkToolbox` MUST NOT return from `caída` to `lista`, query docker outside that case, overlap with itself or override a mode change in flight; the timer MUST NEVER throw.
- **WHEN** the pure functions with each mode, state, ID and output, also hostile; `checkToolbox` and the real guard with a fake docker and captured timers; and `session_new` in the handler harness with an intermediary `docker`.
- **THEN** only the running ID allows creating or staying `lista`; everything else fails closed with its note, with no extra calls and no session created.
- Code: `toolbox/gekko-workspace.ts` `execSessionDecision`, `execStateAtLoad`, `containerIdentityVerdict`; `toolbox/gekko-guard.ts` `checkToolbox`
- Limit: the order inside `session_new` and the real docker are tested by the harness, outside the gate. Identity is checked at creation: afterwards the stored place rules (REQ-TBX-011), and between the `inspect` and the `exec` a race remains that fails without reaching another container.
  A hung docker leaves the toolbox `caída` even if alive; the way out is retrying from the overlay. Worst-case detection: 6 s. Without a TUI there is no periodic check.

### REQ-TBX-010 — The execution mode is changed with Pi open only from Alt+W, the overlay and `/gekko-toolbox`, lives in memory and is saved only when the change succeeds
`changeToToolbox()` MUST refuse without a valid workspace, invoking nothing and saying how to create one.
With a workspace it MUST go to `levantando` with `GEKKO_EXEC=toolbox` and without `GEKKO_TOOLBOX`.
It MUST create `exec` if missing (with `toolbox` during the onboarding that chose it, with `os` in an active session) and run the same CLI as the launcher (`gekko-workspace.ts toolbox <ws>`), asynchronous and with a 120 s deadline.
Only with exit code 0 and a 64-hex ID MUST it set `GEKKO_TOOLBOX` and `lista`, and only then save `toolbox`.
On any failure it MUST end `caída` with a reason without controls of up to 160 characters, the mode in `toolbox` (it never goes to `os` on its own) and the file unchanged.
There MUST NOT be two starts at once, and the result of one that is no longer current is discarded.
If the mode cannot be saved from the policy overlay in an active session, the Toolbox MUST stay `lista` in memory and say so, without writing through a link.
Alt+W MUST require saving before moving to the host.
If it cannot save a Toolbox, it MUST withdraw its ID and leave it `caída`.
At first activation a failure restores the lock (REQ-WS-022).
`changeToOs()` MUST set `os`, delete the ID and the state and save it, without invoking docker: the shells stay where they were born (REQ-TBX-011).
A running Pi's mode lives in memory (`GEKKO_EXEC`, `GEKKO_TOOLBOX` and `runtime.exec`, always together): Pi MUST NOT adopt another session's changes to `exec`.
It may reread the file to show differences or detect a stale confirmation.
`changeToToolbox`, `changeToOs` and `toolboxOff` MUST be reachable only from Alt+W, the `/gekko-policy` overlay and `/gekko-toolbox` in the TUI; no model tool reaches them, and `shell-session.ts` neither imports them nor writes the mode.
- **WHEN** both functions with a fake CLI: without a workspace, success, each failure, overlapping starts, return to `os` in flight and `exec` as a link; the text of the two modules and bent copies against the contract; and, outside the gate, real docker.
- **THEN** environment, state and file are as stated at each step, and each bent copy gives a violation.
- Code: `toolbox/gekko-guard.ts` `changeToToolbox`, `changeToOs`; `toolbox/guard/exec-control.ts`
- Limit: Docker failures are simulated and the contract is a regex over the text. It does not prove WHO presses the key: the model can type in the TUI, and with its `bash` it can write `exec` for the next launch by forms the broker does not see.
  A running container is ADOPTED after the REQ-TBX-003 check, even if the text said «create». Discarding a result does not cancel the CLI: the container may be left created.

### REQ-TBX-011 — Each shell remembers where it was born and is handled only there; the sockets directory comes from that place
`session_new` MUST read the place (mode and container) before the first `await`, store it in the shell and in the panel record, and say it in its result (`lugar=os` or `lugar=toolbox`).
Every operation on an own shell, also probes and closes on failure, MUST use that shell's place, however the mode changes.
A replaced container is another place.
The sockets directory MUST come from `socketDir` with that place: `<ws>/.gekko-sockets` in `toolbox`, outside the workspace in `os`; without a safe place it FAILs creating nothing, a link is rejected and the workspace is validated before creating anything.
`session_list` MUST query the current place and that of each own shell, label each entry and take as own only the one matching in socket, name and place.
`session_new` MUST refuse a name already used by a live own shell in the other place.
The panel refresh MUST probe each shell where it was born; one without a place is treated as the host's.
- **WHEN** the pure functions with equal, different and repeated places; the real guard with fake `tmux` and `docker` and shells of each place in both modes; and, in the harness, mode changes with live shells.
- **THEN** no shell is queried or handled by the wrong place and the new one is born in the current one.
- Code: `toolbox/shell-session.ts`; `toolbox/gekko-workspace.ts` `socketDir`
- Limit: the wiring of each operation is tested by the harness, outside the gate, and nothing detects a new operation that forgets to pass the place. Only a live own shell counts: after `session_start` the name is free.

### REQ-TBX-012 — `/gekko-toolbox off` stops only this workspace's container, with confirmation, and always leaves a way out of `caída` inside Pi
`/gekko-toolbox` MUST refuse outside the TUI and, without `off`, show mode, state and usage without calling docker.
`toolboxOff` MUST refuse without a workspace or in `levantando`; otherwise it does a fresh `docker inspect` by name with a 3 s deadline.
If the `inspect` fails, the container does not exist or its ID is not the one this session validated, it MUST NOT stop anything and MUST offer, with confirmation, to go from `toolbox` to `os`.
With the own container it MUST ask for a confirmation that says name, short ID, that ALL the shells inside die and how many this session knows, that its VPN goes down, that the mode goes to `os` and what happens with the `bash` block (`toOsBlockNote`); already stopped and in `os` it only says so.
After accepting it MUST run `docker stop` by ID, close those shells in the registry and go to `os`; if it fails, it says so and does not change the mode.
Rejecting changes nothing.
It MUST also stop by ID `gekko-op-<ws>` if joined to the same sidecar, and `gekko-net-<ws>`; with `gekko-tb-<ws>` absent or stopped and `gekko-op-<ws>` running, it offers it.
It MUST NOT address any other container.
- **WHEN** the command with a fake docker outside the TUI, without a workspace, in each state and mode, with acceptance, rejection, another ID, failed `inspect` or `stop` and an absent container; and with real docker, outside the gate.
- **THEN** the calls are only those stated, the confirmation says all of the above and from `caída` one always reaches `os`.
- Code: `toolbox/gekko-guard.ts` `toolboxOff`; `toolbox/guard/exec-control.ts`
- Limit: it does not delete the container: it is reused. The shells this session does not know die too. If the session never validated an ID, it accepts the one of the container with that name. The confirmation does not authenticate who presses.

### REQ-TBX-013 — A new workspace is not created if its container already exists
The menu's creation flow and `gekko-workspace.ts new` (when the workspace does not exist yet) MUST ask, after validating the name and before creating anything, whether the container `gekko-tb-<name>` already exists.
If it exists, they MUST NOT create the workspace and MUST say how to delete it (`docker rm -f gekko-tb-<name>`): the menu MUST ask for the name again and `new` MUST exit ≠ 0.
`new` on a workspace that already exists MUST NOT query it (its container is its own).
Without docker data (not installed, no permission or no response) it MUST create anyway.
- **WHEN** the flow with injected I/O receives a name whose container exists and then a free one; the same name followed by end of input; and a name with docker without data; `dockerContainerExists` with a fake `run` that gives 0, «No such object», 127 and another error; and in `tools/ws-test.sh`, with a fake `docker`, `new clash` with the container present and `new boxed` on an existing workspace with its container.
- **THEN** only the second name is created and the text carries `docker rm -f gekko-tb-<name>`; with end of input nothing is created; without docker data it is created; `dockerContainerExists` gives `true`, `false`, `null` and `null`; `new clash` exits ≠ 0 without creating the folder and with the command to delete it; `new boxed` continues with rc 0.
- Code: `toolbox/gekko-workspace.ts` `createFlow`, `PickIo.containerExists`, `realPickIo`, `dockerContainerExists`, `containerClashText`, `createWorkspace`; `tools/ws-test.sh`
- Limit: the launcher still rejects later a foreign container of a workspace that already exists (`ensureToolbox`). If docker is slow, creation waits up to the `timeout` of `realRun` (120 s).

### REQ-TBX-014 — Toolbox by default, `bash`/file isolation, closed ledger, nftables watcher and v1 subagent block
`readExecMode` without a file MUST return `toolbox`, and `parseExecMode(null)` in the guard MUST return `null` (fail-closed without `GEKKO_EXEC`).
In `toolbox` without `--dangerously-skip-containment`, `bash` and `!command` MUST run inside `gekko-tb-<ws>` with a minimal environment and no fallback to the host.
Only `findings.py` validated by `parseLedgerCliArgv` runs on the host, through `execFile` without a shell.
`LOCAL_TOOLS` MUST stay confined to the workspace and the allowed repo.
`changeToOs` and `/gekko-toolbox off` MUST NOT go to `os`; `checkToolbox` MUST revalidate nftables and pause on drift; `gekkoGuard()` MUST be idempotent.
Subagents MUST be blocked in `tool_call`, `input` (`@<handle>`, `/agents`), schedules and every runtime request whose `sessionId` differs from the parent's, even if a registered command consumes the input; the only exception is the three file agents of REQ-BRK-014, enabled by the operator.
Only Pi's internal summary form is excepted (`cacheRetention: none`, no turn/tool callbacks), used by parent compaction/tree with its own routing id; cache warming with the parent ID stays allowed.
`parseLedgerCliArgv` MUST also accept `--screenshot`, `--screenshot-caption` and `--screenshot-caption-file` in `add` and `set`, confine file paths to the real workspace rewriting them relative to it, and expose in resolution errors only `errno.code` or `invalid_path`, never host destination paths.
`detectImageMimeType` MUST go through the same `assertBound('read', ...)` as `access`/`readFile`.
Import MUST accept only interactive TUI input with a UI, and `/gekko-paste` only images ≤16 MiB with magic bytes and the same UID into `screenshots/browser/`, with `O_NOFOLLOW` source/destination and safe real parents; headless does not import.
Startup MUST pre-create on the host `screenshots/{browser,generated,original}` owned by the operator UID; if they are root's, it repairs them with `chown -h` in a container without network or refuses.
- **WHEN** `spec097GuardCases`, `providerNoticeCases` and `imagePasteCases` cover defaults, ledger and paths/symlinks, local tool bounds, multimodal read/import and Wayland/X11/URI, bash/env operations, subagent detectors, idempotence/failures, child session against parent/compaction, `user_bash` sanitising and nft drift (`REQ-TBX-009`).
- **THEN** each case returns the expected verdict, no rejection leaks the host destination path and `execPathViolations`/`coordPathViolations` come out empty.
- Code: `toolbox/workspace/bash-exec.ts`, `toolbox/workspace/local-bounds.ts`, `toolbox/workspace/image-paste.ts`, `toolbox/guard/subagents.ts`; cases in `toolbox/gekko-guard-selftest.ts`, `toolbox/gekko-workspace-selftest.ts`
- Limit: the summary exception is recognised by shape; an extension that imitates `cacheRetention: none` without turn/tool callbacks crosses it.
  If the operator pastes a local image path in the TUI, the hook copies it to `screenshots/browser/` and announces it.
  A window of `≤ 3 s` in TUI and `≤ 5 s` headless/RPC remains on nft drift; a race on intermediate directories remains after validation, and detached processes survive the kill but stay in toolbox+nftables.

### REQ-EGR-001 — The filter text: everything denied except loopback and the scope, and nothing foreign enters the text
`egressEntry` MUST return a `scope.txt` line as a filter element (IPv4, or CIDR with its normalised network address) or `null`, accepting and rejecting the same as `parseScopeLine`.
`egressRules(entries, servers)` MUST return a single line: `flush ruleset`, an `inet` table with three chains (output, input, forward) in `policy drop` that accept only `lo` and the `scope` set, and a `netdev` table with an egress-hook chain on `eth*` and `tun*`, also `policy drop`, accepting only ARP on `eth*` and the same set.
The second table is needed because the model keeps `NET_RAW` and an `AF_PACKET` socket does not traverse the `inet` output chain.
With a VPN the scope MUST be accepted only via `tun*`, plus each VPN server on `eth0` at its port and protocol.
`egressScopeUpdate(entries)` MUST replace only the two sets, in one transaction.
`ovpnDevOk` MUST accept a `.ovpn` only with `dev tun`/`tunN` and no other `dev-type`.
Both functions MUST throw on an entry not in `egressEntry`'s exact form or a server that is not IPv4:port `udp`/`tcp`.
`parseOvpnRemotes` MUST return uncommented `remote` lines with the global `port`/`proto` as default (1194/udp).
- **WHEN** `egressEntry` with addresses, CIDRs with host bits, leading zeros and twelve invalid entries; `egressRules` without VPN, with an empty scope, with a server and with VPN without servers; both functions with unnormalised entries or nft text; six invalid servers; `parseOvpnRemotes` variants; `parseScopeLine` vs `egressEntry` on the same list.
- **THEN** the no-VPN text is exactly the expected one; four `policy drop`, no `policy accept` and only the listed accepts; invalid input gives `null` or throws; both rules agree on the whole list.
- Code: `toolbox/workspace/egress.ts`, `toolbox/workspace/nft.ts` `egressEntry`, `egressEntries`, `egressRules`, `egressScopeUpdate`, `parseOvpnRemotes`, `ovpnDevOk`
- Limit: pure functions; loading with real `nft` and cutting raw frames are checked by `tools/toolbox-test.sh` and need a recent kernel and `nft`.
  No DNS or package-mirror exception: names resolve only via `/etc/hosts` or an in-scope DNS. IPv6 is fully denied.
  The filter is stateless by address (an in-scope host can open connections to any container port; a `0.0.0.0/0` scope denies nothing) and does not prevent pivoting through an in-scope host.
  ARP is accepted without fixing MAC or source IP, and `AF_PACKET` can READ frames reaching the interface.
  With a VPN, a target reachable only through the host's network is denied.

### REQ-EGR-002 — Start order: the model's container only exists with the filter loaded
`ensureToolbox` MUST, after the refusing checks and the ACL, in this order: bring the sidecar up; load into it, by ID, the REQ-EGR-001 filter with the scope's IPv4/CIDR entries; re-read it (`nft list ruleset`) and require four `policy drop` chains, none `accept`, and the device egress hook; start OpenVPN in the sidecar if a `.ovpn` was given and it is not running; and only then create or start the model's container joined to that sidecar.
Before OpenVPN it MUST write into the sidecar's `/etc/hosts` each named server with the IP that entered the filter.
If the sidecar was stopped while the model's container ran, it MUST stop the latter and start it again after the filter.
If the filter does not load or re-reads wrong, it MUST fail without creating or starting the model's container and stop a freshly started sidecar; with both already running, a bad re-read stops the model's container.
A `.ovpn` inside the workspace MUST be refused before calling docker.
One that fails `ovpnDevOk`, has no `remote`, has a bad port, or has a server name that is not a valid hostname or does not resolve MUST be refused without creating anything.
The `toolbox` CLI MUST take the scope from `GEKKO_EGRESS_SCOPE` when set, else from `scope.txt`.
- **WHEN** `ensureToolbox` with injected Docker: each combination of absent, stopped and running containers; `nft` failing/missing/re-read failing/with an `accept` chain/empty; sidecar not starting, model container not stopping; and `.ovpn` variants (valid, invalid, by name, by IP, with OpenVPN already running).
- **THEN** the call order is sidecar, load, re-read, (OpenVPN,) model container; the `nft` argument is exactly `egressRules`; on each failure there is no run or start of the model's container; the invalid `.ovpn` cases are refused.
- Code: `toolbox/gekko-workspace.ts` `ensureToolbox`, `vpnRemotes`, `inspectNamed`, `toolboxCommand`
- Limit: injected Docker; the real order, the tunnel and its leaks are checked by `tools/toolbox-test.sh` with a local VPN that pushes no routes or DNS: a real `.ovpn` is an operator run.
  The re-read counts policies, it does not compare rules one by one. With both running, a load failure leaves the PREVIOUS filter in force.
  The `.ovpn`'s `up`, `route` and scripts run in the sidecar as written, and the model can rewrite it if it is where its user writes.
  A VPN server name resolves once at launch, with its first IP; the tunnel is not waited for nor relaunched if it dies.
  Whoever uses docker as the operator can flush the filter.

### REQ-EGR-003 — With Pi open the filter follows the approved scope, and the operator learns if it stops doing so
`pushEgressScope` MUST send to the active workspace's sidecar, by name and in any mode, the set replacement (`egressScopeUpdate`) with the approved in-memory scope, with a 5 s timeout.
A missing or stopped sidecar is not an error.
Any other failure MUST be recorded in the last block and, in toolbox mode with state `lista`, switch to `caída` with a bounded reason without control characters.
`reloadScope` MUST call it right after a new scope is in force, whether a removal or a confirmed addition.
`changeToToolbox` MUST pass the approved scope to the CLI in `GEKKO_EGRESS_SCOPE` and clear the variable afterwards, also on failure.
The periodic check MUST switch to `caída` when the sidecar is not running.
`/gekko-toolbox off` MUST also stop the sidecar by the ID the model's container joined, or say how to stop it.
When Alt+W saves OS and a mixed scope edit in an active session, the guard MUST update the filter of the shells that remain in Toolbox before returning control.
If saving the mode fails, it keeps the removals and discards the additions both in memory and in the filter.
- **WHEN** `pushEgressScope` with a fake docker (mixed and empty scope, `nft` failure, timeout, missing docker, an error with controls, "No such container", "is not running", `os` mode, no workspace); `changeToToolbox` with a fake CLI; `checkToolbox` with the sidecar stopped/missing/timing out; `off` variants including an unexpected network; the text of `reloadScope`; and Alt+W saving OS with a mixed edit.
- **THEN** one call with the exact argv; failures give `caída` with a ≤ 160-char clean reason; without a sidecar the state does not change; without a workspace docker is not called; the variable does not remain; `off` stops both by ID or warns, never anything else.
- Code: `toolbox/gekko-guard.ts` `pushEgressScope`, `reloadScope`, `changeToToolbox`, `checkToolbox`, `toolboxOff`
- Limit: fake docker; the real reload is checked by `tools/toolbox-test.sh`. The scope is re-read only when the model calls a tool, so a removal reaches the filter on the next call. `pushEgressScope` addresses the sidecar by name.
  A shell can be born without network until the next check. A confirmed addition in the TUI has no case here.

### REQ-EGR-004 — Scope names in the container's `/etc/hosts`: only validated pairs, as arguments
`scopePairs` MUST return, without repeats, only the pairs of a line `IP  # label` whose IP is a single IPv4 that `egressEntry` returns as is (not CIDR) and whose label is an exact FQDN (`scopeName`).
`hostsUpdate` MUST return the argv of an `sh -c` whose script is fixed (contains no data), with the pairs as positional arguments, rewriting only lines marked `# gekko-scope` in `/etc/hosts`.
It MUST throw on an invalid pair.
`ensureToolbox` MUST write that block in the sidecar in one call after loading and re-reading the filter and before creating the model's container, only if there are pairs; a failure ends with its reason.
It MUST NOT change any `nft` call because of them.
With Pi open, `pushEgressScope` MUST send the approved pairs only after a successful filter update, and not call docker if there are and were no pairs.
A hosts failure is reported in `lastBlock` and MUST NOT switch the toolbox to `caída`.
`changeToToolbox` MUST pass the pairs in `GEKKO_EGRESS_HOSTS` and clear it afterwards.
- **WHEN** a `scope.txt` with labels carrying `;`, `$()`, backslashes, spaces or the marker, one-word labels, a labelled CIDR, an invalid IP and duplicates; `hostsUpdate` with valid, no and invalid pairs; the start and reload flows with a fake docker.
- **THEN** only valid pairs remain; the argv is `sh -c <script> _ ip name …` and the script contains no addresses or names; each invalid pair throws; the `nft` calls are identical with and without names; a hosts failure gives its reason without touching the filter state; a name outside the scope still does not come out.
- Code: `toolbox/gekko-workspace.ts` `scopePairs`, `hostsUpdate`, `scopeName`, `ensureToolbox`; `toolbox/gekko-guard.ts` `pushEgressScope`, `setScopeHostPairs`, `changeToToolbox`, `reloadScope`
- Limit: the model can write labels (it writes `scope.txt`): a new pair asks no confirmation because it only names an IP already allowed. A foreign line ending with the marker is deleted. Without pairs nothing is rewritten, so an old block stays until the next write.

### REQ-EGR-005 — Optional `internet` egress: public addresses and DNS pass, private/local and IPv6 stay blocked, incompatible with VPN
`egressRules(entries, servers, mode)` with `mode = "scope"` MUST produce exactly REQ-EGR-001's text.
With `mode = "internet"` it MUST reject any VPN combination and add the `@private` set (`PRIVATE_IPV4_CIDRS`: `0/8`, `10/8`, `100.64/10`, `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `224/4`, `240/4`).
It MUST add the rule `oifname "eth*" ip daddr != @private accept;` in `inet c_out` and `netdev c_egress`, and `iifname "eth*" meta nfproto ipv4 ct state established,related accept;` in `inet c_in`, keeping the four `policy drop` chains and IPv6 denied.
`egressRulesetOk(output, mode)` MUST validate the re-read structurally per table, chain and set: only Gekko's tables, no `policy accept`, `jump`, `goto` or `accept` in forward, no `internet` leftovers in `scope`, and a complete `@private` with its rules in `internet`.
`parsePublicDns`/`resolvUpdate` MUST accept only 1–3 canonical public IPv4 resolvers (default `1.1.1.1`, `9.9.9.9`) as positional arguments of a fixed script.
`ensureToolbox` MUST refuse `internet` when `GEKKO_OVPN` is set, before Docker, naming the file, validate the re-read and write `/etc/resolv.conf` in the sidecar.
`egressScopeUpdate` replaces only `@scope`.
- **WHEN** `isPublicIpv4`, `parsePublicDns`, `resolvUpdate`, `egressRules`, `egressRulesetOk`, `egressScopeUpdate` and `ensureToolbox` with public, private, VPN and re-read-failure inputs; real Docker (`tools/toolbox-test.sh`) against a local non-private target and private bridge targets.
- **THEN** only valid configurations pass; `internet` + VPN is refused before Docker; with real Docker public TCP/DNS pass, private targets, `AF_PACKET`, IPv6 and unsolicited inbound fail, `@scope` IPs pass and reloading `@scope` keeps `@private` and DNS.
- Code: `toolbox/gekko-workspace.ts` `isPublicIpv4`, `parsePublicDns`, `resolvUpdate`, `egressRules`, `egressRulesetOk`, `ensureToolbox`
- Limit: LOOSENS the boundary when the operator enables `internet`: the hard filter no longer blocks third parties on the public internet (that reach falls back on `decide()` for literal IPv4s, `scope.md` and the operator); it only keeps the operator's private/local networks out. RFC 5737 ranges are not in `@private`. Real internet connectivity is an operator run.

### REQ-EGR-006 — Per-workspace egress persistence, live change from `/gekko-policy`, and composition with operator access
`parseEgressMode`, `readEgressMode` and `writeEgressMode` MUST store the workspace's egress in `<root>/.gekko-state/egress/<ws>` (0700/0600, `O_NOFOLLOW`, absent = `scope`), failing closed on an unknown value, a symlink (file or parents), a directory or a FIFO.
The path is outside the container, protected by REQ-BRK-010 and refused as an artifact by `io_safe.py`.
`changeEgressMode(target)` MUST act only with the toolbox `lista`, refusing `internet` with `GEKKO_OVPN` set or a private `GEKKO_DNS` before calling docker.
It MUST verify the sidecar's identity by ID and that it mounts no `/vpn/target.ovpn`.
It MUST serialise with `pushEgressScope`, reload and re-read the filter and write the DNS toward `internet` BEFORE storing the file; if the DNS fails it reverts to `scope`, and if that fails or the re-read is uncertain it goes to `caída`.
`execPathViolations` MUST ensure no model tool nor `shell-session.ts` can call `changeEgressMode` or the writers, and `/gekko-internet` refuses outside the TUI.
In `internet` mode `decide()` MUST keep blocking literal IPv4s outside `scope.txt`.
The SOCKS5 bridge and `gekko-op-<ws>` MUST follow what the sidecar allows and lose public access when returning to `scope`, without restarting.
- **WHEN** the readers/writers with normal, corrupt, linked, directory and FIFO files; `changeEgressMode` and `changeToToolbox` with a fake Docker (success, sidecar ID check, `.ovpn` mount, down sidecar, VPN, private DNS, load failure, bad re-read, DNS failure with revert, not `lista`); the real handler with the `/gekko-policy` overlay; `execPathViolations` mutations; BRK-010 and `findings.py` on the egress path; `tools/toolbox-test.sh` switching live.
- **THEN** each failure closes without persisting and goes `caída` when the filter is uncertain; no model path writes the egress; with real Docker the model's container, `gekko-op` and the SOCKS5 bridge follow the change instantly without killing open shells.
- Code: `toolbox/gekko-workspace.ts` `parseEgressMode`, `readEgressMode`, `writeEgressMode`; `toolbox/gekko-guard.ts` `changeEgressMode`, `execPathViolations`, command `gekko-internet`
- Limit: in `internet` mode any operator program connected to the bridge (e.g. a browser) also reaches the public internet.

### REQ-EGR-007 — Per-workspace VPN `.ovpn` under `.gekko-state/ovpn/<ws>`, effective resolution, ID-verified replacement and shared-`.ovpn` warning
A workspace's `.ovpn` MUST be stored under `<root>/.gekko-state/ovpn/<ws>` (0700/0600, `O_NOFOLLOW`, outside the container, protected by REQ-BRK-010, refused by `io_safe.py`).
Only an absolute path to a regular non-linked file outside `engagements/<ws>` that passes `ovpnDevOk` and has a `remote` MUST be accepted (`validateOvpnPath`, `readWorkspaceOvpn`, `writeWorkspaceOvpn`, `readWorkspaceNetwork`, `writeWorkspaceNetwork`).
Switching between `vpn` and `internet` MUST clear what is incompatible, and it MUST fail closed if `egress=internet` and `ovpn/<ws>` coexist on disk.
`resolveEffectiveOvpn` MUST resolve the stored `.ovpn` in `toolboxCommand`, `opCommand`, `changeToToolbox` and `changeEgressMode` without a global `GEKKO_OVPN`, treating `GEKKO_OVPN` only as an explicit override and always rejecting it on an `internet` workspace.
`inspectNetConflict` and `replaceNetContainers` MUST detect a network change from the menu or Alt+W that alters an existing sidecar's VPN configuration.
They MUST verify `netIsolationOk` and, for each present Toolbox or operator container, its image, isolation, network and exact workspace mounts.
If a check fails they MUST return `foreign` without offering deletion.
They MUST remove `gekko-tb-<ws>`, `gekko-op-<ws>` (joined to `container:<netId>`) and `gekko-net-<ws>` only by 64-hex ID after explicit operator confirmation.
`findOvpnConflicts` and `ovpn-conflicts <ws>` MUST compare by real path the `/vpn/target.ovpn` mounts of other running sidecars, tolerate docker failures, and warn in the banner and in `tools/gekko-op.sh` naming the other workspace, without ever blocking or touching anything.
- **WHEN** the readers/writers with valid files, symlinks, FIFOs, directories, paths inside the workspace, `dev tap`, no `remote` and the `internet`+`ovpn` contradiction; conflict inspection over no VPN, same `.ovpn`, a VPN mismatch and a foreign container; conflict lookup over same path, different path, a symlink to the same file, stopped sidecars, own workspace, broken docker and malformed JSON; `tools/ws-test.sh` and `tools/toolbox-test.sh`.
- **THEN** each hostile vector fails closed; VPN and `internet` workspaces coexist without a global `GEKKO_OVPN`; no foreign container is removed; a shared `.ovpn` warns without blocking.
- Code: `toolbox/gekko-workspace.ts` `validateOvpnPath`, `readWorkspaceOvpn`, `writeWorkspaceOvpn`, `readWorkspaceNetwork`, `writeWorkspaceNetwork`, `resolveEffectiveOvpn`, `inspectNetConflict`, `replaceNetContainers`, `findOvpnConflicts`; `tools/pi-hitl.sh`; `tools/gekko-op.sh`
- Limit: switching between `vpn` and `scope`/`internet` still recreates the sidecar; the shared-file warning compares the mounted file's real path, not two copies of the same certificate.

### REQ-EGR-008 — `.ovpn` directive allowlist, discovery and reconnect in `/gekko-vpn`
Every `.ovpn` MUST pass `ovpnDirectivesSafe` (a directive allowlist) in both `validateOvpnPath` and `vpnRemotes`.
All three `openvpn` launches (toolbox, operator and discovery) MUST carry `--script-security 1`.
`discoverOvpnCandidates` MUST open with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`, accept up to 256 KiB and 64 files outside the workspace, and deduplicate by SHA-256.
`reconnectWorkspaceVpn` MUST require a 64-hex ID, `netAttachOk` and `rulesetValid` before and after, and compare the SHA-256 with `/vpn/target.ovpn`.
If the resolved remote IP no longer appears in the `eth0` rules it MUST return `needsRecreate` without touching containers; a `getent` failure keeps the pinned IP.
`/gekko-vpn [status|reconnect|off]` MUST require `ctx.mode === "tui"` and ask `ctx.ui.confirm` before recreating containers.
After `comment-hitl-ovpn` it MUST clear `GEKKO_OVPN` and `GEKKO_OVPN_SOURCE` from the process.
`GEKKO_OVPN_SOURCE` MUST NOT be accepted in environment files.
- **WHEN** `.ovpn` with directives outside the list (`up`, `script-security`, `plugin`), duplicate candidates, links and huge files, a rotated remote IP or DNS down, and `pi-hitl.env` with an active `GEKKO_OVPN`.
- **THEN** hostile input is rejected before launching `openvpn`, no container is recreated without confirmation, `GEKKO_OVPN` is commented out only on that line and the source is exported as `hitl-env` or `caller`.
- Code: `toolbox/workspace/vpn.ts`, `toolbox/workspace/vpn-discovery.ts`, `toolbox/guard/tui-vpn.ts`
- Cases: `toolbox/gekko-workspace-selftest.ts`, `tools/setup_profile_selftest.py` (`comment-hitl-ovpn`, forbidden `GEKKO_OVPN_SOURCE`), `tools/ws-test.sh` and Docker with real OpenVPN.
- Limit: the allowlist covers the known directives; a new OpenVPN directive is rejected until it is added.

### REQ-OP-001 — The host SOCKS5 bridge listens only on `127.0.0.1`, requires the same local UID and opens the Unix socket without following links
`runServe` and `listenLoopback` MUST accept only `"127.0.0.1"` and reject any other address or name.
`validatePort`, `validateContainerID` and `validateSockName` MUST reject out-of-range or non-decimal ports, ids other than 64 lowercase hex and names with `/` or `..`.
`IsSameUserPeer` MUST accept a TCP connection on `127.0.0.1` only when `/proc/net/tcp` or `/proc/net/tcp6` (IPv4-mapped `AF_INET6` dual-stack clients such as Java/Burp, skipping `TIME_WAIT` `06`) maps the client end to the process UID.
A missing, empty or other-UID table gives `false`.
`openSockDir` and `dialUnixSafe` MUST open the sockets directory with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` requiring exact mode `0700` (no special bits) and own owner.
They MUST open the socket with `O_PATH | O_NOFOLLOW | O_CLOEXEC` requiring `S_ISSOCK`, own owner and no group/other bits, and connect through `/proc/self/fd/<fd>`.
- **WHEN** non-loopback addresses, invalid ports/ids/names, synthetic `/proc/net/tcp` tables with `TIME_WAIT`, real IPv4 and dual-stack `AF_INET6` (`::ffff:127.0.0.1`) connections, and a temp directory with a valid socket, a symlink to another socket, a regular file, a `0660` socket, a linked directory, a `0755` and a `01700` directory.
- **THEN** only `127.0.0.1`, valid values, the same UID (IPv4 and dual-stack) and the `0600` socket in an own `0700` directory pass; each hostile vector is rejected without following the link.
- Code: `tools/gekko-op-go/` (`bridge.go`, `selftest.go`)
- Limit: `/proc/net/tcp*` are Linux-specific and can race with reused ephemeral ports; the model's host `bash` runs with the same UID.

### REQ-OP-002 — The bridge validates an immutable snapshot and rejects targets outside the policy or the namespace's own
`ParseLocalIPv4s` MUST extract from `/proc/net/fib_trie` every network/IPv4 marked `/<plen> host LOCAL` (including leaves with several aliases and prefixes shorter than `/32`).
`ReadLocalIPv4s` MUST be reread per connection and fail closed if the file is unreadable or lacks `127.0.0.1`.
`DecodePolicy` MUST accept only a base64url JSON version 1 of at most 64 KiB, with no duplicate or unknown keys and no trailing bytes, with `egress` `scope|internet`, normalised IPv4/CIDR entries and exact lowercase `[ipv4, fqdn]` pairs.
`PolicyAllows` MUST apply forbidden networks and own IPs first; in `scope` it allows only `entries`, and in `internet` it allows a public IPv4 or a private one explicitly included.
- **WHEN** valid and hostile snapshots, `scope`/`internet` edges, `fib_trie` outputs, non-canonical, reserved or own IPv4s and a `ReadLocalIPv4s` read failure.
- **THEN** only canonical snapshots and targets allowed by both policy and namespace pass.
- Code: `tools/gekko-op-go/policy.go`, `tools/gekko-op-go/selftest.go`
- Limit: the snapshot reflects `scope.txt` when the tool is invoked; live nftables remains the hard cut if a disk addition has not yet been approved.

### REQ-OP-003 — The SOCKS5 daemon connects only to an IPv4 pinned by approved pairs or validated explicit DNS
`handleDaemonConn` MUST accept only `NO AUTH` and `CONNECT` over IPv4 or a valid FQDN.
Without DNS, an FQDN is translated only through the snapshot's pairs and anything else fails without querying the network.
With explicit DNS, the RFC 1035 codec MUST require valid ID/question/answer, follow at most eight CNAMEs contained in the same answer, impose a total deadline on TCP reads and return only A records allowed by the policy (also revalidating each pinned IP against `PolicyAllows` and the current own IPs).
The cache MUST fail closed on reaching 4096 names and, under concurrent resolutions of the same name, the first pinned IPv4 MUST win for the whole invocation.
The dialer MUST always receive a numeric IPv4 (`(*net.Dialer).DialTCP` with `netip.AddrPort`), with no second resolution.
The bidirectional splice MUST wait without limit while both directions stay open and bound the wait after the first EOF (`HALF_CLOSE_GRACE`), so a half-open client that never closes does not exhaust the connection semaphore.
The Go engine compiled with `CGO_ENABLED=0` is mounted `:ro` at `/usr/local/libexec/gekko-op` and runs without injecting code or `policy_token` into `argv` (`stdin` / FD 3).
- **WHEN** a real SOCKS5 client sends invalid greetings, targets by IP, an approved pair, a missing name, valid or hostile DNS/CNAME, `BIND`, `UDP ASSOCIATE`, IPv6, loopback, an own IP, port zero, a tunnel idle longer than the grace and a half-open client.
- **THEN** allowed `CONNECT`s splice data without cutting at rest, no rejected target reaches the exit marker and the half-open client frees its slot after `HALF_CLOSE_GRACE`.
- Code: `tools/gekko-op-go/daemon.go`, `tools/gekko-op-go/dns.go`; `tools/gekko-op-bin.sh`
- Limit: in the gate the marker is injected; that real outbound traffic is filtered by `nftables` and `tun0`, that the dual-stack IPv6 client goes through `/proc/net/tcp6` and that the daemon cleans its socket when `stdin` closes are checked by `tools/toolbox-test.sh` with real Docker.

### REQ-OP-004 — The operator container (`gekko-op-<ws>`) shares only the sidecar's network, without `NET_ADMIN` or `MKNOD`, and mounts `/run/gekko-op` and `/usr/local/libexec/gekko-op` exclusively
`opRunArgs` MUST create `gekko-op-<ws>` joined by ID to `--network container:<netId>`, with `--init` and `--cap-drop=MKNOD`, without `NET_ADMIN`, `/dev/net/tun` or `.ovpn`.
It MUST mount the workspace read-write (with `exec`, `scope.txt` and `AUTHORIZATION.md` read-only and `.pi-sessions` masked by `tmpfs`), `.claude/tools` read-only, `<root>/.gekko-state/op-socks/<ws>` at `/run/gekko-op` and `<root>/.gekko-state/op-bin` at `/usr/local/libexec/gekko-op:ro`.
`toolboxRunArgs` MUST NOT mount the socket directory or `op-bin` in `gekko-tb-<ws>`.
`opMountsOk` and `opIsolationOk` MUST require exactly those mounts and the same base isolation as `gekko-tb-<ws>`, rejecting `NET_ADMIN`, `PidMode=host`, a `bridge` network or extra mounts.
`netAttachOk` MUST accept a running sidecar without an explicit `GEKKO_OVPN` only with zero mounts or a single `:ro` mount at `/vpn/target.ovpn` whose host source is outside the workspace (resolved by `realPathOrParent`), and require an exact match with an explicit `GEKKO_OVPN`.
- **WHEN** `opRunArgs`, `opMountsOk`, `opIsolationOk` and `netAttachOk` with valid input and hostile mutations (no `/run/gekko-op`, no or writable `/usr/local/libexec/gekko-op:ro`, no `tmpfs`, an extra mount, `NET_ADMIN`, `PidMode=host`, `.ovpn` inside the workspace or under a linked ancestor, writable `.ovpn`, a different `GEKKO_OVPN`).
- **THEN** only exact configurations pass and every hostile mutation is rejected.
- Code: `toolbox/gekko-workspace.ts` `opRunArgs`, `opMountsOk`, `opIsolationOk`, `netAttachOk`, `toolboxRunArgs`
- Limit: `gekko-tb-<ws>` shares the sidecar's netns with `CAP_NET_RAW`, so a compromised model there can sniff cleartext traffic (HTTP without TLS, SNI) and compete for listening ports.
  Running untrusted workspace code as root inside `gekko-op-<ws>` would reach `/run/gekko-op` (`tools/gekko-op.sh shell` enters `/root` by default, not the workspace, and untrusted code still goes to the disposable network-less container of `scope.md`).

### REQ-OP-005 — `ensureOperator` fails closed without a strict filter, keeps Pi's live scope and brings the sidecar up on its own when it is down
`ensureOperator` MUST refuse an `os`-mode workspace and a linked `.gekko-state/op-socks/<ws>` or `.gekko-state/op-bin` directory before invoking `docker`.
It MUST refuse a foreign `gekko-op-<ws>` or `gekko-net-<ws>`, saying how to remove it.
`rulesetValid` MUST require exactly the `inet gekko` and `netdev gekko` tables, the four hooks in `policy drop;` with no `policy accept`, `jump` or `goto`, no `accept` outside the allowed set and, with an active VPN, `@scope` rules only via `tun*`.
With `mode = "internet"` (no VPN) `rulesetValid` and `ensureOperator` MUST accept REQ-EGR-005's ruleset (and write `/etc/resolv.conf` on autonomous start) and reject an `internet` ruleset when the workspace is in `scope` or has a VPN.
With `gekko-net-<ws>` running, `ensureOperator` MUST verify `nft list ruleset` with `rulesetValid` WITHOUT reloading from `scope.txt` (preserving the scope approved in Pi) and fail closed without ACL or container creation if invalid.
With the sidecar absent or stopped, it MUST stop any `gekko-op-<ws>` or `gekko-tb-<ws>` joined to the dead network, start/create the sidecar, load `egressRules`, re-read and validate the filter (stopping a freshly started sidecar on failure), write `/etc/hosts`, start OpenVPN if a `.ovpn` is configured, and only then create or start `gekko-op-<ws>`.
When `ensureToolbox` restarts a stopped sidecar it MUST also stop any `gekko-op-<ws>` joined to the dead network.
- **WHEN** `rulesetValid`, `ensureOperator` and `ensureToolbox` with injected Docker over `os` mode, rulesets with a stray `accept`/third table/`jump`/VPN without `tun*`, a running sidecar with a valid filter and four invalid ones, reuse, autonomous start with and without `nft` failure, foreign or orphan containers, a stopped sidecar with hanging containers and linked `op-socks`/`op-bin` directories.
- **THEN** each case meets the call order and fails closed (zero docker calls on a linked directory, zero `setfacl` on an invalid filter) while the live filter is preserved.
- Code: `toolbox/gekko-workspace.ts` `ensureOperator`, `rulesetValid`, `ensureToolbox`
- Limit: injected Docker; real `nftables`, OpenVPN and live containers are checked by `tools/toolbox-test.sh`.

### REQ-OP-006 — The model's `bash` and `session_new` do not invoke or copy the operator access tools
For `bash` and `session_new`, `operatorToolBlock` MUST block every command that runs `gekko-op.sh`, `gekko-op-bin.sh` or `gekko-op` (directly, by path, with braces, globs with ≥ 2 literal characters, input redirection `<`, or as the argument of an interpreter/launcher such as `bash`, `sh`, `source`, `python3`, `node`, `go`, `sudo`, `env`, `xargs`).
It MUST also block commands that use `gekko-op-go` in execution carriers (`go`, `go -C`), `cd`/`pushd` or copy/move, that invoke `gekko-workspace.ts` with the `op`, `toolbox`, `new`, `pick` or `launch-prepare` subcommands (also with globs or braces), or that copy/link/move those scripts or `gekko-workspace.ts` (`cp`, `ln`, `install`, `mv`, `rsync`).
`OPERATOR_SCRIPTS` MUST block by base name `gekko-op.sh`, `gekko-op-bin.sh`, `gekko-op`, `coord.py`, `gekko-endpoint.sh`, `gekko-endpoint-cli.ts`, `setup_profile.py` and `setup_onboarding.py`, so the model writes neither Pi's profile nor the provider keys (REQ-WS-025).
`write`/`edit` on those files stay blocked by REQ-BRK-010.
Benign reads (`cat`, `head`, `grep`) and `session_send` MUST NOT be blocked by this rule.
- **WHEN** the real handler receives hostile `bash` commands (including `gekko-op-bin.sh`, `go run`, `go -C`, `cd` and `cp -r` over `gekko-op-go`, and `launch-prepare` with `GEKKO_EGRESS_SCOPE=0.0.0.0/0`), one `session_new` invocation, `write`/`edit` on `tools/gekko-op*`, benign reads/queries and a `session_send`.
- **THEN** each hostile invocation, copy or write is blocked and the benign controls pass.
- Code: `toolbox/gekko-guard.ts` `operatorToolBlock`, handler `tool_call`; `toolbox/guard/operator-tools.ts`
- Limit: a generic `setup.sh` is not blocked by base name so as not to interfere with workspace PoC scripts; its writes are protected by `harnessWriteBlock` and its profile mutations by the `setup_profile.py` and `setup_onboarding.py` block.
  Best effort by pattern (same limits as REQ-BRK-009: an intermediate script on disk, an alias, `echo … | xargs bash` or a hand-built `python3 -c` are not detected).

### REQ-OP-007 — Explicit DNS is pinned and `forward` publishes only a validated batch on loopback
The DNS codec MUST use connected UDP and fall back to TCP only on `TC=1`.
It MUST validate ID, question, flags, sizes, pointers and up to eight CNAMEs in the same answer.
The cache MUST pin up to 4096 names without eviction and the dialer MUST use `(*net.Dialer).DialTCP` with a numeric `netip.AddrPort`.
`ParseForwardSpecs` MUST accept only `[bind_port:]target:target_port`, a lowercase FQDN or canonical IPv4, ports `1..65535`, a local bind `>=1024` and no repeated listeners.
Omitting the bind for a privileged target MUST fail without suggesting `sudo`.
All targets MUST be validated/resolved inside `gekko-op-<ws>` before binding or publishing listeners on `127.0.0.1`.
Each connection MUST repeat the same-UID check, use the pinned IPv4 and print it.
On SIGINT, SIGTERM, SIGHUP, daemon loss, parent pipe EOF or error it MUST close only that invocation's resources.
- **WHEN** truncated DNS/CNAME/rebinding, a full cache, valid and hostile forward batches, a late collision, own and foreign peers and signals.
- **THEN** each name yields a single allowed IPv4, no partial batch becomes visible and only the same UID crosses the forward.
- Code: `tools/gekko-op-go/dns.go`, `tools/gekko-op-go/forward.go`, `tools/gekko-op-go/selftest.go`
- Limit: any process of the same UID on the host can use the listener; HTTP/S must be opened with `browser`, and isolation from the model depends on toolbox being the default.

### REQ-OP-008 — `browser` launches only a compatible Chromium with a temporary profile and all traffic through SOCKS
`browser` MUST accept only Chromium, Brave or Google Chrome regular executables, rejecting other families and Snap/Flatpak wrappers.
It MUST validate an optional HTTP/S URL and place it after `--`.
The argv MUST force SOCKS5 even for loopback and disable QUIC, unproxied WebRTC UDP, telemetry and background services.
The profile and the downloads staging MUST be private `0700`, outside the workspace and the personal profile; Preferences MUST pin the staging and disable safe-browsing, prediction, suggestions and sync.
Each profile MUST hold an exclusive `flock` during the invocation.
The next start MUST skip profiles with an active lock, delete only its own leftovers without downloads, and warn without deleting if it finds quarantined downloads.
On `SIGTERM` the engine MUST close the browser's whole process group, including the binary started by a wrapper script such as Brave's.
Cleanup MUST affect only the invocation's processes/profiles and keep the quarantine if the destination under `loot/downloads` stops being safe.
- **WHEN** compatible/hostile binaries, valid and invalid URLs, exact argv and Preferences, signals, destination symlinks, leftovers and a sentinel Chromium.
- **THEN** only the allowed browser starts with the disposable profile and no cleanup reaches foreign resources.
- Code: `tools/gekko-op-go/browser.go`, `tools/gekko-op-go/selftest.go`
- Limit: SIGKILL prevents synchronous cleanup and forks such as Brave can keep services not covered by known flags; the next start recovers or warns about its own leftovers.

### REQ-OP-009 — Operator tools and subcommands stay inside the whole declared boundary
`operatorToolBlock` MUST also block `forward` and `browser` invocations.
`harnessPaths` MUST protect `tools/`.
`tools/gekko-op.sh`, `tools/gekko-op-bin.sh` and `tools/gekko-op-go/*` MUST remain at the same time in `specs/SECURITY-GUARDRAILS-SPEC.md` §1 and in `.githooks/trust-boundary.txt`.
- **WHEN** the real handler receives both subcommands and the structural case reads the canonical registers and the `tools/gekko-op-go` directory.
- **THEN** the model does not invoke those routes and removing any entry from any register fails the gate.
- Code: `toolbox/guard/operator-tools.ts`; case in `toolbox/gekko-harness-selftest.ts`
- Limit: command blocking is still by pattern, with the limits of REQ-OP-006; it does not replace host isolation.

### REQ-OP-010 — Optional `HTTP/1.1 CONNECT` proxy on same-UID loopback and no code or `policy_token` in `argv`/`ps`
When `tools/gekko-op.sh socks` receives `--http-port <port>` (a decimal integer `1..65535` different from `--port`), the engine MUST publish on `127.0.0.1:<http_port>` a strict `HTTP/1.1 CONNECT` proxy without `net/http`.
It MUST require same-UID before reading or writing, and apply exactly the same policy, approved pairs and pinned `--dns` as SOCKS5.
It MUST reject methods other than `CONNECT`, bare `CR`/`LF`, `NUL`, `obs-fold`, duplicate headers, `Content-Length` other than `0`, `Transfer-Encoding`, `Host` other than `<authority>` and extra bytes after `\r\n\r\n`.
`tools/gekko-op.sh` MUST pass the raw `policy_token` exclusively through a pipe on FD 3 (`--policy-fd 3`) and the Go engine MUST close it before creating children, exposing no code or `policy_token` in `/proc/<pid>/cmdline`.
- **WHEN** invalid ports or a collision with `--port`, valid and hostile `CONNECT` requests, non-`CONNECT` methods, header smuggling, and a read of `/proc/<pid>/cmdline`.
- **THEN** only an allowed `CONNECT` reaches the tunnel after `05 00` and no `argv` contains code or `policy_token`.
- Code: `tools/gekko-op-go/bridge.go`, `tools/gekko-op-go/selftest.go`; `tools/gekko-op.sh`
- Limit: same same-UID limit as REQ-OP-001; it supports neither a cleartext HTTP proxy nor TLS MITM.

### REQ-OP-011 — Only the TUI operator opens and keeps the bridge, browser, Burp or ZAP of the active workspace
The commands `/gekko-proxy`, `/gekko-browser`, `/gekko-burpsuite` and `/gekko-zap`, and their `Alt+W` actions, MUST refuse outside a local TUI with an active workspace in `toolbox` mode and finished setup; the model's turn MAY still be in flight.
They MUST launch `tools/gekko-op.sh` with an argument list, without a shell or `--dns`; a browser URL MUST be HTTP(S) and not start with `-`.
The bridge MUST pass `--watch-stdin`, count as ready only on the engine's `socks5h://127.0.0.1:<port>` line, retry with an ephemeral port if `1080` is taken, be reused within the session, and close the previous one before opening another workspace.
The browser MUST start without blocking the command and be recorded next to the bridge in the singleton. `/reload` MUST keep both; on leaving Pi it MUST close the bridge through stdin and send `SIGTERM` only to its own browsers so the engine cleans their profiles.
Visible errors MUST be bounded, without control characters or `policy_token`. Turning off during startup MUST cancel it, and a bridge that ends on its own MUST be reported by the current session, never through a replaced session's context.
Burp MUST receive a temporary `0600` file through `--config-file=<path>` (it rejects the space-separated form), with `project_options.connections.socks_proxy` at `127.0.0.1:<port>`, DNS over SOCKS, empty user/password and `use_user_options: false` in the same object; the file MUST be deleted when Burp ends or on leaving Pi, without writing the personal profile.
ZAP stores in its profile what it receives through `-config`, so it MUST receive the SOCKS5 with `-dir` in `.gekko-state/zap/<ws>` (`0700`), never the personal one nor the workspace folder, where the container could leave an add-on that would run on the host.
If Burp or ZAP is missing, fails or ends with an error, the bridge MUST stay and the TUI MUST show host, port and DNS over SOCKS; if ZAP closed because Java is missing, too old or has no window support, it MUST say what to install. The browser MUST be delegated to the disposable profile of `REQ-OP-008`.
Every child MUST receive an environment without provider credential variables. If `scope.txt`, the VPN, the egress or the Toolbox mode change with a bridge or browser open, the TUI MUST warn once that the previous snapshot is still in force and must be restarted with `/gekko-proxy off` and `on`.
- **WHEN** the selftest injects processes for a late announcement, a taken port, a hostile failure, reuse, reload/quit, missing/closed Burp and ZAP, an active turn, a workspace/network change, an environment with keys, remote/headless/OS contexts and valid/hostile URLs.
- **THEN** only the eligible local order opens processes; the announced port and the temporary configuration are exact, and no foreign child, profile, token or configuration is adopted or destroyed.
- Limit: an open bridge keeps the policy and network snapshot of its start. Detection covers `GEKKO_BURP`, `BurpSuite*` under `~/BurpSuite`, `burpsuite` in `PATH`, `GEKKO_ZAP`, `~/ZAP_*`, `/opt/zaproxy` and `zap.sh`/`zaproxy` in `PATH`; it installs neither tool and sets up no certificates, extensions or MITM.
