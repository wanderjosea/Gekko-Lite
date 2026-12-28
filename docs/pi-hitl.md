# Pi with Gekko in HITL mode

This is the initial path with the operator present. Run `./tools/pi-hitl.sh`, pick **n**
in the menu, and with a name and a type you can already chat and consult the KB. **Alt+W**
completes the workspace configuration when you are ready (§4b). Pi opens the repository,
loads `AGENTS.md`/`CLAUDE.md`, consults the KB and uses the models of your Provider (any
OpenAI-compatible endpoint, or any provider Pi supports). The launcher keeps Pi's native
tools (`bash`, `read`, `edit`, `write`) and loads the tmux extension for persistent processes.

**HITL here means an operator who is present and able to observe/intervene.** Pi (version
pinned in `toolbox/Dockerfile.pi`) does not ask for human approval before each tool call.
In `toolbox` mode (the default) the shells run inside the workspace's container; in `os`
mode they run on the host with the user's privileges. The guard is a pattern filter; the
containment is the container and its network filter (§5).

## 1. Requirements

Git, Python 3, Node >= 22.19 with TypeScript, npm, tmux >= 3.2, `flock` from util-linux
and GNU coreutils `mv`. Docker and `setfacl` are needed only for toolbox mode.

**First install.** Follow the [install and update guide](install-update.md). From the
repo root, `./setup.sh` detects the profile (`PI_CODING_AGENT_DIR` or `~/.pi/agent`),
pins Pi to 1.12.0 and configures `models.json`, `modealias.json`, `settings.json` and
`subagents.json`. It keeps other providers and records its changes in a private journal.
Choose **1** for Pi only, **2** for the extensions, **3** for PostgreSQL or **4** for both.
Option 2 verifies each extension in an isolated offline session; option 3 prepares the local
installation without opening any workspace. If you come from Pi 1.10.0, [review the path and
the recovery](install-update.md#upgrade-from-pi-1100-to-1120) before updating. Open a new
session and check that the banner shows `pi 1.12.0`. Test the profile with
`GEKKO_WORKSPACE=none ./tools/pi-hitl.sh --dangerously-skip-containment`. In a new terminal, `./setup.sh --postgres-status`
checks the database connection. The launcher uses the interpreter in `GEKKO_PYTHON` if it
is an executable absolute path, then `~/.local/share/gekko/venv/bin/python3`, then the
system Python 3.

To update, use `./setup.sh --update`, which keeps the saved model unless you pass another
with `GEKKO_MODEL`. The `.pi/agents/` roster is not copied: it is discovered when Pi is
launched from the repo root. Credentials are kept in `.gekko-state/env` (0600, gitignored)
and `./tools/pi-hitl.sh` loads them at each launch, without `source`: they fill in what is
missing, and what is already exported in your shell wins.

The initial model can be changed with `GEKKO_MODEL=<model-id>` before running the setup, or
by editing that variable in `.gekko-state/env`. Inside Pi, the orchestrator model is changed
with `/model` or `/gekko-endpoint`; the subagents' model (alias `sub-128k` in
`modealias.json`) only with `/gekko-endpoint`.

**Other providers.** Pi's built-in providers (OpenCode, OpenRouter, Anthropic, OpenAI and
others) are connected from `/gekko-endpoint` with Pi's own access: `/login` (subscription or
key) or the provider's environment variable. From there you pick the model, use it for the
session or make it the default, and choose the subagents' model. A custom provider (URL and
key) is still added from the same command, or without opening Pi with
`tools/gekko-endpoint.sh`. With a built-in provider `GEKKO_LLM_URL` and `GEKKO_LLM_KEY` are
not needed. The provider you choose can receive the engagement's data; in a workspace whose
`AUTHORIZATION.md` has the "Orden firmada (ref)" line filled in, Gekko asks you to confirm
it once per provider and destination. Gekko does not evaluate the provider's region,
contract or data policy: that decision is the operator's.

## 2. Provider

`./setup.sh` asks for the URL (ending in `/v1`), the key and the model ID of your
OpenAI-compatible endpoint. To test the connection without opening a workspace, use
`GEKKO_WORKSPACE=none ./tools/pi-hitl.sh --dangerously-skip-containment` and send a synthetic message. Testing a target
requires explicit authorization and scope.

The TUI supports flat and boxed sections. Optional [Telegram alerts and
approvals](telegram.md) require separate setup and per-workspace activation.

Pi's config (provider `provider`, `models.json`, `modealias.json`, `subagents.json` and the
extensions) lives in the operator's own config dir (`PI_CODING_AGENT_DIR`, default
`~/.pi/agent`), so `pi install` and the subagents load. The `.pi/agents/` roster is
project-level: Pi discovers it when started from the Gekko root, and its adapters read the
canonical prompts by path relative to the checkout. `models.json` references
`${GEKKO_PROVIDER_KEY}` (Pi interpolates it at runtime; the value is not stored).
`tools/pi-hitl.sh` does **not** generate or overwrite that file: it only redirects the
sessions to the workspace's `.pi-sessions/` through `PI_CODING_AGENT_SESSION_DIR`.

`subagents.json` sets both pool limits to one and `maxSubagentDepth` to zero. Subagents run
**foreground-only**: each role in `.pi/agents/` pins `run_in_background: false` (the
frontmatter wins over the call) and `subagents.json` carries `backgroundByDefault: false`
for types without a file. Parent and subagent share one model, so the parent waits instead
of competing for context. If scheduled tasks were enabled in Pi, disable them in `/agents`
-> **Settings** -> **Scheduling**, since scheduled triggers can bypass the concurrency queue.

**Subagents in toolbox mode.** `/gekko-agents on` in the TUI, with confirmation, enables only `knowledge-curator`
(writes `kb/`), `content-strategist` (writes `content/`) and `code-auditor` (writes nothing), one at a time and in the
foreground, without restarting Pi or removing the container. They have no shell: their `gk_*` tools come from
`toolbox/agents/`, which confines reads and writes, fences what is read and refuses to write target data (by pattern:
review the diff before committing; the curator does not touch the `kb/README.md` index). `/gekko-agents off` stops the
running one. Mentions, `/agents`, schedules and nesting stay blocked. It needs `pi-subagents`.

**Subagent tools are blocked by default.** A common subagent builds its own resource loader and does
not receive the guard loaded with `-e`: its `bash` would run with no scope, DoS or limit
checks. The guard denies the four `pi-subagents` tools (`Agent`, `SubagentWorkflow`,
`get_subagent_result`, `steer_subagent`) unless you launch with `GEKKO_ALLOW_SUBAGENTS=1` (mode `os`) or
enable them in the TUI with `/gekko-agents [on|off]` (asks for confirmation when enabling);
the banner and the GUARD card show the state. **An `@agent` mention typed in the TUI and the
schedules in `.pi/subagent-schedules/` do not go through those tools and start an unguarded
subagent anyway**: do not use them during an engagement.

The same applies to `GEKKO_ALLOW_SELF_EDIT=1`: without it the model does not write to `.pi/`,
`~/.pi/`, `toolbox/`, `tools/`, `.githooks/`, `.claude/`, `.gekko-state/`, `.git/`,
`CLAUDE.md`, `AGENTS.md`, `setup.sh`, the workspaces' `exec` and `AUTHORIZATION.md` (and the
`scope.txt` of non-active workspaces), nor to what you load at launch (`~/.bashrc` and other
shell startup files, `~/.tmux.conf`, `~/.ssh/rc`, `~/.local/bin`, `~/bin`, `~/.config/gekko`,
`~/.gitconfig`; best effort). Enable it only if you use Pi to develop Gekko. Both are read
once from the launcher's environment, at load. The model's `bash` and `session_new` command
also do not run `docker`, `podman`, `nft`, `iptables`, `nsenter` or `unshare` on the host, nor
seed the next launch's environment with `tmux set-environment`, `set-hook` or the
`update-environment`/`default-command`/`default-shell` options (`REQ-BRK-008/009`): the
operator does that from their own terminal. Inside a target shell (`session_send`,
`ssh ... '...'`) those commands are allowed. The launcher drops inherited `GIT_CONFIG_*`
(also `GIT_CONFIG_GLOBAL`): if you rely on one, the model's `git commit` does not see it
(`REQ-WS-015`).

## 3. Engagement

Create the workspace from the menu (§4b) and review the engagement requirements with the
`engagement-init` skill before operating. Fill in at least:

- `scope.txt`: IP or CIDR, one per line (the guard ignores hostnames and `host:port`: such a line authorizes NOTHING);
- `AUTHORIZATION.md` when it is a client;
- window, restrictions, brute-force and rate limits.

`scope.txt` guides the agent. On the host (mode `os`) it does not enforce egress; in toolbox
mode it does: it is all the container can reach (§5). A discovered hostname or address stays
out of scope until explicitly authorized.

## 4. Start Pi HITL

```bash
./tools/pi-hitl.sh
```

In an active workspace you can also pass the first message when launching Pi:

```bash
./tools/pi-hitl.sh \
  "Engagement: <codename>. Read engagements/<codename>/scope.txt and start recon."
```

A normal start loads `docs/prompts/pi-hitl.md`, `toolbox/shell-session.ts`,
`toolbox/gekko-guard.ts` (which imports the panel logic `gekko-panel.ts`) and the banner.
Pi can use Bash and can create persistent tmux sessions for listeners, SSH, evil-winrm or
callbacks. The human can watch from another terminal with tmux.

Keep this for supervised work. Confirm the scope manually before every host change and stop
the session if dubious behaviour appears.

## 4b. Workspace

`tools/pi-hitl.sh` is the only HITL launcher and does not start Pi without a workspace (`engagements/<name>/`, with `scope.txt`):

- With a terminal and no `GEKKO_WORKSPACE`, press **n** in the menu, type the **name** and choose **1) CTF** or **2) CLIENT**. Pi opens the workspace with an empty scope and shows **Pending configuration**. Cancelling before choosing the type leaves the name free. A name collision keeps the existing data.
- **Configure now** opens the form. **Later** leaves the chat and KB file reading available. You can also close and come back. While pending, **Alt+W** and **Alt+P** open the configuration. A pending session supports only the interactive TUI, without messages or extra Pi arguments.
- In **Alt+W** edit the targets, explicitly choose **OS** or **Toolbox** and review the network. To start, type IPv4, CIDR, names or `*.domain` separated by commas, and review the resolved addresses before accepting them. The editor afterwards takes one entry per line; removals stay commented out with a date.
- To **Activate**, review the summary, including additions and removals, and choose the confirmation option. The first activation requires a valid non-empty scope and a chosen mode. OS runs on the host with no network filter; Toolbox restricts egress to the scope by default. A VPN change may need a second confirmation to replace containers and close their shells. **Cancel** discards the draft.
- After activating you stay in the same chat. **Alt+W** lets you edit again and **Alt+P** returns to the policies. Reports, coordination and the usual profile's extensions load on the next normal start, according to your configuration. Each session that was already pending requires its own confirmation.
- If PostgreSQL is ready and the workspace is new with no ledger, the summary offers **Confirm and prepare PostgreSQL** or **Confirm and leave PostgreSQL for later**. The first prepares the empty ledger and the mailbox when activation finishes. A later PostgreSQL error keeps the activation.
- To resume it or prepare an older workspace, open **Alt+W -> PostgreSQL · Findings and mailbox**. An older file, even an empty one, or an interrupted activation needs a separate review: check the record count and choose **Activate PostgreSQL** or **Later**. You can also use [Reports](#4c-report-module). If the check fails, see [how to check the installation and the source](install-update.md#activate-a-workspace).
- If you opened Pi with the mailbox blocked by `migration_pending`, after activating PostgreSQL run `/gekko-coord replace-session` and check that `/gekko-coord status` says `estado=active`. The initial activation session loads coordination when the workspace is reopened. The mailbox shows the degraded-coordination notice once per reason and session; uncertain deliveries keep their own notices.
- If another session saves changes, reopen **Alt+W** to review the current values. An activation error keeps the lock. If you are already in Toolbox and saving OS from **Alt+W** fails, you stay in Toolbox. When you edit targets in an active workspace, removals are saved first and additions only after the chosen mode is checked. Review the scope before retrying: an interruption can leave files written or containers started, so check their state before confirming again.
- The `.gekko-onboarding` mark identifies the new workspace. The decision in `.gekko-state/onboarding/<name>` belongs to the local directory; a copy without that decision is pending again. With a damaged mark or a contradictory identity the start is blocked: keep the files and recover the original directory and state together. If the name was reserved by an interrupted activation, use another name until you verify the local state.
- To return to a workspace press Enter for the last one, or type its number, name or part of the name; with several matches the menu lists them. The type is kept in `workspace-type` with the UTC date. CLIENT shows the privacy notice. For older workspaces marked `[Sin clasificar]`, press `t` to set the type or Enter to carry on. **The type and the technical activation grant no authorization**: for clients a signed authorization and a current window are still required.
- In an active workspace the menu keeps `r` to replace the scope and `e` to edit a copy with `$VISUAL`, `$EDITOR` or `vi`. With a graphical editor set the wait, for example `EDITOR="code -w"`.
- Without a terminal use `GEKKO_WORKSPACE=<name>` with an active workspace, or `GEKKO_WORKSPACE=none` for generic host work (needs `--dangerously-skip-containment` and typing `host`).
- From the workspace are derived `GEKKO_WORKSPACE_DIR`, `GEKKO_SCOPE` (`<dir>/scope.txt`), `GEKKO_FINDINGS` and the Pi sessions (`<dir>/.pi-sessions`). A previous `GEKKO_SCOPE`/`GEKKO_FINDINGS` in the environment is overridden and the banner says so.
- The confirmed mode is stored in `engagements/<name>/exec`: `toolbox` is the default, and `os` needs `--dangerously-skip-containment` on the launcher's command line (no container, no egress filter). Older workspaces without `exec` follow the same default.
- In `os` the `session_*` shells are born on the host. In `toolbox`, `tools/pi-hitl.sh` creates or reuses `gekko-tb-<name>` and `bash`, `!command` and the shells run inside it, in the workspace. The container mounts only that workspace (writable) and `.claude/tools/` (read-only); Pi's read tools stay on the host to reach the repo and KB. The guard requires a shell for bash commands against scope hosts; the `findings.py` CLI has a strict exception.
- Targets by name: when you give a hostname the menu resolves it, shows all its addresses (up to 8) and, with your confirmation, writes one `IP  # name` line per address. In toolbox mode those pairs go to the container's `/etc/hosts` (there is no DNS) and follow scope additions and removals with Pi open; a `bash` that names that domain is sent to a shell. To resolve again, edit the scope. `scope.txt` also accepts `*.<fqdn>` wildcards (accepted without DNS; they never reach the egress filter, which works on IPs).
- The containers stay up when Pi closes; the launcher says so on exit if they are still running. To stop them from Pi: `/gekko-toolbox off` (§5); to delete them: `docker rm -f gekko-tb-<name> gekko-net-<name>` (there are two: the model's and its network sidecar).
- The activation uses a temporary profile with `models.json` and Gekko's extensions for guard, shells and banner. KB reads while pending exclude symbolic links and files with more than one hard link. If the guard does not confirm the protection within 15 seconds, Pi closes; a reload during activation can also close the session. To continue, relaunch the same workspace.
- In an active start, the model prompt (`.gekko-state/pi-hitl.prompt.<workspace>.md`; the banner also carries the workspace name, so two engagements launched at once do not clash) describes both modes and says which one rules at launch (the operator can change it with Pi open, §5; the banner shows the mode "at launch"). Panel state is per launch (`.gekko-state/panel.<workspace>.<pid>.json`): two Pi sessions on the same workspace each have their own rail, and what a dead launch leaves behind is deleted by the next one.
- The shell mirror (§10) works in both modes: a toolbox shell's window drops you inside the container.
- A workspace whose directory is a symbolic link does not start: replace it with the real directory.
- Process tests: `bash tools/ws-test.sh`.

## 4c. Report module

A local web server that shows the workspaces under the root. From the index you open each workspace's findings and report. In the detail you can change a finding's status and ask the Provider about it; the rest is read-only. `/gekko-report` in an open session starts it and shows its address. The interface is available in English and Spanish (see the settings below).

If the index says **workspace migration pending**, use **Migrate now** on that row. Check the name, the source and the record count. **Cancel** returns to the index without writing. **Confirm migration** keeps the original JSONL as a private copy and shows the verified counts when you return. The review works with Tab, Shift+Tab and Enter, without JavaScript. The index refreshes by itself and the review stays open until you decide. If you see **-**, see the [installation and workspace diagnosis](install-update.md#activate-a-workspace).

- **Where:** `http://127.0.0.1:4355/` (`GEKKO_REPORT_PORT` changes the port). Loopback only; from another machine, an SSH tunnel.
- **Startup:** `tools/pi-hitl.sh` starts it if it is not running and uses it if it is (`findings_web.py ensure`). The banner carries the workspace URL (`.../w/<name>/`) and the FINDINGS card the base URL. For a pending new workspace it starts when the workspace is activated. It is skipped with `GEKKO_REPORT=0` or `GEKKO_WORKSPACE=none`.
- **It stays up** when Pi and tmux close. To stop it: `pkill -f 'findings_web.py serve'`. If the index says the PostgreSQL key is missing, stop it and use `/gekko-report` in a session opened with the key.
- **PDF with a table of contents (optional).** On a new machine, copy `render.oci.tar` next to `setup.sh` and accept the PDF option during setup, or run `./setup.sh --pdf` or `./setup.sh --pdf "/path/to/render.oci.tar"` later. The assistant verifies the local image before installing packages (on Kali x86_64, APT may need network and admin rights if Podman is missing), loads it as a normal user and tests it with a sample document. If the private copy and the store are already prepared, an interactive start also offers to install a missing image. Read `./setup.sh --pdf-help` before using real data. In the report, open **⋮ -> Download PDF (with contents)**; **Export PDF** (browser print) stays available without the image.
- **Without Pi:** `python3 .claude/tools/findings_web.py serve` (foreground, Ctrl-C stops it) or `... ensure` (background).
- **New workspace:** it shows up in the index by itself, which reloads every 15 s. Nothing to register.
- **Report:** from the list or the detail open `/w/<name>/reporte`. Switch between Technical/Executive, Document/Markdown and English/Spanish; from there download Markdown or self-contained HTML, or press "Export PDF": it opens the print view in another tab (the same bytes as the HTML, no server-side PDF) and you save with Ctrl+P -> Save as PDF, unchecking "Headers and footers". Downloads land wherever your browser saves files, outside the workspace and the engagement's retention. The CLI accepts `--lang en|es` and by default omits `confirmed` findings without non-empty corroboration.
- **Who can read it:** only processes of your own system user; others, and a container with host networking, get the connection cut. There is no login. Always use `127.0.0.1`: `localhost` is rejected.
- **Mind the proxies:** if you have Burp, ZAP or mitmproxy listening outside loopback (all interfaces, the VPN one), anyone who can reach that proxy can request the module from it, read all ledgers, change the status of any editable finding, ask the Provider and apply proposals. Keep the proxy on `127.0.0.1` or switch the module off (`pkill -f 'findings_web.py serve'`) while it is open.
- **Settings:** the gear at the top right opens a menu with the theme (auto, light or dark), the language (English or Spanish; both are remembered in a browser cookie) and "Check for updates".
- **New code:** after updating the repo, "Check for updates" makes the module pick up the code already on disk; the page flags it next to the gear when there is some. It downloads nothing.
- **One port, one root:** each worktree has its own `engagements/`. If the port is taken by another worktree's module (or another program), the banner says so and Pi starts without the module: stop the other or set another `GEKKO_REPORT_PORT`.
- **Ledger fields:** `findings.py add|set` accept `--summary --impact --remediation --cvss --cwe --cve` (optional, with validated format). `add` only creates hypotheses: `confirmed` and `needs_validation` are reached with `set`.
- **Assistant:** the detail's "Assistant" panel asks the Provider (profile `provider`: `GEKKO_LLM_URL` and `GEKKO_PROVIDER_KEY` from `.gekko-state/env`, which the module reads as data and never executes; `GEKKO_CRED_ENV` does not apply). The panel shows what is sent: that finding's fields (title, severity, status, target, summary, impact, remediation, steps, CWE/CVE/CVSS, KB, command and evidence path, corroboration, blocker), sanitized and fenced; the **evidence output is off** and only travels if you switch it on. Only a Provider on private networks is accepted (127/8, 10/8, 172.16/12, 192.168/16, 100.64/10). One question at a time; **Esc** or closing the tab stops it. A reply never writes on its own: if it proposes `summary`, `impact` or `remediation`, an "Apply" appears; "Undo" restores the previous value. Those fields are marked "via chat" only on the web (the report does not change).
- **Chat history:** `engagements/<ws>/.gekko-web/chat/<hash>.jsonl`, one per finding, 0600, outside git. It may contain finding data: "Clear" deletes it; its retention is up to you.
- **Editing and comments:** "Edit" in the detail (`?editar=1`, no JavaScript) changes summary, impact, remediation, CWE, CVE, CVSS v3.1 vector and justification; the score is computed by the server (`findings.py --cvss-vector`), severity is not touched and emptying a field is rejected. If the score's band differs from the severity a justification is required. Comments are internal operator notes (`findings.py comment add|edit|delete|list`), live in `engagements/<ws>/.gekko-web/comentarios.jsonl` (0600, outside git; deleting hides them but the text remains until retention) and never enter the report.
- **Report by template, drafts and sidebar:** templates live in `.claude/tools/report-templates/`; `tecnico.json` and `ejecutivo.json` are the built-in ones. To add one, copy `tecnico.json` to `<slug>.json`, change the label and the `textos.*.autor` values. If you add a `marca` (brand), those authors cannot say "Gekko". The brand represents the report's issuer, never the client. The palette has `grafito` by default, four strong tones (`lima`, `verde`, `azul`, `ambar`) for line and number, and five light ones (`lima-claro`, `verde-claro`, `azul-claro`, `ambar-claro`, `gris-claro`) for line and band, without colouring the number. An optional brand uses exactly `nombre` and a `logo` slug, plus optional `pie.es`/`pie.en` and `color`. Name and footer are printable, 1-120 characters; the colour is `#RRGGBB` with contrast >= 4.5:1. The logo must be the only `<slug>.png` or `<slug>.jpg` in `.claude/tools/report-templates/marcas/`, up to 256 KiB and 2048 px per side. PNG chunks outside the allowlist (including `tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME` and private ones) and JPEG segments APP0-APP15 and COM are discarded. The JSON template is at most 16 KiB and the directory holds up to 16 templates. Each template has a draft at `engagements/<ws>/.gekko-web/borradores/<name>.json` (0600, outside git, within retention). "Preview" writes nothing; "Save draft" does. Downloads pin the sha256 of the ledger, draft and template, plus the logo's if there is a brand; a stale pin gives 409. `findings.py render --tipo <name> [--borrador F]` produces the same Markdown. The `.imprimir` view contains the same bytes as the HTML and is saved with Ctrl+P. The sidebar folds to 70 px with the `gekko_barra` cookie.
- **Attachments: screenshots per workspace:** the sidebar's "Attachments" section stores PNG/JPEG images in `engagements/<ws>/evidencia/<sha256>.png|jpg` (0700/0600, outside git) plus an append-only index (`evidencia/galeria.jsonl`). They are validated by content (<= 5 MiB, side <= 16,384, <= 50 megapixels; never by name; SVG and HTML are rejected) and only reused inside the same workspace. They are uploaded in "Attachments" or when changing a finding's status ("Attach image", in any state) with caps of 4 files per submission, 8 per finding and 200 per gallery; "Remove from this finding" does not delete the file. **Deleting** an image (confirmation checkbox) removes it from every finding that uses it, records a removal in the index and deletes the file; the index keeps the removal. Each view re-reads and re-checks the sha256 of every image. Limit: the same machine user (and container root) can forge file, entry and reference at once. Screenshots taken during the engagement (`screenshots/`, §6) are attached to findings with `--screenshot`; they never replace `--quote` or `--corroboration`.
- **Remediated, comments with images and change warning:** `remediated` is the status of a finding that was fixed and retested: only from `confirmed`, with a mandatory retest note (`findings.py set --status remediated --retest "..."`, or the status form field); if the retest fails it goes back to `confirmed`. The report includes it apart, after the open ones ("Remediated (N)") and only with corroboration and note. A comment can carry images from "Attachments" (picked or uploaded); deleting the image from "Attachments" removes it from the comments too. Comments remain internal notes (never in the report, the chat or the Provider). The report page warns before leaving with an unsaved draft (`beforeunload`, a single hash-pinned script; an aid, not a control) and lists under "Outside the report (N)" the confirmed or remediated findings that the report leaves out, with the reason.
- **Library:** `/biblioteca` (and `/w/<name>/biblioteca`) keeps reusable finding entries (title, severity, summary, impact, remediation, CWE, CVSS vector, references) apart from any workspace ledger; an entry can seed a hypothesis in a workspace, and a SysReptor export can be imported into it.
- **Coverage:** `/w/<name>/cobertura` puts each `scope.txt` line in one of three states: «Untouched»
  (untouched), «Touched, no findings» (touched, no findings) or «Has findings» (with findings), with how many Pi commands
  named it and when the last one was. Findings come from the ledger; commands from the `.jsonl` files in
  `engagements/<ws>/.pi-sessions/` (the model's and your `!command` inside Pi), from which only a number and a date are taken.
  «Touched» means «a command named it», not «the command reached it» or «it was tested in depth»; what you type outside Pi is
  not seen, nor nmap ranges or wildcards, nor targets inside a script. **The model can write those files**: it is a view of
  what the workspace says, not proof. The read is capped (16 MiB per file, 64 MiB in total, 1 000 files, 8 MiB per line)
  with a 2 s wall-clock deadline per visit, goes newest to oldest and says «Conteo parcial» (partial count) past them.
- **Mapa:** `/w/<name>/mapa` draws the `scope.txt` assets and the IPv4 addresses that appeared in the
  **output** of the workspace's Pi commands (same sessions and caps as «Cobertura», plus 16 MiB of output text per visit):
  «visto desde» (seen from) which asset the command named, and each out-of-scope address as «Seen, out of scope» or
  «Attempt not run» (Pi did not run a command that named it: guard block, abort or invalid arguments). «Inside» and
  «outside» are decided the way the guard reads `scope.txt`: a line it ignores (trailing dot, `/33`, IPv6, a name) does not
  count and is marked. Each address carries the command and output line that printed it («Line») and a tag from a closed
  list. The operator-side tags (VPN, Toolbox or Operator) come from the network record that the launcher and the guard write in
  `.gekko-state/net.<ws>.jsonl` (the host's `ip` in `os` mode, the `gekko-net-<ws>` sidecar in toolbox mode), never from what a shell
  printed; without a record the address stays `Unclassified`. `KB Reference` means it was printed only by reads of the repo's `kb/`. **It proves
  nothing:** an address is target content (or written by the model), may belong to a third party or to you, and nobody
  checked it is reachable. **It does not write the scope** and has no button: to add one, write it in `scope.txt` yourself;
  with Pi open the guard asks you to confirm each added host, and a client engagement first needs a written
  re-authorization.
- **Grafo:** `/w/<name>/grafo` draws which finding each finding derives from: the `scope.txt` lines with their
  «Cobertura» state, the «Map» addresses seen from them and the ledger's findings by chain level and status. Edges come
  from the optional `derived_from` field, recorded with `findings.py add|set --derived-from <id>` (the id of a finding in
  the same ledger, present once, no cycles) when a finding was only possible because of an earlier one. **It proves
  nothing:** the model or the operator writes the derivation; a hand-written row with a missing, repeated or cyclic parent
  shows as a root with a mark. Each finding node shows its severity (in its colour) and, if its `cwe` is in a short fixed
  map, the class (RCE, SQLi, XSS…), and links to its page. The drawing is capped (30 nodes per column, 6 levels); the
  «Finding chains» and «Assets» tables are the source. Read-only: its only form is a GET filter of «Cadenas» by
  status, severity and text, which does not filter the drawing.
- **Matriz:** `/w/<name>/matriz` puts the `scope.txt` lines (and, apart, the hosts «fuera del alcance
  declarado») in rows and the techniques in columns; each cell shows the strongest status of that asset's findings with
  that technique, how many and a link to each (up to 5), and «Tested and discarded» when all are refuted. The technique is
  the optional ledger field `technique`, the name of a `kb/techniques/` entry without `.md`, recorded with
  `findings.py add|set --technique <name>` (only the shape is checked; a column without a KB entry says «no está en la
  KB»). **An empty cell says nothing about the asset:** only that the ledger has no finding there. A technique confirmed on
  one asset and empty on its neighbours is the next thing to try. Read-only, no form.
- **KB:** «KB» in the bar opens `/kb` (from a workspace, `/w/<name>/kb`, which keeps you in it): the entries
  of the module repo's `kb/` by category, a search (`?q=`, also in the text) and each entry as Markdown of a fixed subset
  (no scripts; external links can be clicked and leave the module). An entry marked `sensitive` opens only with
  «Show». «Add to KB» does not write to `kb/`: it leaves the text in `docs/kb-inbox/<date>-<hex>.md` (ignored
  by git, 0600) for you to hand to `@agent-knowledge-curator`, and refuses it if it looks like engagement data (IPs
  outside the documentation ranges, workspace names, scope assets, hashes, credentials with a value, `engagements/`
  paths). Once curated, delete the source.
- **Full evidence:** in the detail's «Evidence», one folded block per file the finding names: the artifact and
  each `scripts/…` of its command, with path, size and sha256 (and whether it matches the one recorded when confirming).
  Text up to 64 KiB shows there; anything larger, anything under `loot/` and a file with hard links only after a click on
  its view (`…/f/<n>/evidencia/<k>`, up to 2 MiB); a binary, only its metadata. It is untrusted content: shown escaped,
  never run, never sent to the Provider or the report. What the model writes from the toolbox (root) is shown too; a
  root `0600` file says «could not be opened inside the workspace».
- Tests: `bash tools/report-test.sh` (ledger + module) and `bash tools/ws-test.sh` (launcher).

## 5. Toolbox mode

Toolbox is the default shell mode and uses the same launcher `tools/pi-hitl.sh`. It is chosen
in **Alt+W** and, once the workspace is active, changed from the "execution" block
of `/gekko-policy` (Alt+P). The TUI strings are quoted as they appear:

- **Change:** the row shows `os` or `toolbox · starting|ready|down`. Space or Enter opens a confirmation inside the overlay; only `s` confirms. Towards toolbox it states the workspace, the container, the real path that gets mounted, whether it will carry a VPN and whether the container will be created, started or adopted. Towards `os` it warns that the `bash` block stops applying. `os` is only reachable when Pi was launched with `--dangerously-skip-containment`.
- **States:** `starting` while it is being created; `ready` with the container validated; `down` if it did not come up or stopped running (checked every few seconds, TUI only). In `starting` and `down`, `session_new` fails with the reason and **never** creates the shell on the host. You leave `down` by retrying from the same row, or with `/gekko-toolbox off`.
- **Shells that already exist:** they are neither moved nor closed on change; each stays where it was born and the rail, the bar and `session_list` say where it lives.
- **What is stored:** the mode is saved in `engagements/<name>/exec` when the switch to toolbox reaches `lista` and when you confirm going back to `os`. A failed start does not change it.
- **Switch off:** `/gekko-toolbox off` stops (does not delete) this workspace's two containers, after confirming: every shell inside dies, any VPN goes down, and the mode becomes `os`.
- **Filtered egress (default `scope`):** `gekko-tb-<name>` has no network of its own and no `NET_ADMIN`; it leaves through the network of the sidecar `gekko-net-<name>`, whose nftables filter drops everything except loopback and the IPv4/CIDR entries of `scope.txt` (no DNS and no internet; vhosts go through `/etc/hosts`). Removing a line from `scope.txt` reaches the filter on the model's next tool call; adding one asks for your confirmation. Whatever creates interfaces or routes (`ligolo-ng`, a second tunnel) does not work there: pivot through SOCKS. A container created before the filter existed is not adopted: delete it once with the `docker rm -f` command in §4b. The rail says `salida filtrada · N en scope`.
- **Optional `internet` egress:** for engagements reached over the internet without a VPN, choose `internet` in **Alt+W -> Network**, when creating the workspace (`--egress internet`, stored in `.gekko-state/egress/<name>`, outside the container) or toggle it live from `/gekko-policy` or `/gekko-internet [on|off]` (TUI only, confirm with `s`, open shells survive). It opens public IPv4 and DNS (`1.1.1.1`/`9.9.9.9`, or `GEKKO_DNS` validated as a public IPv4) and **keeps blocking** private and LAN ranges (`10/8`, `172.16/12`, `192.168/16`, the Docker bridge), CGNAT (`100.64/10`), link-local/metadata (`169.254/16`), IPv6 and unsolicited inbound traffic (except `@scope`). It is **mutually exclusive with a VPN**. The guard (`decide()`) does not loosen: literal IPv4s outside `scope.txt` stay blocked. The rail shows `salida internet (LAN bloq.)` as a warning. The change also applies to the operator bridge below.
- **VPN per workspace:** attach a `.ovpn` to a toolbox workspace from **Alt+W -> Network -> VPN**, with `--ovpn /path/to/file.ovpn` when creating it, or when reopening it from the launcher menu (key `n` changes the network `s`/`v`/`i`; stored under `.gekko-state/ovpn/<name>`, outside the container). `tools/pi-hitl.sh` and `tools/gekko-op.sh` read it on their own; `GEKKO_OVPN` in the environment is only an explicit override. OpenVPN runs in `gekko-net-<name>` and starts by itself; the model neither sees nor stops it. With a VPN the scope is reachable only through the tunnel (if it drops, nothing leaves through the host network). Do not use the same `.ovpn` in two tunnels at once: they kick each other, and the banner warns when two running sidecars mount the same file. The network diagrams are in [`toolbox/vpn-modes.md`](../toolbox/vpn-modes.md).
- **`/gekko-vpn [status|reconnect|off]`:** inside Pi (TUI only, with an active configured workspace and no turn running) it shows the VPN state, reconnects the current profile, or switches to another `.ovpn`, to `scope`-only egress or to `internet` without leaving the session. Changing the network replaces the sidecar containers and closes their shells, so it asks for confirmation.
- **Operator access without Kali (`tools/gekko-op.sh`):** connects your local tools to the workspace's filtered network and VPN through a static Go engine (`tools/gekko-op-go/`, built with `CGO_ENABLED=0` by `tools/gekko-op-bin.sh` and mounted read-only into the container, with the policy token passed over FD 3) and an own container `gekko-op-<name>` (same image, no `NET_ADMIN`/`tun`/`MKNOD`, isolated in processes, `$HOME`, `/tmp` and tmux from `gekko-tb-<name>`):
  - **From Pi:** `/gekko-proxy [on|off|status]`, `/gekko-browser [url]`, `/gekko-burpsuite` and `/gekko-zap` open the same paths without another terminal; they are also in `Alt+W` and work while the model has a turn in flight. They need the local TUI and an active `toolbox` workspace. The bridge and browsers survive `/reload`; leaving Pi closes only those the session opened. They do not follow a change of scope, VPN, egress or mode: the TUI warns and you restart the bridge with `/gekko-proxy off` and `on`.
  - **Burp and ZAP:** Burp gets a temporary project configuration, never your personal profile. ZAP uses one profile per workspace in `.gekko-state/zap/<ws>`, which keeps sessions and add-ons with target data: delete it when the work ends. ZAP uses the system Java: 17 or later with window support, not the headless package (Fedora: `java-25-openjdk`; Debian/Kali: `default-jre`). They are looked up in `~/BurpSuite`, `~/ZAP_*`, `/opt/zaproxy` and `PATH`, or in `GEKKO_BURP` and `GEKKO_ZAP`; if one is missing, the bridge stays open and the TUI shows its address.
  - `tools/gekko-op.sh socks <ws> [--port 1080] [--http-port <port>]` opens a SOCKS5 bridge only on `127.0.0.1:<port>` (same local UID) over a private Unix socket unreachable from `gekko-tb-<ws>`. With `--http-port` it also publishes a strict `HTTP/1.1 CONNECT` proxy (same UID, same policy, only the `CONNECT` method) for clients that only speak `HTTP_PROXY`/`HTTPS_PROXY`. In Burp or Caido point the upstream SOCKS proxy at `127.0.0.1:1080` with DNS lookups over SOCKS (names resolve from the sidecar's `/etc/hosts`, no DNS leak); it also serves a browser, `xfreerdp` or `vncviewer`. It adds no egress of its own and rejects loopback, `0/8`, link-local, IPv6 and the container's own addresses. Keep Burp bound strictly to `127.0.0.1`.
  - `tools/gekko-op.sh forward <ws> [<bind_port>:]<target>:<port>...` forwards one or more local TCP ports to targets reachable from the workspace network.
  - `tools/gekko-op.sh browser <ws> [--port N] [url]` opens a disposable Chromium whose traffic goes only through the workspace network.
  - `tools/gekko-op.sh shell <ws> [cmd...]` opens an isolated CLI shell in `gekko-op-<ws>` (it starts in `/root`, with the workspace in `$GEKKO_WORKSPACE_DIR`) for inbound or raw traffic SOCKS5 cannot carry (listeners, reverse shells, `nmap -sS`). Do not run untrusted workspace code inside it, and remember that `gekko-tb-<ws>` shares the same network namespace with `CAP_NET_RAW` (it can observe cleartext traffic).
  - `tools/gekko-op.sh status <ws>` and `tools/gekko-op.sh stop <ws> [--all]` query or stop `gekko-op-<ws>`. It works with Pi open (it keeps the scope Pi approved and the VPN) and without Pi (it brings `gekko-net-<ws>` up on its own from `scope.txt`). Closing the bridge or leaving the shell stops neither `gekko-net-<ws>` nor `gekko-tb-<ws>`; `/gekko-toolbox off` stops them all by ID.
- **Limits:** the model has `bash` on the host side of Pi: it can write `exec` (changes the next launch's mode), use `docker`, and type into Pi's TUI with `tmux send-keys`. The confirmations stop a model that makes a mistake, not one that attacks its own harness.

To build the image: `make -C toolbox build`. In toolbox mode the egress allowlist is the sidecar's filter (only `scope.txt`, above, unless you chose `internet`); mode `os` and the Pi process itself have none. The guard is not containment: the filter and the container are.

## 6. Evidence, secrets and injection

Native tools hand their output directly to the model. That output does not automatically
cross the sanitizer. Treat pages, banners and target files as hostile data. For a manual
flow, keep the capture under the engagement and use:
```bash
python3 .claude/tools/sanitize_target_content.py --wrap \
  < engagements/<codename>/evidence/raw/<capture>.txt \
  > engagements/<codename>/evidence/<capture>.sanitized.txt
```

The local model may see credentials when the work requires it. Do not commit them,
do not add them to the KB and do not share transcripts that contain them.

## 7. Models and updating

Pick the model your endpoint serves (`GEKKO_MODEL`); `toolbox/models.json` is the catalog
`setup.sh` registers for Pi. Run your own smoke tests before adopting a model.

Run `./setup.sh --update` from the selected checkout and review the proposed profile and
pinned Pi version. Open a fresh session and check that the instructions, the extensions and
tmux load. See [update and recovery](install-update.md#update-and-recovery) for how to
recover the previous profile.

## 7b. Telegram alerts and approvals (optional)

Gekko can notify you on Telegram when the guard asks for an approval and let you approve with
a PIN from your phone, with the TUI alone. Configure it once with
`node toolbox/gekko-notify.ts setup` and activate it per workspace from the TUI with
`/gekko-telegram` or Alt+T. Full guide: [Telegram](telegram.md).

## 8. Control panel and modes

Goal: switch DEFAULT/AGGRESSIVE during a run, summarize activity, see KB queries and the
agent's own tmux shells. The **authority** is the guard (`gekko-guard.ts`); the
state/admission/KB/shell logic lives in `gekko-panel.ts` as pure functions verified by the
gate; one command covers everything:

```bash
GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types toolbox/gekko-guard.ts
```

**Modes.** DEFAULT is the initial state of every session/resume/reload; it never silently
inherits AGGRESSIVE. DEFAULT **confirms** before account creation/removal, password changes
and binary uploads to the target. AGGRESSIVE skips that confirmation **only** if a current,
attributable authorization exists for that target+action; without it, it falls back to
confirming. No mode enables deletion, DoS, out-of-scope actions or brute-force without
named authorization, and AGGRESSIVE **never** translates to `GEKKO_ALLOW_DESTRUCTIVE`. Only
an operator action changes the mode: the model, tool output and file contents cannot
activate it.

**Activation and the `GEKKO_PANEL` flag.** With an interactive TUI (`pi` on the host, or in
the toolbox with `-it`) the panel and per-mode confirmation activate by themselves: a required
confirmation opens a dialog (`ctx.ui.confirm`) and, if the operator declines, it blocks. In
headless (`-p`) without the flag the admission stage is **off**, so autonomous runs do not
change behaviour. `GEKKO_PANEL=1` forces admission in headless too; without a TUI a required
confirmation returns an **explanatory block** (it does not hang).

**Brute-force and authorizations.** Brute-force without named approval is **rejected in every
context** (also in the autonomous `-p` run), like DoS — it does not depend on a TUI. The
operator grants a one-off authorization with `/gekko-auth <account|password|binary-upload|bruteforce>
<IPv4|*> <minutes>` (lets AGGRESSIVE auto-approve an attributable change and enables a named
brute-force); `/gekko-auth` without args lists the current ones and `/gekko-auth clear` deletes
them. Authorizations are per-session: they are cleared when a session starts or changes, like the
agent's own shells.

**KB.** Derived from `read`/`grep`/`find`/`ls`, normalizing paths and resolving symlinks
before attributing them to `kb/`. It distinguishes read from searched/listed, counts unique
files and queries separately, and declares coverage: **bash, subagents and prior context are
NOT instrumented** — "full history" is never shown.

**Shells.** Observation only: listing/refreshing sends no keys, closes nothing and creates
nothing. A name collision does not kill the existing session; creation and closure are announced
only when verified. Unattributable sessions are shown apart, not as the agent's own.
An **external** close (the operator kills the pane, the process ends) shows in the panel
within ~3 s even if Pi is idle: a periodic timer polls `tmux has-session` (read-only,
never mutates) and applies the same pure transition tested by the gate. Closed entries are
purged after a short grace, so the registry does not grow unbounded in a long session.

**Guard health.** If the guard is missing or fails, the AGGRESSIVE selector is disabled and
the session is not presented as protected. Seeing a guard does **not** imply network containment.

## 9. Info panel: card rail + status bar

A card rail and a one-row status bar replace the plain-text sidebar and Pi's footer.

**Rail (tmux sidebar).** A split on the right, 25 % of the width (36–48 columns), with seven or eight cards in
fixed order: GUARD, SCOPE, TÉCNICAS (techniques), SHELLS, HALLAZGOS (findings; only with a ledger), KB, SESIÓN (session), CAMBIOS (changes).
It hides itself under 140 columns and returns when the window grows; `GEKKO_SIDEBAR=0` turns it off. `tools/pi-hitl.sh` is the
only launcher: outside tmux it relaunches itself inside a new session and, if the rail does not open,
says why. `/gekko-sidebar` hides it if open and opens it if hidden (hidden by hand it does not reappear on resize). Folding resets on every launch.

| Input | Effect |
|---|---|
| click on a header | fold/unfold that card (focus does not leave Pi's pane) |
| `j`/`k` or arrows | move the cursor (with the rail focused) |
| `enter` / `space` | fold/unfold the card under the cursor |
| `a` / `z` | unfold / fold all |
| `1`–`8` | fold/unfold the card with that number |

**Status bar.** Replaces Pi's footer with one row: branch, mode, model, `ctx NN%/window`,
`(auto)` if automatic compaction is active, and turn. Without the rail (narrow terminal, outside
tmux, `GEKKO_SIDEBAR=0`) it adds guard, scope, shells and a block marker: the guard's state never
disappears at 80 columns. The folder that the original footer showed is lost.

**FINDINGS.** The card exists only when the workspace has a ledger (`GEKKO_FINDINGS`, see
`tools/pi-hitl.env.example`). It shows only counts per status: never the path or the fields
of a row. With the report module available it adds a `visor` row with its URL (§4c).

**Startup file.** `.gekko-state/pi-hitl.env` is read as data: `KEY="value"` lines, `GEKKO_*` names only, no expansion, no commands. An invalid line stops the launch and names the file and line.

**Language.** The interface is English by default. `F3` -> `Idioma / Language` switches the TUI
between English and Spanish instantly and saves the choice in `~/.config/gekko/appearance.json`.
Reports starts in that language and has its own selector in the settings (the gear), which wins in
that browser. It does not change what the model reads (nor the block reasons), the ledger data,
the language of the deliverable report, the launcher's terminal or the Telegram messages. Command
descriptions change with `/reload`. When you write new interface text use
`t("Text {n}", { n })` in `toolbox/` or `T("Text {n}", n=...)` in Reports (the Spanish source string
is the catalog key) and add its English in an `en-*.json` catalog under `toolbox/panel/` or
`findings_web_pkg/static/`; `python3 tools/i18n-check.py` flags what is missing.

**Theme and colour.** Follows Pi's active theme; without valid roles it uses its own light/dark palette.
With `NO_COLOR` it emits no colour and each state is distinguished by glyph or word.

**Trust limits.** The rail is a read-only mirror of the launch's state file
(`.gekko-state/panel.<workspace>.<pid>.json`): no click or key changes mode, scope, policy or execution place.
That file can be written by any process of the operator (including the model), so the sidebar treats it as hostile data and **the
authority surface is the bar inside Pi**, not the rail. If the published state is older than 10 s the rail
shows `guard ?`: it detects a dead guard, not an impersonated one. Without a TUI (`-p`, json, rpc) the guard
neither writes that file nor mounts a bar; an rpc client receives the status row as a widget.

**Requirements and tests.** `setup.sh` requires tmux ≥ 3.2 and node ≥ 22.19 (`GEKKO_SETUP_CHECK_ONLY=1`
only verifies). The node packaged by Debian/Kali is compiled **without TypeScript support**
(`ERR_NO_TYPESCRIPT` even if the version suffices) and the rail imports `gekko-panel.ts` directly: you need
the official node (`nvm install 22` or nodejs.org) first in `PATH`. `setup.sh` detects it and offers to install it with nvm for
your user. Open a new terminal and check `node --version` and `pi --version` where you
will launch Pi. If tmux kept the old `PATH`, start a separate server with
`tmux -L gekko-pi112 new` from the updated shell. The mouse bindings the rail installs are restored on exit
(`tools/gekko-sidebar.sh --restore`).

```bash
GEKKO_GUARD_SELFTEST=1 node --experimental-strip-types toolbox/gekko-guard.ts   # Pi 1.12.0 on PATH, no model
bash tools/tui-test.sh            # panel and workspace creation in a real Pi inside tmux, with a simulated loopback provider
bash tools/tui-test.sh --live     # + smoke against the Provider (GEKKO_LLM_URL/KEY, GEKKO_LIVE_MODEL)
```

Panel design changes: `tui-design` skill (`.claude/skills/tui-design/`) — critique on a
capture and cell-grid design before touching code.

## 10. Shell mirror

Each shell the agent opens with `session_new` shows up by itself as a tmux window next to Pi, without taking your focus,
and it is writable. Only inside tmux and with a TUI.

- **Toolbox mode:** a toolbox shell's window runs the tmux client **inside** the container
  (`docker exec -it`): what you type there executes inside. If the container stops, the window closes by itself.
- **Switching windows:** `Shift+→` / `Shift+←` (fallback `F3` / `F2`), no prefix, **only in Pi's tmux session**: in
  any other session the key reaches the application intact. The launcher installs them at start and restores your previous
  bindings on exit. `Shift+arrow` only arrives if your terminal sends it distinguishably (tested in kitty).
- **Switching it off:** the check in `/gekko-policy` (Alt+P), in the "vista" (view) block, separate from the pre-authorizations. It starts
  ticked, lives in memory and only affects new shells; windows already open are not closed.
- **Scroll:** each shell is born with `mouse on`: the wheel scrolls. Selecting text needs `Shift` + drag.
  If you are reading in scroll mode when the model does `session_send`, your scroll is cancelled and the text is sent.
- **`Ctrl+D`:** at the prompt it no longer closes the shell (`IGNOREEOF=10`; bash only, it does not protect a program running inside nor a
  typed `exit`). The normal way out of the mirror is switching windows.
- **Do not type secrets:** what you type in the mirror does not go through `session_send` or the ledger, the model reads it with
  `session_read` and it lands in the transcript.
- **Lifecycle:** mirror windows close when Pi's session changes and when Pi exits; the shells stay alive in tmux
  (reattach by hand with `tmux attach`). A Pi that died silently is swept by the launcher on exit.

