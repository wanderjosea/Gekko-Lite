# Local install and update

Pick the copy of Gekko-Lite you want to run. From its root, `./setup.sh --revision` shows
the revision and whether there are local changes. If the tree has no git metadata it says
the revision is undetermined. The revision does not verify where the copy came from.

## First install

From a Linux shell with Bash and Git, start with a fresh checkout. Skip the
clone if you already have a copy and run the remaining commands at its root.

```bash
git clone https://github.com/wanderjosea/Gekko-Lite.git
cd Gekko-Lite
git config core.hooksPath .githooks
./setup.sh --revision
./setup.sh --check-only
```

`--check-only` checks Node >= 22.19 with TypeScript support, tmux >= 3.2, npm, Git and
Python 3, without installing anything or contacting a provider. If it fails, fix the
requirement it names and repeat it. It does not verify Pi or the optional components.
To create workspaces you also need `flock` (util-linux) and GNU `mv` (coreutils).
Container (toolbox) sessions need [Docker and ACL support](../toolbox/README.md). The
optional PDF export has its own wizard (`./setup.sh --pdf-help`).

### Configure Pi and test the first session

If your Node install uses a global npm prefix that needs administrator rights, choose a
user prefix before Pi is installed, and keep `$HOME/.local/bin` in the `PATH` of new
terminals. If your Node manager already provides a writable prefix, skip both commands.

```bash
export NPM_CONFIG_PREFIX="$HOME/.local"
export PATH="$HOME/.local/bin:$PATH"
```

Run `./setup.sh` as a normal user. If you have your own OpenAI-compatible server, have at hand
its URL ending in `/v1` (`GEKKO_LLM_URL`), its API key (`GEKKO_LLM_KEY`) and the model ID it
serves (`GEKKO_MODEL`); without one, press Enter at the endpoint prompt. If Pi 1.12.0 is missing, setup installs it with npm.
Credentials stay in the private `.gekko-state/env` (0600, ignored by Git); variables set in
your shell take precedence when Pi is launched. Pi and the report assistant use the
provider id `provider` with `GEKKO_PROVIDER_KEY`, which defaults to `GEKKO_LLM_KEY` on a
new profile; a saved provider key takes precedence over that fallback on updates.

With `curl` available, setup queries `/models` to check the key. Test the model with a
synthetic message in the generic session. To use a built-in Pi provider (OpenRouter,
Anthropic, OpenAI and others) instead of your own endpoint, connect it with Pi's `/login`
or its environment variable and pick the model from `/gekko-endpoint`
([details](pi-hitl.md#2-provider)).

Choose the components and review each confirmation. Without a terminal, or with
`--update --yes`, the optional steps are skipped.

| Option | What it prepares | What to check |
|---|---|---|
| **1** or Enter | Pi and the profile | `GEKKO_WORKSPACE=none ./tools/pi-hitl.sh --dangerously-skip-containment` opens the generic host session (type `host` to confirm). |
| **2** | Pi and the pinned extensions | The summary reports `pi-subagents` and `modealias` separately. |
| **3** | Pi and a local PostgreSQL | `./setup.sh --postgres-status` reports `ready`. |
| **4** | All three | Repeat the checks above and run `./setup.sh --compat-check` from another terminal; expect `compatible`. |

The installer does not create workspaces. Run `./tools/pi-hitl.sh`, choose **n**, enter a
name and a type, and open **Alt+W**. You can [prepare the ledger](#activate-a-workspace)
when you confirm the workspace, or later. Toolbox is the default execution mode for new
workspaces; the `os` mode (shells on the host, no egress filter) needs
`--dangerously-skip-containment` on the launcher command line.

To verify option **4** from a second terminal at the repo root, without activating the
Python environment:

```bash
./setup.sh --postgres-status
./setup.sh --compat-check
GEKKO_WORKSPACE=none ./tools/pi-hitl.sh --dangerously-skip-containment
```

Expect `ready` with the current schema version, `compatible` and the Pi panel with no
workspace. If you chose **1**, you can open the same panel even when PostgreSQL reports
`service_absent`.

## Extensions and recovery

The installer uses `PI_CODING_AGENT_DIR` or `~/.pi/agent`. It offers the pinned
extensions `pi-subagents` and `pi-modealias` (versions and dependency pins in
[`tools/setup-pi-lock.json`](../tools/setup-pi-lock.json)), checks the downloaded
contents before loading them, and verifies in offline Pi processes with a synthetic
catalog that `agents` loads and `modealias/sub-128k` is present. That test sends no
prompts and runs no agents.

A compatible installed version is reused. If a package differs or has extension filters,
you can decline the replacement and keep its entry. Verified downloads are kept in
`.gekko-extensions/` inside the profile. Other packages, other providers and the previous
version are preserved.

If a component reports **error**, review its cause and rerun `./setup.sh`. A **skipped**
component was not checked in that run. Start a new session to apply the profile. A profile
rollback keeps the downloads, the Python environment and the database. If Pi takes more
than 90 seconds to verify a package, setup keeps the previous entry; close idle sessions
and choose **2** again.

## External components

Herdr is an optional terminal multiplexer, installed separately from its official
distribution. Check `command -v herdr` and `herdr --version`, and confirm that the client
starts with a test profile. Its shortcuts and configuration are managed by Herdr itself.

## Update and recovery

1. Run `./setup.sh --update` on the chosen revision. It uses the model saved in
   `.gekko-state/env`; to pick another, set it in the shell, e.g.
   `GEKKO_MODEL=<model-id> ./setup.sh --update`. Existing workspaces, ledgers, keys and
   settings are kept.
2. Review which files will be created or modified, whether Pi will be installed globally
   and when to start a new session. Cancelling leaves Pi and the profile untouched.
   `./setup.sh --update --yes` skips this confirmation; credentials or a decision may
   still be asked for if the connection fails.
3. If the profile changes after the preview, review the edit and repeat the command. Pi
   may already have been installed when the conflict was detected. If the profile changed
   successfully, keep the operation ID. A run with no changes keeps the previous journal.

### Upgrade from an earlier Gekko-Lite

`./setup.sh --update` keeps your Pi profile, credentials, workspaces, ledgers, `models.json`,
the own provider `provider` and its models, and `settings.json`. After pulling the new revision,
two things work differently:

- **Host sessions need the flag and a typed confirmation.** The launcher no longer runs shells
  on the host silently. `GEKKO_WORKSPACE=none ./tools/pi-hitl.sh` and any workspace saved in
  `os` mode stop with a message ("sin contenedor") unless you add `--dangerously-skip-containment`
  to the command line and type `host` when asked. Nothing is lost: the workspace and its mode stay
  as they were. Toolbox workspaces need Docker and the toolbox image, as before.
- **`.gekko-state/pi-hitl.env` is data, not a script.** The launcher parses `KEY="value"` lines
  (the same format as `tools/pi-hitl.env.example`) and no longer runs the file with bash. A line
  that relied on shell features stops the launch and names the file and line: `$HOME` or
  `${VAR:-x}` expansion, `~`, a variable not named `GEKKO_*`, an unquoted value with spaces, or a
  command such as `set -a`. Rewrite those lines as plain quoted values.

The interface language is English unless you changed it: `F3` -> `Idioma / Language` in the TUI,
or the gear menu in Reports.

### Upgrade from Pi 1.10.0 to 1.12.0

Record the current revision and `type -a pi`. Keep a private backup of
`.gekko-state/env` and the Pi profile (`PI_CODING_AGENT_DIR` or `~/.pi/agent`).
To keep the old binary available, choose a separate npm prefix in a fresh shell
at the revision you want to install.

```bash
export NPM_CONFIG_PREFIX="$HOME/.local/share/gekko-lite/pi-1.12.0"
export PATH="$NPM_CONFIG_PREFIX/bin:$PATH"
./setup.sh --update
hash -r
type -a pi
pi --version
./setup.sh --compat-check
```

Review the path before confirming. Expect `1.12.0` and `compatible` after the
update. Keep the same `PATH` order in future shells. Start a new Pi session
because a running session keeps its version. `--check-only` checks prerequisites.
It does not verify Pi.

If another Pi still comes first after npm runs, setup stops before applying the
profile. Compare `type -a pi` with `npm prefix -g`, move the intended `bin`
directory ahead of the old one in `PATH` and repeat `./setup.sh --update`. The old
launcher does not need to be deleted.

To roll back, close the new session. If the profile changed, use the
[journal](#recovering-the-profile) from the same copy or restore the backup after
checking for later edits. Switch back to the previous revision and prefix, run
`hash -r`, then verify `pi --version` (1.10.0) and `./setup.sh --compat-check` before
restarting. The journal restores profile files. The shell selects Pi from `PATH`.

### Recovering the profile

- Show the ID and phase with `./setup.sh --profile-status`.
- Resume a pending step with `./setup.sh --resume-profile ID`. For `apply`, check that
  `pi --version` returns `1.12.0` first. Status and rollback work without Pi.
- Restore the previous profile with `./setup.sh --recover-profile ID` from the same copy.
  Recovery leaves external packages and findings untouched.

A stale ID or a later modification blocks the replacement. On `profile_conflict`, keep a
private copy of the external edit before reconciling it with the expected state. Avoid
editing the files during the operation. Only copies that share the lock exclude each other.

### Compatibility and reload

`./setup.sh --compat-check` compares the fingerprint of the code files and the declared
capabilities with this installation's marker; `./setup.sh --compat-check /path/to/copy`
evaluates another copy. Without the matrix, the check requires
`--evidence /path/to/result.json` with a synthetic test result that matches the candidate,
the installation and the generation exactly (format `gekko-compat-evidence-v1`).

In the report module, **Check for updates** reloads the code of the local copy. The
confirmation appears once the fingerprint of the answering process is verified. If
another tree holds the port, start-up does not attach to that process.

## Local PostgreSQL

Ledger writes need a local PostgreSQL database reachable over a Unix socket, with an
operational role that has no DDL rights and a separate administrator role that creates the
schema. The automated tests use PostgreSQL 17 and Psycopg 3.3 on a throwaway instance.

### Guided setup

On Debian 13 with PostgreSQL 17, or Ubuntu 24.04 with PostgreSQL 16, with Bash and
systemd, choose **3** or **4** in `./setup.sh`. The wizard offers to install what is
missing with APT and to prepare Psycopg in a user environment. Review the local cluster on
port 5432, the `gekko` database, the `gekko_findings` schema, the login-less owner
`gekko_owner` and the operational role named after your account. With `peer` local
authentication this path needs no stored password. The wizard does not edit `pg_hba.conf`.

If the root is already linked, its connection is used. For a database prepared by an
administrator with separate roles and **a new schema** on an unlinked root, export
`GEKKO_PG_SOCKET`, `GEKKO_PG_DB`, `GEKKO_PG_ROLE`, `GEKKO_PG_ADMIN_ROLE` and, if needed,
`GEKKO_PG_SCHEMA`, choose **3** and answer the password prompts in the terminal. A new
terminal may ask for the operational password again. Never store the administrator
password in the profile.

If creation is interrupted, repeat the same flow with the same target. On
`migration_pending` after a workspace cut or a schema update, follow the matching
procedure below. If a role or database already exists without a verifiable identity, check
the target with its administrator before continuing; do not delete markers or resources to
force another attempt.

The installer, the Reports launcher and coordination prefer `GEKKO_PYTHON` when it points
to an absolute executable, then `~/.local/share/gekko/venv/bin/python3`, then the system
Python 3. For the manual commands below, activate the chosen environment in your shell or
replace `python3` with its full path.

### Prepare the environment

The example uses Debian or Ubuntu with systemd, a local cluster on port 5432 and Bash. On
a server that is already prepared, skip the installation and role creation and confirm
the socket, database, roles and authentication method with its administrator.

```bash
sudo apt install postgresql postgresql-client python3-venv
sudo systemctl start postgresql
pg_lsclusters
sudo -u postgres psql -X -d postgres -c 'SHOW unix_socket_directories' -c 'SHOW hba_file'
```

Use an absolute socket directory of the running server. Prepare Python with the same
account that starts the report module, and activate this environment in new terminals too
before launching Gekko.

```bash
python3 -m venv "$HOME/.local/share/gekko/venv"
source "$HOME/.local/share/gekko/venv/bin/activate"
python3 -m pip install 'psycopg[binary]==3.3.2'
python3 -I -c 'import psycopg; print(psycopg.__version__)'
```

### Create a new database

Only for a new installation, open `sudo -u postgres psql -X -v ON_ERROR_STOP=1 -d postgres`.
If the names already exist, stop and check their use before continuing. Choose different
passwords at the two prompts.

```sql
SET password_encryption = 'scram-sha-256';
CREATE ROLE gekko_admin LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE gekko LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
\password gekko_admin
\password gekko
CREATE DATABASE gekko OWNER gekko_admin;
REVOKE ALL ON DATABASE gekko FROM PUBLIC;
GRANT CONNECT ON DATABASE gekko TO gekko;
\connect gekko
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
\quit
```

In the file named by `SHOW hba_file`, allow these socket connections. For the password
example, put this specific rule before the first local rule that matches these roles,
keeping the rest of the file.

```text
local   gekko   gekko_admin,gekko   scram-sha-256
```

Reload with `sudo -u postgres psql -X -d postgres -c 'SELECT pg_reload_conf()'`.
Provisioning uses the database owner; the everyday role only receives the schema's
operational rights when the schema is initialised.

### Connect and verify

From the repo root, adapt the variables to your installation. For an existing database
keep its names and authentication. With password-less local authentication, skip the two
password blocks.

```bash
export GEKKO_PG_SOCKET=/var/run/postgresql GEKKO_PG_DB=gekko
export GEKKO_PG_ROLE=gekko GEKKO_PG_ADMIN_ROLE=gekko_admin
read -rsp 'Operational password: ' GEKKO_PG_PASSWORD && echo
export GEKKO_PG_PASSWORD
read -rsp 'Provisioning password: ' GEKKO_PG_ADMIN_PASSWORD && echo
export GEKKO_PG_ADMIN_PASSWORD
python3 .claude/tools/findings.py migration init --root .
unset GEKKO_PG_ADMIN_PASSWORD GEKKO_PG_ADMIN_ROLE
./setup.sh --postgres-status
```

If this root is already initialised you only need the operational connection; verify it
with `./setup.sh --postgres-status`. With password authentication, load
`GEKKO_PG_PASSWORD` without echo in a new terminal and start Reports in the foreground with
`python3 .claude/tools/findings_web.py serve --root . --port 4355` before opening Pi. The
automatic Reports start receives that password if the session has it and drops the
administrator one. With the guided `peer` path you can skip this. Avoid saving passwords
in the shell history.

If the first Pi start takes more than a minute and you see `session_expired`, run
`/gekko-coord replace-session` in the TUI. It opens a new coordination identity and keeps
the record.

Expect `ready` and the schema version. On `service_absent` check the service and socket;
on `driver_missing` the Python environment; on `unavailable` the connection and
authentication; on `permission` the role's rights. On `schema_incompatible`, check the
Gekko version before continuing. For `migration_pending` read the cause in `pending`
first: `installation` means the general install or update must finish, `workspace` means
that workspace can be reviewed, and `cut` means an interrupted cut-over must be recovered.
The basic `--check-only` never queries the database.

### Activate a workspace

Check the installation with `./setup.sh --postgres-status` and a workspace with
`./setup.sh --postgres-status --workspace NAME`, both from the prepared data root. A
`ready` installation can still have pending workspaces; activation is explicit and per
workspace.

| Situation | Action |
|---|---|
| First **Alt+W** summary, installation ready, no ledger yet | **Confirm and prepare PostgreSQL** saves the workspace and prepares the empty ledger. **Confirm and leave PostgreSQL for later** saves only the workspace. **Cancel** keeps the pending state. |
| Existing workspace, interrupted creation or a JSONL file, even an empty one | In **Alt+W**, PostgreSQL section, review the source and record count, then choose **Activate PostgreSQL** or **Later**. |
| From [Reports](http://127.0.0.1:4355/) | On the workspace row choose **Migrate now**. Review name, source and count. **Cancel** returns without writing; **Confirm migration** verifies the ledger and returns to the index. |

The original file stays as a private copy with the same permissions. If the source
changed, review it again. If a response was lost, check the status and reload the index. A
count of **—** means no valid read is available; **0** is a valid read with no findings in
that category. If PostgreSQL fails after creation, the workspace keeps its configuration.
After the initial setup, reopen the workspace to load coordination; if the session was
already degraded, run `/gekko-coord replace-session` and then `/gekko-coord status` and
check `estado=active`.

#### Manual review and cut-over recovery

Use these commands when the file needs a provenance review or a cut-over was interrupted.
If the file was already moved, resume with the token of the reviewed source. In an
installation with a virtual environment, use its Python interpreter.

- `python3 .claude/tools/findings.py migration check --root . --workspace NAME` checks a
  local JSONL and prints its source token, without changing its content.
- `python3 .claude/tools/findings.py migration activate --root . --workspace NAME --source TOKEN`
  starts or resumes the explicit cut-over for the checked source. The previous path is
  locked and the original file stays as a private backup. A reader that only understands
  JSONL becomes incompatible after the cut-over.

If the JSONL carries `schema_version`, the operator must review its provenance: `check`
and `activate` accept `--provenance` with a local 0600 manifest. Its `source` field holds
the `file:` token followed by the SHA-256 of the original bytes; `lines` identifies each
declaration by line number with its `generation` (`v1` or `legacy-extension`) and the
`evidence_sha256` of the independent evidence reviewed. The tool binds the decision to the
bytes; checking which producer created a row is the operator's job.

Additions, edits, status changes and attachment mutations require a workspace active on
PostgreSQL. `migration check` returns `new` only if the ledger is absent; an empty file has
its own `file:...` token. After the cut-over, reads and writes use PostgreSQL and the copy
keeps the pre-migration state. For a new workspace, pass the token `new` to
`migration activate` before the first `add`.

## History, effects and restore

- `python3 .claude/tools/findings.py history --ledger PATH --id ID` shows the coverage and
  the sequence of changes recorded in PostgreSQL.
- `python3 .claude/tools/findings.py recover-effects --ledger PATH` resumes attachment
  changes already committed in PostgreSQL. If the files observed have a third fingerprint,
  the effect stays pending.
- `python3 .claude/tools/findings.py migration backup --root . --workspace NAME --destination NEW_PRIVATE_PATH`
  saves the revision, the history and local references in a private copy. Keep the backup
  with its manifest: it holds the local sealing key and the referenced data.
- `python3 .claude/tools/findings.py migration restore --root ISOLATED_ROOT --workspace NAME --archive BACKUP`
  restores into a different, already prepared database and a new workspace with an empty
  scope. If files are missing it keeps the incomplete state and lists the references;
  restore those components and repeat. The revision you name is the restore point; the
  source keeps its later revisions.
