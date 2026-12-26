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
```

1. Run `./setup.sh --check-only`. It checks Node ≥ 22.19 with TypeScript support,
   tmux ≥ 3.2, npm, Git and Python 3, without installing anything or contacting a
   provider. Docker, ACL permissions and PDF are optional local features; the PDF
   install keeps its own flow in `./setup.sh --pdf-help`.
2. Run `./setup.sh` to configure Pi 1.12.0 and the profile. Have at hand the
   OpenAI-compatible endpoint URL (`GEKKO_LLM_URL`), the API key (`GEKKO_LLM_KEY`)
   and the model ID the endpoint serves (`GEKKO_MODEL`). Review the detected version and
   executable path. This flow may contact the configured provider and
   install the pinned Pi version. Credentials stay in the private `.gekko-state/env`
   (0600, gitignored). Pi and the report assistant use `GEKKO_PROVIDER_KEY`.
   On a new profile it defaults to `GEKKO_LLM_KEY`. A saved provider key
   takes precedence over that fallback on updates. If the Pi version differs,
   setup uses global npm and needs write access to its prefix.
3. Run `pi --version` and expect `1.12.0`. Start a generic session with
   `GEKKO_WORKSPACE=none ./tools/pi-hitl.sh`. Send a synthetic message to
   verify inference. Exit and run `./tools/pi-hitl.sh` interactively to create
   an empty test workspace. OS sessions use the host. Container sessions
   require [toolbox](../toolbox/README.md), Docker and `setfacl`.
4. To enable ledger writes, [prepare a local database](#local-postgresql) reachable over a
   Unix socket, with an operational role that has no DDL rights. Use a different role as
   the administrator that creates the schema. The automated tests use PostgreSQL 17 and
   Psycopg 3.3 on a throwaway instance. [Activate each workspace](#activate-a-workspace), including new ones.

## External components

`setup.sh` verifies the Pi version and the profile files. The operator manages extension
packages (pi-subagents, modealias) and the optional Herdr multiplexer separately; the
installer reports them as external components. Other keys in `settings.json`, including
its package list, are kept.

- For extensions, use the catalog and procedure approved for your profile. Record the
  origin and version of each component, check Pi's package inventory with the account and
  profile you will use, and open a fresh test session with synthetic data to verify that
  they load. If one fails to load, keep the previous package revision and restore it with
  the same package manager.
- Herdr is optional. Install a binary for your platform from its official distribution and
  check `command -v herdr` and `herdr --version` in your shell.

## Update and recovery

1. Run `./setup.sh --update` on the chosen revision. It uses the model saved in
   `.gekko-state/env`; to pick another, set it in the shell, e.g.
   `GEKKO_MODEL=<model-id> ./setup.sh --update`.
2. Review which files will be created or modified, whether Pi will be installed globally
   and when to start a new session. Cancelling leaves Pi and the profile untouched.
   `./setup.sh --update --yes` skips this confirmation; credentials or a decision may
   still be asked for if the connection fails.
3. If the profile changes after the preview, review the edit and repeat the command. Pi
   may already have been installed when the conflict was detected. If the profile changed
   successfully, keep the operation ID. A run with no changes keeps the previous journal.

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
directory ahead of the old one in `PATH` and repeat `./setup.sh --update`.

To roll back, close Pi. If the profile changed, use the [journal](#recovering-the-profile)
from the same copy or restore the backup after checking for later edits. Switch
back to the previous revision and prefix, run `hash -r`, then verify
`pi --version` (1.10.0) and `./setup.sh --compat-check` before restarting.
The journal restores profile files. The shell selects Pi from `PATH`.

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

In the report module, **Buscar actualizaciones** reloads the code of the local copy. The
confirmation appears once the fingerprint of the answering process is verified. If
another tree holds the port, start-up does not attach to that process.

## Local PostgreSQL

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

If this root is already initialised you only need the operational environment and
`./setup.sh --postgres-status`. In a new terminal, load the operational password again if
the installation needs it, and avoid saving passwords in the shell history. Restart the
report module from that terminal so it inherits the configuration.

Expect `ready` and the schema version. On `service_absent` check the service and socket;
on `driver_missing` the Python environment; on `unavailable` the connection and
authentication; on `permission` the role's rights. On `schema_incompatible`, check the
Gekko version before continuing; `migration_pending` needs the cut-over reviewed. The
basic `--check-only` never queries the database.

### Activate a workspace

Check a specific workspace with `./setup.sh --postgres-status --workspace NAME`. The
database may be ready while the workspace is still pending; activation is explicit and per
workspace.

- `python3 .claude/tools/findings.py migration check --root . --workspace NAME` checks a
  local JSONL and prints its source token, without changing its content.
- `python3 .claude/tools/findings.py migration activate --root . --workspace NAME --source TOKEN`
  starts or resumes the explicit cut-over for the checked source. The previous path is
  locked and the original file stays as a private backup. A reader that only understands
  JSONL becomes incompatible after the cut-over.

If the JSONL carries `schema_version`, review its provenance: `check` and `activate`
accept `--provenance` with a local 0600 manifest binding the decision to the original
bytes. The old JSONL stays available for reading and import checks. Additions, edits,
status changes and attachment mutations require a workspace active on PostgreSQL. For a
new workspace, `migration check` returns the token `new`, which you pass to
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
  restore those components and repeat. The source keeps its later revisions.
