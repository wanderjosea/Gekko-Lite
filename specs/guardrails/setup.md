# Installation

[Trust boundary and rules](../SECURITY-GUARDRAILS-SPEC.md)

### REQ-CFG-001 — `setup.sh` leaves a single provider `provider` with the model `GEKKO_MODEL`, 256k context and 32k maxTokens
`setup.sh` MUST require the model id (`GEKKO_MODEL` exported, saved or typed): without it MUST exit with code 1 without writing Pi's config. With it MUST create the provider `provider` in `models.json` (key `${GEKKO_PROVIDER_KEY}`), write in `modealias.json` the alias `sub-128k` with destination `provider/<model>`, and write `GEKKO_PROVIDER="provider"` and `GEKKO_PROVIDER_KEY` in `.gekko-state/env` (the own key if it exists; if not, the same `GEKKO_LLM_KEY`). The chosen model MUST end up with `contextWindow` 262144 and `maxTokens` 32768 in `models.json` and in the alias. The alias MUST carry `enforceContextWindow: false`. `settings.json` MUST end up with `compaction.reserveTokens` 32768, without losing its other keys.
- **WHEN** the selftest copies `setup.sh`, `toolbox/models.json` and `toolbox/scope.txt.example` to a temporary repo, saves in its `.gekko-state/env` a URL, a key and —depending on the case— the model `m-test` and/or `GEKKO_PROVIDER_KEY`, and runs `/bin/bash setup.sh` with a temporary `HOME` and a `PATH` that only has fake scripts `node`, `npm`, `git`, `tmux` and `pi` and links to `python3`, `dirname`, `grep`, `head`, `sed`, `mkdir`, `cat` and `chmod`, with stdin that answers empty to the model prompt and `n` to the Herdr one.
- **THEN** with the model saved it exits with code 0, the alias is `provider/m-test`, `models.json` has the provider `provider` with `m-test` at 262144/32768, the alias carries 262144/32768 and `enforceContextWindow` at `false`, `settings.json` has `compaction.reserveTokens` 32768, and `.gekko-state/env` carries `GEKKO_PROVIDER="provider"` and the provider's key (the own one, or `GEKKO_LLM_KEY` if there is none); without a model it exits with code 1 and neither `models.json` nor `modealias.json` exist.
- Code: `setup.sh` (the `python3` invocation that writes `models.json`, `modealias.json` and `subagents.json`)

### REQ-CFG-002 — `setup.sh` leaves Pi's subagents one at a time, not nested and only in foreground
`setup.sh` MUST write to `subagents.json` `maxConcurrent: 1`, `maxConcurrentForeground: 1`, `maxSubagentDepth: 0` and `backgroundByDefault: false`, overriding the previous value of those four keys and keeping the file's other keys.
- **WHEN** the selftest runs `setup.sh` as in REQ-CFG-001, in one case without a previous `subagents.json` (with the model and the key saved) and in the other with one that carries `backgroundByDefault: true` and a foreign key `otro: 1`.
- **THEN** the two resulting files have the four keys with those values, and the second keeps `otro: 1`.
- Code: `setup.sh` (`python3` block, `subagents.update(...)`)

### REQ-CFG-003 — `setup.sh` reads and validates the endpoint before probing the Provider or saving the profile
In a terminal, `setup.sh` MUST let the operator correct a UTF-8 character with Backspace even when the terminal has `IUTF8` disabled.
`setup.sh` MUST remove every space, tab, CR and LF from `GEKKO_LLM_URL` before validating it.
The clean value MUST be printable UTF-8, start with `http://` or `https://` and end in `/v1`.
On an invalid URL it MUST exit 1 without echoing it in the error, without querying the Provider and without writing Pi's config.
The value stored in `.gekko-state/env` MUST be the clean one.
- **WHEN** the selftest runs `setup.sh` as in REQ-CFG-001 with a stored key and, as the stored URL, `https://127.0.0.1:9/v1` surrounded by space, tab and CR; `ftp://127.0.0.1:9/v1` with a trailing space; `http://127.0.0.1:9/api` with a trailing CR.
- **THEN** the first exits 0 and `.gekko-state/env` holds `GEKKO_LLM_URL="https://127.0.0.1:9/v1"`; the second exits 1, no `models.json` exists and the error names the required scheme without echoing the URL; the third exits 1 and no `models.json` exists.
- **WHEN** `tools/ws-test.sh` types `ñ` and Backspace before the port in a pseudo-terminal without `IUTF8`.
- **THEN** the profile is applied and the stored URL matches the expected one exactly, with no stray bytes.
- **WHEN** the prompt receives an isolated `0xc3` byte before the port.
- **THEN** the URL is rejected before probing the keys, with no traceback and no change to the profile.
- **WHEN** both `curl` attempts print `000` and fail, and the operator declines to save without a connection.
- **THEN** the connection failure is reported and the profile stays intact.
- Code: `setup.sh` (reading and validating `GEKKO_LLM_URL`); `tools/ws-test.sh`
- Limit: interior spaces are removed too. The pattern does not validate host or port (`http:///v1` passes). The probe uses a `curl` double, not a real Provider.

### REQ-CFG-004 — Local activation with a recoverable journal and current compatibility
The installer MUST show the selected Pi executable and require exactly `1.12.0` from `pi --version` with a successful exit. It MUST resolve the command again after npm and verify the version before applying the profile, including when resuming a pending application. Status and rollback MUST work without Pi.
- **WHEN** the first Pi on `PATH` returns a prerelease, extra bytes, an error or an unexpected version during setup, **THEN** the installer explains how to check the path and stops before applying the profile.
The installer MUST re-validate fingerprint, capabilities and generation when activating a local change, and MUST allow resuming or reverting the current journal after an interruption.
- **WHEN** a five-target profile is interrupted while applying or reverting, an earlier operation matches the current bytes again, or the compatibility generation changes.
- **THEN** the current operation can continue under its lock; a stale operation or pending compatibility blocks activation.
- **WHEN** `--update` is requested.
- **THEN** before confirming it shows which files it will create or modify, whether Pi changes and what needs a restart, without printing private values; cancelling keeps the profile and packages; a profile change between preview and apply stops it; a no-change repeat keeps the model and the journal; an edit after recording the intent is detected by re-comparing content, existence and mode right before replacing or deleting.
- **WHEN** the database is initialised before the first workspace, **THEN** the installer MUST publish a stable generation only after validating the schema and operational access. After an interruption it MUST resume only the initial intent of the same root, identity, version and connection. An ambiguous marker, another interruption or a pending schema upgrade blocks activating the profile.
- Code: `setup.sh`; cases in `tools/setup_profile_selftest.py` and `tools/setup_compat_selftest.py`, invoked by the panel selftest
- Limit: the exclusion covers cooperating copies; a writer outside the lock can still act between the last comparison and the filesystem operation. The profile does not revert package downloads or the database. The operator manages and verifies extensions separately.

### REQ-CFG-005 — Optional extension preparation
The installer MUST limit the offered packages to the approved sources and revisions, validate their integrity before loading them and keep the rest of the profile under the recoverable journal of REQ-CFG-004.
- **WHEN** a package is missing, tampered with or differs from the compatible version, **THEN** an explicit decision is required before downloading it or replacing the entry. Cancelling, the no-terminal mode and an update do not authorise package downloads or privilege changes.
- **WHEN** loading in Pi is checked, **THEN** a temporary profile without credentials is used, with offline RPC metadata queries only and independent signals for the origin of `agents` and for the alias registration. If a signal fails, that component is not announced as ready. The limits of REQ-CFG-002 and the isolation of the pending session stay in force.
- Code: `tools/setup_onboarding.py`; cases in `tools/setup_onboarding_selftest.py` and `tools/tui-onboarding-test.sh` with synthetic packages.
- Limit: the probe checks registration and configuration, without running tasks or inference.

### REQ-CFG-006 — Local PostgreSQL installation
The guided preparation MUST keep installation privileges separate from the operational account. Only the local target confirmed by the operator can be prepared.
- **WHEN** the driver or the service is missing, there are several clusters, the socket is invalid or a stage is cancelled, **THEN** the requirements are identified and changes without confirmation, redirections and adopting resources without a verified identity are blocked.
- **WHEN** the installer announces the database ready, **THEN** it checks the socket connection, the schema, the effective read and write permissions and the absence of administration or creation privileges. The launcher MUST keep the user's interpreter and drop the provisioning credentials before starting tmux, Pi or Reports.
- Code: `tools/setup_onboarding.py`; cases in `tools/setup_onboarding_selftest.py`, `tools/ws-test.sh` and `findings_pg_setup_acceptance.py`.
- Limit: package installation and the peer method are checked on disposable systems. The server's authentication is not modified.

### REQ-CFG-007 — `setup.sh --doctor` diagnoses the profile without writing or using the network
`setup.sh --doctor` MUST be read-only, disable telemetry and remote checks, and exit 1 on any blocking failure.
It MUST check binaries and versions of git, tmux, Node with TypeScript, Python, npm and Pi; guard integrity; ownership and type of `.gekko-state`; the environment through the same `parse-env`; the URL and key without printing secrets; and the required structure of `models.json`, `modealias.json` and `subagents.json`.
It MUST report without blocking permissions other than 0700/0600, hooks, Docker, setfacl, psycopg, the local PDF bundle and Herdr, without running Podman or using `-I` for the psycopg import.
- **WHEN** a healthy profile; a linked env or one with shell substitution; an old Node or one without TypeScript; a `baseUrl` with `$`; and a snapshot of the tree before and after.
- **THEN** the healthy one exits 0 with `[OK]` lines, each blocking failure exits 1 with `[FAIL]`, no secret appears and the tree keeps exactly its bytes and entries.
- Code: `setup.sh`; `tools/setup_profile.py` `doctor`
- Limit: checks local availability and shape, not the provider's connectivity nor the optional tools' behaviour.
