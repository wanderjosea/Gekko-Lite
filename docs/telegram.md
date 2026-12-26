# Optional Telegram alerts in Gekko-Lite

Alerts are **off by default**. One local daemon serves the current user's
workspaces. The bot, linked chat and PIN are shared. Each workspace has its
own on/off switch in the Pi TUI.

**Privacy.** Telegram is an external service. Setup contacts Telegram to
validate and link the bot and send a test message. After you enable a workspace,
approval notices can reveal a workspace label, event type, time and policy
technique. Stick to automatic labels, leave extra detail off and keep alerts
disabled whenever that metadata is sensitive. Avoid private identifiers in
custom labels. Never paste a token or PIN into chat, command arguments or logs.

## Set up the account

Create a bot with [@BotFather](https://t.me/BotFather) using `/newbot`.
From an interactive terminal at the repository root, run

```bash
node toolbox/gekko-notify.ts setup
```

1. Enter the bot token at the hidden prompt.
2. Open the one-time link from your own Telegram account within ten minutes
   and press **Start**.
3. Set a PIN of at least six digits and repeat it on the local machine.
4. Check that the test message arrives.

Ctrl+C or Ctrl+D cancels the current step. Rerun setup to resume.
`node toolbox/gekko-notify.ts status --json` reports the first missing step
in `nextStep`. A value of `null` means the token, link and PIN are configured.
The workspace switch and daemon health are separate checks.

## Enable or disable one workspace

Open `/gekko-telegram` or press **Alt+T** in its native TUI. Check the name
and choose **Activar** to enable delivery. Gekko starts the daemon if needed
and checks it on subsequent launches. **Desactivar** stops queued and future
alerts for this workspace. The shared daemon stays available to other
workspaces. An already announced dialog can still get a resolution notice.
Close the view with Esc or `q`.

| GUARD indicator | Meaning and action |
|---|---|
| `sin configurar` | Run setup to complete the account. |
| `desactivado` | Delivery is off for this workspace. |
| `activo` | Delivery is enabled and the daemon answers. |
| `caído` | Check the runtime directory and reopen the TUI or reactivate from the menu. |

## Decisions and recovery

Only eligible policy dialogs in a native TUI using toolbox mode offer remote
decisions in the linked private chat. Review the prompt in the TUI if the
notice leaves anything unclear. A one-call approval and a time-limited policy
grant differ in scope. Both require the PIN on the bot's keypad. The first
valid response wins. The guard checks the pending dialog, technique and
execution mode again. When a result is uncertain, check the TUI before acting.

Three wrong PINs lock remote approval across restarts. Review the incident
locally. To revoke remote approval, run `node toolbox/gekko-notify.ts revoke --json`.
The corresponding local recovery operation is `node toolbox/gekko-notify.ts reactivate --json`.
The linked chat also supports `/estado`, `/revocar` and `/silenciar <label> <N>m|h`.

If the local approval channel is unavailable, decisions stay in the TUI.
Check the local audit log for `servidor_aprobacion_no_disponible`. A missing
`XDG_RUNTIME_DIR`, an overlong socket path or an unsafe parent directory
can prevent startup. Verify the session and directory ownership before retrying.
Finish any running setup wizard before retrying a busy configuration store.

## Local state and diagnostics

| Item | Location |
|---|---|
| Private settings and state, including the salted PIN hash | `$XDG_CONFIG_HOME/gekko/` or `~/.config/gekko/` |
| Daemon socket | `$XDG_RUNTIME_DIR/gekko/notify.sock` |
| Per-launch channel and authentication file | `$XDG_RUNTIME_DIR/gekko/approval/<hash>.sock` and `<GEKKO_PANEL_STATE>.chat.d/approval.auth` |
| Workspace switch | `<GEKKO_WS_ROOT>/.gekko-state/telegram/<ws>` |

For scripting, use `node toolbox/gekko-notify.ts <operation> --json`.
`configure` and `set-pin` accept secrets only via JSON on standard input.
Other operations include `link-start`, `link-status`, `test` and `daemon`.
Only approval dialogs and resolutions are wired to the standard Lite TUI.
See [the Telegram requirements](../specs/guardrails/telegram.md) for test coverage.
