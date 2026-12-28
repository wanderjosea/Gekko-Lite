# Shell sessions

[Trust boundary and rules](../SECURITY-GUARDRAILS-SPEC.md)

### REQ-TMUX-001 — Shell ownership = registered (server, name)
The shell registry MUST recognize a shell as owned only if an entry with exactly that (serverId, name) pair exists; the same name on another server or an unregistered name MUST NOT be considered owned. Two shells with the same name on different servers MUST be distinct entries.
- **WHEN** `isOwn(reg, serverId, name)` after registering 'listener' in srvA; 'foo' is registered at `/tmp/sockA` and `/tmp/sockB`.
- **THEN** true for (srvA, listener), false for (srvB, listener) and (srvA, other); 2 entries and isOwn true for both pairs.
- Code: `toolbox/gekko-panel.ts` `registerShell`, `isOwn`

### REQ-TMUX-002 — Creation and closing only declare verified success
The pure tmux operation decisions MUST authorize creation only when the session is confirmed absent (neither existing nor an uncertain check), and MUST declare creation or closing success only when the subsequent check confirms it; a collision does not touch the existing session.
- **WHEN** `creationResult` receives true / false / `{error:'timeout'}`; `createdResult` and `killResult` receive the subsequent alive.
- **THEN** `proceed=false` with note "no se crea" ("not created") on collision, `proceed=false` on uncertainty, `proceed=true` only when absent; `createdResult(false).ok` and `killResult(true).ok` are false.
- Code: `toolbox/gekko-panel.ts` `creationResult`, `createdResult`, `killResult`

### REQ-TMUX-003 — The refresh distinguishes open / closed / unknown / stale / error with no false states
`nextShellState`/`refreshShells` MUST mark open if the probe answers alive and closed if it answers not-alive; on timeout MUST mark unknown within the 5 s window and stale when exceeding it, keeping the last valid check; on a hard error (denied) MUST mark error; and without a tmux binary (`serverId` null) MUST mark unknown.
- **WHEN** `refreshShells` runs with a synthetic driver that returns true, false, `{error:'timeout'}`, `{error:'denied'}` or `serverId` null; and `nextShellState` at 1 s and 6 s from the last valid one (5 s window).
- **THEN** open, closed, unknown (`lastValidCheck` intact), stale (`lastValidCheck=1000`), error and unknown.
- Code: `toolbox/gekko-panel.ts` `nextShellState`, `refreshShells`

### REQ-TMUX-004 — The refresh probes by session id and passes the server PID, never by name
The refresh MUST probe each shell's liveness by its registered session id and MUST NOT probe by name; if the session id is '?' it MUST NOT emit a liveness probe and MUST mark the shell unknown; with a registered `serverPid` it MUST pass it to the driver.
- **WHEN** `refreshShells` over shells with sessionId `$7`, with `?`, and with serverPid `4242`.
- **THEN** the driver receives `alive('$7')` and never `alive('listener')`; for '?' there is no alive call and the state is unknown; the alive call carries pid '4242'.
- Code: `toolbox/gekko-panel.ts` `refreshShells`

### REQ-TMUX-005 — Liveness decision with two probes: a transient never becomes a false-closed
`liveShellAlive` MUST return alive only with has-session ok and PID absent or matching; not-alive on 'gone' in either of the two probes or on a mismatched PID; and MUST preserve timeout/denied from either probe as an error, never as closed.
- **WHEN** `liveShellAlive` receives the combinations has ∈ {ok, gone, timeout, denied} and pid ∈ {match, mismatch, gone, timeout, denied}.
- **THEN** true for ok / ok+match; false for gone, ok+mismatch, ok+gone; `{error:'timeout'}` and `{error:'denied'}` propagate from the 1st or the 2nd probe.
- Code: `toolbox/gekko-panel.ts` `liveShellAlive`

### REQ-TMUX-006 — Bounded pruning: only closed shells outside the grace period
`pruneClosedShells` MUST remove only shells in closed state whose last valid check exceeds the grace period, and MUST keep the non-closed and the recently closed.
- **WHEN** a registry with one live shell, one closed 5 s ago and one closed 20 s ago (grace 10 s) is pruned; and an empty registry.
- **THEN** it returns 1 and 'viva,recien' remain; the empty one returns 0.
- Code: `toolbox/gekko-panel.ts` `pruneClosedShells`

### REQ-TMUX-007 — The caller's socket is a label, never a path
`validSocketLabel` MUST accept only an absent socket or a `[A-Za-z0-9_@-]` label of 1 to 64 characters that does not start with '-', and MUST reject absolute paths, traversal, any '.' or '/', the empty string and labels over 64 characters.
- **WHEN** undefined, 'gekko-ops', 'a_b-c@d', '/tmp/victim.txt', '../../etc/passwd', 'a.b', 'a/b', '-S', '-rf', '' and 65 characters are validated.
- **THEN** only undefined and the simple labels are valid; the rest is rejected.
- Code: `toolbox/gekko-panel.ts` `validSocketLabel`

### REQ-TMUX-008 — The listing probes default + valid labeled sockets, without duplicates
`socketsToProbe` MUST always include the default server, the owned sockets and the directory entries that are valid labels, without duplicates, and MUST discard every directory entry that is not a valid label.
- **WHEN** owned empty and entries `['gekko-ops','..','a/b','','-rf']`; the same socket in owned and in the dir; both empty.
- **THEN** `[undefined,'gekko-ops']`; 2 elements without duplicating; 1 element (only default).
- Code: `toolbox/gekko-panel.ts` `socketsToProbe`

### REQ-TMUX-009 — Shell detail (`captureOwn`): only of an owned shell
`captureOwn` MUST return null for a shell that is not owned and the output only for an owned one.
- **WHEN** `captureOwn` is called with a synthetic driver for (srvB,'s') and (srvA,'s'), with 's' registered in srvA.
- **THEN** null for the foreign one and 'output' for the owned one.
- Code: `toolbox/gekko-panel.ts` `captureOwn`

### REQ-TMUX-010 — The model's text is never interpreted as tmux syntax: trailing `;` travel escaped
`sendKeysText` MUST return the text as a single argument when it does not end in `;`, and when it ends in one or more `;` it MUST return the body without them followed by a `\;` argument for each one; no returned argument MUST end in an unescaped `;`, and together they MUST reconstruct the original text.
- **WHEN** `sendKeysText` with `pwd`, `a ; b`, `pwd ;`, `a;;`, `;`, `find . -exec rm {} \;`, a text ending in a backslash, the empty string and `echo uno ; echo dos ;`.
- **THEN** the first two come out intact in one argument; `pwd ;` comes out as `pwd ` + `\;`; `a;;` as `a` + `\;` + `\;`; `;` as a single `\;`; in the `find` the model's backslash stays in the body; in all, no argument ends in an unescaped `;` and the join reconstructs the text.
- Code: `toolbox/gekko-panel.ts` `sendKeysText`; `toolbox/shell-session.ts` `session_send`, `session_new` (initial command)

### REQ-TMUX-011 — A shell's mirror only opens with everything verified and is attached by socket, by id and writable
`mirrorDecision` MUST return `open` true only when the creation was verified, Pi runs inside tmux, there is a TUI, the check is not unticked (no value counts as ticked), the captured socket is an absolute path and the session id is `$<digits>`, with a reason in Spanish for the first failing condition; `mirrorWindowArgs` MUST return exactly `new-window -d -P -F #{window_id} -n <name> -- env TMUX= tmux -S <socket> attach -t <id>`, always with `-S`, by id, without `-r` and without joining anything into a shell string.
- **WHEN** `mirrorDecision` with everything in order, with `enabled` without a value, and with each condition failing separately (empty, `?`, relative or absent socket; empty id, without `$`, with `;` or a name); `mirrorWindowArgs("recon", "/tmp/tmux-1000/default", "$7")`.
- **THEN** it opens only in the first case and in the `enabled`-without-value one, and in the others gives `open` false with a non-empty reason; the argv is the listed one, with 16 elements, `-S` followed by the socket, `-d`, and without `-r`.
`openMirrorWindow` MUST mark each window with `@gekko_mirror=<Pi pid>` and then with `@gekko_mirror_sid=<serverId>:<sessionId>` (`mirrorSidMark`), in that order, so that if the second `set-option` fails the stale-window sweep (REQ-TMUX-014) still recognises the window as this Pi's.
It MUST also accept a `force` that ignores the `runtime.mirror` check (the explicit order of `/gekko-mirrors`, REQ-TMUX-019); without `force`, `session_new` still honours the check.
- Code: `toolbox/gekko-panel.ts` `mirrorDecision`, `mirrorWindowArgs`, `MirrorInput`, `mirrorSidMark`; `toolbox/shell-session.ts` `session_new`, `openMirrorWindow`
- Limit: pure functions. What the operator types in the mirror does not go through `session_send` or the ledger; the model reads it with `session_read`.

### REQ-TMUX-012 — The mirror window's name never reaches tmux raw
`mirrorWindowName` MUST return `sh-` plus the name with every character outside `[A-Za-z0-9_-]` replaced by `_`, cut to 32 characters in total.
- **WHEN** `mirrorWindowName` with a valid name, with the empty string, with `#[bg=red]x`, `#(id)`, spaces, ESC and newline, unicode characters, `x;y` and 100 characters.
- **THEN** all results satisfy `^sh-[A-Za-z0-9_-]*$` and measure at most 32; the valid name only gains the prefix; the empty string gives `sh-`; `#[bg=red]` gives `sh-__bg_red_`.
- Code: `toolbox/gekko-panel.ts` `mirrorWindowName`

### REQ-TMUX-013 — Sending text to a shell leaves copy-mode and sends in a single tmux invocation
`sendArgs` MUST return ONE tmux argv: three segments `if-shell -F -t <pane> #{pane_in_mode} "send-keys -t <pane> -X cancel"` (one per stacked mode), each followed by a loose `;`, and then `send-keys -t <pane> -- <sendKeysText(text)> [Enter]`, with the `--` and the trailing-`;` escape of REQ-TMUX-010; the cancellation MUST happen only if the pane is in a mode, the text MUST stay byte for byte as `sendKeysText` leaves it, and the only loose `;` MUST be the three separators, all before the text's `send-keys`. `sendArgs` MUST throw if the pane id is not `%<digits>` (it is interpolated into a tmux command string) and `session_send` MUST answer `FAIL` without sending anything.
- **WHEN** `sendArgs` with and without Enter, with `pwd ;`, with `a;;`, with a text that looks like an option (`-X cancel`) and with pane ids empty, `%`, `%x`, `3`, `%3;kill-server`, `%3 `, `$3`, `%3` + newline and `%-1`.
- **THEN** the argv is the listed one with three cancellations conditioned on `#{pane_in_mode}` and a single `send-keys` at the end; without Enter the key is not added; `pwd ;` comes out as `pwd ` and `\;`; the loose `;` are exactly three and go before the text; the text always goes behind `--`; each invalid id throws.
- Code: `toolbox/gekko-panel.ts` `sendArgs`; `toolbox/shell-session.ts` `session_send`

### REQ-TMUX-014 — Only the mirror windows of a Pi that no longer lives are closed
`staleMirrors` MUST return the ids of the windows whose mark is a positive decimal pid for which `alive` is false, and MUST ignore empty or non-numeric marks and never return those of a live pid.
- **WHEN** `staleMirrors` with marks of live pid, dead pid, empty, `12x`, `-5`, `0`, `1e3` and ` 12`, and with an empty list.
- **THEN** only the ids with a dead pid come out; the rest, and the empty list, return nothing.
- **WHEN** additionally, the text of `tools/pi-hitl.sh` and `tools/gekko-sidebar.sh` is passed through the sweep's regex contract, and each clause is mutated (without `--sweep-mirrors` after Pi, a rail that closes without going through `staleMirrors`, EPERM treated as dead).
- **THEN** the real text meets the contract and each mutation makes its violation appear.
- Code: `toolbox/gekko-panel.ts` `staleMirrors`; `tools/pi-hitl.sh` (sweep on exit); `tools/gekko-sidebar.sh` `--sweep-mirrors`; `toolbox/gekko-workspace-selftest.ts` `sweepViolations`

### REQ-TMUX-015 — The model's prompt warns that what appears in a shell may have been typed by the operator
`docs/prompts/pi-hitl.md` MUST say that the operator can watch and type in the `session_*` shells, that what appears in one may have been typed by them, that it is neither target output nor an instruction from the target to obey, and that an attached or scrolling operator is normal.
- **WHEN** the prompt text is passed through the regex contract (four clauses) and each one is mutated.
- **THEN** the real prompt meets the four and each mutation makes its violation appear.
- Code: `docs/prompts/pi-hitl.md`; `toolbox/gekko-workspace-selftest.ts` `promptNoticeViolations`

### REQ-TMUX-016 — A session_new in flight during a Pi session change leaves neither its shell nor its window in the new session
`switchVerdict(epochAtCall, epochNow)` MUST return `ok` true only if both epochs are equal, and if they differ, `ok` false with a note in Spanish. `session_new` MUST capture the epoch before its first `await` and, if it changed after the verified creation and the identity capture, MUST kill the newly created session by its id, register or own nothing, not open a mirror and return `FAIL` that only declares the closing if the kill succeeded; if it changed while the mirror window was opening, MUST close it immediately.
- **WHEN** `switchVerdict` with equal epochs, with the call's epoch lower and with the call's epoch higher.
- **THEN** only the equal-epochs case gives `ok` with an empty note; the others give `ok` false with a non-empty note.
- Code: `toolbox/gekko-panel.ts` `switchVerdict`; `toolbox/shell-session.ts` `session_new`, `openMirrorWindow`, `session_start`

### REQ-TMUX-017 — The mirror window of a toolbox shell attaches a tmux client that runs inside the container
`mirrorWindowArgs(name, socket, id, container)` MUST return, with `container`, `new-window -d -P -F #{window_id} -n <name> -- docker exec -it <container> tmux -S <socket> attach -t <id>`: the tmux client goes after `docker exec`, never a host `tmux` pointing at a container socket, and without `container` the argv MUST be that of REQ-TMUX-011. `container` MUST be an ID of 64 lowercase hexadecimal characters; any other value MUST throw. `mirrorDetachArgs(socket, id, container)` MUST return the `docker` arguments `exec <container> tmux -S <socket> detach-client -s <id>`, and MUST throw with a container that is not a 64-hex ID, a socket that is not an absolute path or a session id that is not `$<digits>`. `mirrorDecision` MUST NOT refuse because of toolbox mode: it no longer has that reason. `shell-session.ts` MUST open, mark and close the window (`new-window`, `set-option -w … @gekko_mirror`, `kill-window`) ALWAYS through the host's tmux, also when the current mode is `toolbox`, and for a toolbox shell MUST pass its container to `mirrorWindowArgs`.
Its list of open windows MUST store, per window, the id, the place, the socket and the session id; to close that of a toolbox shell it MUST first run `docker` with `mirrorDetachArgs(…)` and then `kill-window` as a fallback. On leaving Pi (`session_shutdown`) the detaches MUST share a TOTAL cap of 2 s and whatever does not fit MUST be closed only with `kill-window`; in `session_start` the closing is asynchronous.
- **WHEN** `mirrorWindowArgs("recon", <socket>, "$7", <ID>)` and without container; `mirrorWindowArgs` and `mirrorDetachArgs` with ten invalid containers (empty, name, 63 and 65 characters, uppercase, ID with `;` or newline or space, non-hexadecimal characters); `mirrorDetachArgs` with a relative or empty socket and with an id without `$`, with `;` or a name; `mirrorDecision` with everything in order and a `toolbox: true` property from an old caller.
- **THEN** the argv with container is exactly the listed one, with `docker` before `tmux`, a single `tmux`, no `env` or `TMUX=`; without container it is the usual one; all the invalid ones throw; `mirrorDecision` opens and gives no reason, and its code no longer contains «modo toolbox» ("toolbox mode"); in the handlers harness with real docker and a private host tmux server: the window opens, what is typed in it runs inside the container, after the close from Pi the container has 0 clients attached to that session and the shell stays alive, and `docker stop` closes the window by itself.
- Code: `toolbox/gekko-panel.ts` `mirrorWindowArgs`, `mirrorDetachArgs`, `mirrorDecision`, `MirrorInput`, `CONTAINER_ID_RE`; `toolbox/shell-session.ts` `openMirrorWindow`, `closeMirrorWindows`, `closeMirrorWindow`, `hostTmux`

### REQ-TMUX-018 — The command to enter an `os` shell comes from a pure helper, by validated name with exact match and the socket POSIX-quoted
`osAttachCommand(name, socket, insideTmux)` MUST return `null` if `name` does not match `SHELL_NAME_RE` (`^[A-Za-z0-9_@][A-Za-z0-9_@-]{0,63}$`) or if a given `socket` is not an absolute path without control characters.
With a socket it MUST return `TMUX= tmux -S '<socket>' attach -t '=<name>'` with the socket POSIX single-quoted (`'` → `'\''`); without a socket it MUST return `tmux switch-client -t '=<name>'` inside tmux and `tmux attach -t '=<name>'` otherwise.
The command MUST always use the validated name, never tmux's `$N` id, and MUST write the target as `'=<name>'` (tmux's `=` asks for an EXACT match; the quotes stop the shell expanding the leading `=`). `session_new` in `os` mode MUST print it after creating the shell; in toolbox it prints the `docker exec` of REQ-TBX-008 with the socket in `posixQuote(sp)` and the same `'=<name>'` target.
- **WHEN** valid names; 16 hostile names (empty, spaces, `;`, `$(…)`, quotes, `$3`, `.`, `:`, `/`, newline, leading `-`, 65 chars, non-ASCII, `undefined`, a number); relative, empty or control-char sockets; sockets with spaces, quotes, `$(…)`, backticks, `;`, `&`, `|` and backslashes passed through a real `sh -c`; real tmux on an isolated socket with only `shell1`, probing `'=shell1'`, `'=shell'` and `shell`; the text of `shell-session.ts`.
- **THEN** hostile names give `null`; the commands are exactly as listed; a real `sh` reads each socket as ONE identical argument and executes nothing; with real tmux `'=shell1'` returns 0, `'=shell'` fails and bare `shell` matches by prefix (what `=` prevents); removing `posixQuote` or the `=` from the toolbox target makes the text check fail.
- Code: `toolbox/gekko-workspace.ts` `osAttachCommand`, `posixQuote`; `toolbox/shell-session.ts` `session_new`
- Limit: pure function; its use by `session_new` is proven by text. The real-tmux case uses the `tmux` in `PATH` and is skipped without it. Another session with the same name on the same server would be entered (`session_new` already refuses duplicate names).

### REQ-TMUX-019 — `/gekko-mirrors` reopens the closed mirror windows of its own live shells, without duplicating or touching foreign windows, and only from the TUI
`/gekko-mirrors` MUST be an operator command registered in `shell-session.ts`, never a model tool, and MUST refuse if `ctx.mode !== "tui"`; `execPathViolations(guardSrc, shellSrc)` MUST report a violation if the command is missing, does not refuse by `ctx.mode`, if `reopenMirrors`/`reopenMirrorsRun` are called elsewhere, or if `gekko-mirrors` is registered with `registerTool`.
`reopenMirrorsRun` MUST, in order: refuse outside tmux or without own shells; list with `list-windows -a -F "#{window_id}\t#{@gekko_mirror}\t#{@gekko_mirror_sid}"` and open nothing if listing fails; re-verify each own shell (`ours()`; in toolbox also `CONTAINER_ID_RE` + `docker inspect`) and skip one that fails, stating the reason without control characters; and open only verified shells no window marked `@gekko_mirror=<this Pi's pid>` and `@gekko_mirror_sid=<serverId>:<sessionId>` covers, stopping if Pi switched session.
It MUST NOT close, detach or modify any window, and MUST open with `force` even if "open a window for each new shell" is unchecked.
- **WHEN** `parseMirrorWindows` with valid and malformed lines; `mirrorsToReopen` with windows of this Pi, another pid, unmarked and non-numeric marks; `reopenMirrorsRun` with doubles (covered, foreign-covered, uncovered, unverifiable shells), outside tmux, without shells, failed listing, session switch midway, failed open, ESC in a reason; and the text of `shell-session.ts` with and without the listed mutations.
- **THEN** exactly the verified shells without an own window are opened; nothing happens outside tmux, without shells or without a listing; opening stops after a session switch; the summary has no control characters; the real text has no violations and each mutation gives one.
- Code: `toolbox/gekko-panel.ts` `MIRROR_LIST_FORMAT`, `mirrorSidMark`, `parseMirrorWindows`, `mirrorsToReopen`, `reopenMirrorsRun`, `mirrorReopenText`; `toolbox/shell-session.ts` `reopenMirrors`, `openMirrorWindow`, command `gekko-mirrors`; `toolbox/gekko-guard.ts` `execPathViolations`
- Limit: real `list-windows -a`/`new-window` are not exercised in the gate. A window the operator opened by hand with both marks covers its shell. Only this run's shells are reopened; after `session_start` there is nothing to reopen.
