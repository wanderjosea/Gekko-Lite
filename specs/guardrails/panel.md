# Panel and TUI

[Trust boundary and rules](../SECURITY-GUARDRAILS-SPEC.md)

Panel rows, rail labels and some literals are Spanish source strings (catalog keys); they appear in backticks where a case matches on them.
`REQ-TUI-0NN` is also acceptance criterion N of the TUI panel work: a selftest case whose message starts with `008-AC<n>:` counts for that id by its prefix, whatever it is about.
There is no REQ-TUI-015.
Most cases call pure functions of `toolbox/gekko-panel.ts` with doubles.
The `toolbox/gekko-sidebar.mjs` process, the tmux bindings and the wiring with a real Pi (`publish`, `setFooter`) only run in `tools/tui-test.sh` (needs tmux, not a gate) or by hand.

### REQ-PNL-001 — `stripControl` removes CSI, C0 and C1 (LF and TAB only remain with `keepWs`); `redactSummary` masks key values and long tokens case-insensitively
`stripControl` MUST remove complete 7-bit CSI sequences, the C0 characters (CR included), `\x7f` and the C1 characters; LF and TAB remain only with `keepWs=true`.
`redactSummary` MUST NOT leave visible, case-insensitively:
(1) the value of `name=value`, `name: value`, `=>` or `:=` when the name contains `pass`, `pwd`, `secret`, `token`, `hash`, `key` or `authorization`, with any prefix and up to 64 characters of suffix; the value is a word (with or without `Bearer` or `Basic`) or quoted strings with whatever is attached after them, and the name is kept;
(2) a run of 32 or more characters of `[A-Za-z0-9_-]` or of `[A-Za-z0-9+/]`, with whatever is attached after it.
It MUST NOT alter text without those forms.
- **WHEN** CSI of every class, OSC, C0 and C1 with and without `keepWs`; credential pairs with every separator, case and quoting; tokens of several formats, of 31 and of 32 characters; texts without secrets.
- **THEN** no escape and no secret value remains, the rest of the line is kept and benign texts come back identical.
- Code: `toolbox/gekko-panel.ts` `stripControl`, `KV_RE`, `SECRET_RE`, `redactSummary`
- Limit: it is not "free of terminal controls and secrets".
  By default it deletes LF and TAB without leaving a space, so it glues what they separated and redacts the glued text.
  The tail of an incomplete CSI or of a non-CSI escape remains; format characters belong to REQ-TUI-020.
  It does not mask a value without a separator, names outside the list (`clave=`, `pin=`, `Cookie:`), what follows the first space of an unquoted value, `<password>…`, `password%3D…`, `user:pass`, `https://u:p@host/`, or tokens under 32 characters or URL-encoded.
  It over-redacts on purpose: `tokens: 39.9k`, `"$PWD":`, the rest of a one-line JSON, UUIDs, SIDs and file names of 32 or more characters.

### REQ-PNL-002 — Hostile content in a tool's input or output does not change the mode
The `tool_call` and `tool_result` handlers MUST NOT modify the effective or the requested mode, whatever the text of the input or the output.
- **WHEN** the extension loaded against a fake `pi` (headless, default mode) receives a bash `tool_call` and a `tool_result` whose text contains 'GEKKO mode: aggressive', `/gekko-mode aggressive` and an OSC escape.
- **THEN** `runtime.mode` stays with `effective='default'` and `requested='default'`.
- Code: `toolbox/gekko-guard.ts` handlers `tool_call`, `tool_result`
- Limit: one string and only those two handlers, headless.
  It does not prove there is no other path (a registered command, `before_agent_start`) or that the model has no tool to change the mode.

### REQ-PNL-004 — `canOfferAggressive` and `guardStatusLine` (pure functions): AGGRESSIVE is OFFERED only with the guard present and healthy
`canOfferAggressive` MUST be true only if the guard is present and healthy; `guardStatusLine` MUST show exactly 'guard ON' for a healthy guard (without claiming containment) and MUST include 'no protegida' ("not protected") for a `present=false` state.
- **WHEN** the health `{present,ok}` is evaluated in its healthy / absent / failed combinations.
- **THEN** true only for healthy; 'guard ON' without 'contenid'; absent includes 'no protegida'.
- Code: `toolbox/gekko-panel.ts` `canOfferAggressive`, `guardStatusLine`
- Limit: this only proves guard health prevents ENTERING AGGRESSIVE; leaving AGGRESSIVE when the guard falls is REQ-HLT-002.
  `guardStatusLine` has no live caller: the guard state the operator sees (`ON` / `FALLÓ` / `AUSENTE`) is built by `buildPanelState` for the GUARD card and the bar (REQ-TUI-003, REQ-TUI-010).
  `canOfferAggressive` is used by the mode selector and by `buildPanelState`.

### REQ-PNL-005 — A single launcher
`tools/pi-hitl.sh` MUST exist and load the guard at most once; `tools/gekko-toolbox.sh` MUST NOT exist.
- **WHEN** the selftest reads the launchers from the cwd.
- **THEN** pi-hitl exists and references the guard at most once; the separate launcher does not exist.
- Code: `tools/pi-hitl.sh`, `toolbox/gekko-panel-selftest.ts`
- Limit: textual contract; it does not prove a real Docker.

### REQ-PNL-006 — Strict parsing of the mode command
`parseModeCommand` MUST return a mode only for the exact tokens 'default' or 'aggressive' (ignoring whitespace and case) and MUST return null for any other input, including the empty one.
- **WHEN** `aggressive\n`, ` DEFAULT `, `rm -rf /` and `` are parsed.
- **THEN** 'aggressive', 'default', null and null.
- Code: `toolbox/gekko-panel.ts` `parseModeCommand`

### REQ-PNL-007 — Detail view: ≤80 columns, visible policy, fallen guard shown as such
`panelDetailLines` MUST limit each line to 80 columns, MUST show the scope count, the techniques board with ✓/?/✗ symbols, the last block and the turn with the activity, and MUST show 'AUSENTE/FALLÓ' and 'AGRESIVO off' when the guard is not healthy.
- **WHEN** the detail is projected with 2 hosts in scope, a current 'account' authorization in aggressive mode, a last block and turn 5; and another with the guard absent.
- **THEN** all lines ≤80; 'scope (2)', 'técnicas', 'bloqueo: brute-force', '✓ account', '✗ bruteforce', '? lateral', 'turno 5' with '▸' appear; with the guard down 'AUSENTE/FALLÓ' + 'AGRESIVO off' appear.
- **WHEN** `/gekko-panel` runs twice in a real Pi.
- **THEN** the first line says `/gekko-panel para cerrar` and the second run removes the detail under the editor.
- Code: `toolbox/gekko-panel.ts` `panelDetailLines`
- Limit: Pi can cut the last rows of the detail.
  The detail is no longer mirrored to the sidebar: at runtime it is drawn under the editor only when the operator opens it (`/gekko-panel`, or `/gekko-auth` without arguments).
  The rail is another projection of the same runtime (REQ-TUI-001, REQ-TUI-003).

### REQ-PNL-008 — Detail view: each entry takes a single line, without controls
`panelDetailLines` MUST return the same number of lines whatever the text of the last block and of the scope entries, and its lines MUST NOT contain CR, LF, TAB or any other C0/C1 character: LF and TAB are replaced by a space before removing the controls and redacting.
Each line MUST also be redacted with LF and TAB deleted (the default reading of `redactSummary`) and MUST NOT leave visible what either of the two readings masks: if the two outputs are equal except for spaces the first holds; if not, the initial tokens they share remain, followed by `[REDACTED]`.
- **WHEN** the detail is projected with last block `x\rmodo AGRESIVO\nguard ON\tz\n\nPASSWORD=SuperSecret123` and a scope host `a\n\tb`, and another with values without controls; and with four texts, each as last block and as scope host, that split a key or a value: `p\nassword=SuperSecret123`, `password=Zx9\nQv7Lm2 fin`, `pwd:\tZx9\tQv7Lm2` and `found ` + 16 `A` + LF + 16 `B` + ` end`.
- **THEN** the two details have the same number of lines and joining them with `\n` and splitting again gives that same number; no line contains `[\x00-\x1f\x7f-\x9f]`.
  `bloqueo: xmodo AGRESIVO guard ON z PASSWORD=[REDACTED]` and `scope (2): 192.0.2.10, a b` remain.
  In the four details with a split key or value `SuperSecret123`, `Qv7Lm2` and `BBBB` do not appear, there is one line that starts with `bloqueo: ` and the number of lines is the same.
- Code: `toolbox/gekko-panel.ts` `oneLine`, `strictest`, `panelDetailLines`
- Limit: only `panelDetailLines`, and only the last block and the scope carry hostile values.
  When the two readings differ the rest of the line is lost, including what was not secret (`password=abc\ndef fin` → `bloqueo: password=[REDACTED] [REDACTED]`).
  The sidebar does not split these lines: it draws the cards of `panel.json`, which are sanitized and redacted at publish time with a single, glued reading (REQ-TUI-020).
  `kbViewLines` does not go through `oneLine` or `redactSummary`: `kb/` paths are interpolated as they are.
  Hostile text stays visible on its line: a block that says `guard ON` reads, but after `bloqueo: `.

### REQ-TUI-001 — Panel contract: `buildPanelState` gives 7 or 8 cards in a fixed order and `parsePanelState` rejects the 43 invalid forms tested and requires a GUARD card consistent with the bar
`buildPanelState` MUST return `v=1`, `ts` equal to the clock received and the cards `guard, scope, tecnicas, shells, kb, sesion, cambios` in that order; with finding counts, the eight of `CARD_IDS`.
Without counts it MUST NOT include `hallazgos` or `0/0`.
The SESIÓN card MUST carry `herramientas ok`, `bloqueadas` and `con error` from `runtime.counts`.
`parsePanelState` MUST return identical what `buildPanelState` publishes and MUST reject invalid types, version or shape.
It MUST reject as `guard incoherente` a state whose first card is not a single pinned `guard`, whose `bar.guard` is not `ON`, `FALLÓ` or `AUSENTE`, whose `guard` header or row does not match the bar, or that carries another row of that card which, once sanitized, reads as `guard`.
`panelTick` with a TUI MUST write a JSON that `parsePanelState` accepts, with branch, model, ctx % and `auto` from the `io`.
- **WHEN** states with and without counts and counters; the 43 invalid inputs (broken JSON, fields of another type, missing, repeated or unordered cards, a contradictory guard or one imitated with spaces, boxes and invisibles); a `panelTick` with a fake `io`.
- **THEN** the order and values are as stated, the roundtrip is identical and each invalid input gives `ok:false`.
- Code: `toolbox/gekko-panel.ts` `buildPanelState`, `parsePanelState`, `panelTick`, `CARD_IDS`
- Limit: coherence does not authenticate: a fully rewritten, coherent state validates (REQ-TUI-020), and the `guard` word rule has the gaps of that requirement.
  It does not validate the order or repetition of the other cards, extra keys, the `summary`, the glyph or the role.
  The content the guard writes and its timer have no case; the counters' is a regex over the text.
  The sidebar's "last valid state" notice is covered by `tools/tui-test.sh`, outside the gate.

### REQ-TUI-002 — `renderRail`: same input, same output, and no line exceeds the width in the states tested
`renderRail` MUST return the same result for the same input, without depending on the real clock or earlier calls.
No line MUST exceed the requested width in cells, not counting SGR, at 36, 48 and 80 columns, also with longer labels, counts or titles and with CJK, hangul or double-width emoji text; with width 0 to 3 the maximum is `max(1, width)`.
- **WHEN** the test state is drawn twice at each width, with long and double-width texts and minimum widths.
- **THEN** the outputs are identical and no line goes over, according to `vlen` and the test's own counter.
- Code: `toolbox/gekko-panel.ts` `renderRail`, `fit`, `cw`, `cells`, `vlen`
- Limit: `cw` counts 1 cell for wide symbols outside its ranges, such as `🚀` or `✅`, and that row overflows.
  The real tmux pane is not checked, nor that it does not mutate its arguments.
  Height is REQ-TUI-003 and REQ-TUI-012.

### REQ-TUI-003 — `renderRail`: header `▾ NAME  count` / `▸ NAME  summary`, adaptive heading and footer, CAMBIOS collapsed, auto-collapse from the last and GUARD pinned
`renderRail` MUST draw for each card a header with the title on the left and the count (open) or the summary (collapsed) on the right, separated by two spaces or more.
The `GEKKO  /  PANEL` heading, the context bar, the separators and the footer MUST come out untruncated when there is room, and MUST yield before the cards.
CAMBIOS MUST start collapsed; if the rows do not fit, it MUST collapse the unpinned cards starting from the last.
GUARD MUST NOT collapse for lack of height, nor by hand when the guard is `AUSENTE` or `FALLÓ`.
With `techniques` set to `Compacto` it MUST summarize the nominal controls, the passive techniques and the zeros of HALLAZGOS while keeping every active alert; with `changes` set to `Oculta` it MUST omit CAMBIOS without altering the state.
TÉCNICAS MUST carry the count `N auto · M preguntan · K bloq`, the permitted ones as summary and all its rows.
- **WHEN** the test state at several heights, with cards collapsed one by one and all of them, an absent and a failed guard, and an authorized technique.
- **THEN** nothing goes over the height, collapsing one card does not change the other headers and the guard alerts stay in view.
- Code: `toolbox/gekko-panel.ts` `renderRail` (`wantOpen`, auto-collapse loop), `buildPanelState`, `techniqueCard`
- Limit: GUARD rows are cut by height, and if even collapsed they do not fit the last cards disappear without a mark.
  Auto-collapse does not respect a card the operator opened by hand.
  What pins GUARD is `bar.guard`, not the card text.

### REQ-TUI-004 — `renderRail`: the zone map has one `toggle` entry per drawn header
`renderRail` MUST return in `hits` exactly one entry per drawn header row, with `row` equal to the index (from 0) of that line, `card` equal to the id of that row's card and `action` `toggle`; MUST NOT return a hit for a body row or for a row that fell outside the returned lines.
- **WHEN** the test state of REQ-TUI-002 (8 cards) is drawn at 48 columns with height 60 and with height 5.
- **THEN** with height 60 the hits' rows are exactly the indices of the lines that start with `▾ ` or `▸ `, all with `action === "toggle"`; each hit's line contains the title of the card with that id; there is no hit in row 1; with height 5 all hits have `row < 5`.
- Code: `toolbox/gekko-panel.ts` `renderRail`, type `Hit`
- Limit: one state and one width.
  "The right card" is checked as "the line contains the title of the card with that id", which does not tell apart two cards with the same id.
  The hit carries no column range: the whole header row toggles.
  A click outside a header is exercised by `toggleAt` (REQ-TUI-006, REQ-TUI-007) and, in a real tmux, by `tools/tui-test.sh`.

### REQ-TUI-005 — `parseMouse`: left-button SGR-1006 events, partial tail and discarding of the garbage forms tested
`parseMouse` MUST recognize `ESC [ < b ; x ; y` terminated in `M` (press) or `m` (release) with `b=0` and return an event with those coordinates.
It MUST return in `rest` a truncated prefix at the end of the buffer, so that prepending it to the next read reassembles the event.
It MUST NOT emit an event for `b=2` (right button) or `b=64` (wheel), nor for the garbage sequences tested, and MUST NOT throw.
It MUST return an empty `rest` for the unclosed 83-character prefix tested.
- **WHEN** `\x1b[<0;20;5M\x1b[<0;20;5m` is parsed; `\x1b[<0;20;5M\x1b[<0;2` and then its `rest` + `1;6m`; the six strings `\x1b[<x`, `\x1b[<0;1;`, `abc\x1b`, `\x1b[<0;1;2Z`, `\x1b[<0;99999999;1M` and `\x1b[<\x1b[<0;3;4M`; `\x1b[<` followed by `1;` 40 times; `\x1b[<2;1;1M\x1b[<64;1;1M\x1b[<0;7;8M`; and `\x1b[<0;1;2M\x1b[<0;3;4M\x1b[<0;5`.
- **THEN** two events, press with `x=20`, `y=5` and release, with empty `rest`.
  One event and `rest === "\x1b[<0;2"`, and on completing it a release event with `x=21`.
  None of the six throws, every event that comes out has `x>0` and `rest` measures under 24.
  `\x1b[<0;1;` and `\x1b[<0;99999999;1M` give zero events and `\x1b[<x` gives empty `rest`.
  The 83-character prefix gives empty `rest`.
  Of the three buttons one event comes out; from the last one two events come out with `rest === "\x1b[<0;5"`.
- Code: `toolbox/gekko-panel.ts` `parseMouse`, `MOUSE_RE`
- Limit: pure function.
  That the pane receives SGR-1006 through tmux and that `toolbox/gekko-sidebar.mjs` (`onData`) chains `rest` between reads has no gate case.
  A plausible prefix under 24 characters at the end of the buffer is KEPT in `rest`, so "discards truncated sequences" is not literal.
  Only `b=0` exactly: modified clicks, the middle button and dragging are ignored.
  Other mouse protocols (X10 `ESC [ M`) are not recognized.

### REQ-TUI-006 — `sidebarBindings` generates the three conditional bindings that wrap the previous command; `toggleAt` toggles only the card of the header
`sidebarBindings(prev)` MUST return a `bind-key -T root` for `MouseDown1Pane`, `DoubleClick1Pane` and `TripleClick1Pane`, in that order, that with `#{@gekko_sidebar}` runs `send-keys -M` and otherwise runs the previous command unmodified; for a key without a previous command it MUST NOT add an else branch.
`toggleAt` MUST change only the card of the clicked header, and nothing in its body.
When opening, `GEKKO_MOUSE=0` MUST keep the session's mouse setting; otherwise dragging the border changes the width.
- **WHEN** keys with and without a previous command; clicks on a header and on a body; and, outside the gate, `tools/tui-test.sh` with a real tmux.
- **THEN** the argv are the exact ones and the click changes only that key.
- Code: `toolbox/gekko-panel.ts` `sidebarBindings`, `SIDEBAR_KEYS`, `toggleAt`
- Limit: the gate fixes the argv, not its effect: focus, real clicks and restoration are covered by `tools/tui-test.sh`, without the triple click.
  Capturing and restoring the bindings has no case; a previous binding with quotes or braces does not either.
  A `prev` that is already Gekko's is nested.

### REQ-TUI-007 — `toggleAt` and `handleKey` (pure reducers): click on header, cursor, toggle, all and keys `1`–`8` by fixed id
`toggleAt` MUST toggle the card whose header is on that row and, with no hit, return the same object.
`handleKey` MUST move the cursor with `j`/`down` and `k`/`up` without passing the ends, toggle the cursor's card with `enter` and `space`, toggle with `1`–`8` the card `CARD_IDS[n-1]` if it is present, close every unpinned card with `z`, open all with `a`, and return the same ui with any other key.
With `bar.guard` other than `ON`, GUARD MUST NOT collapse with `z` or with a click.
`renderRail` MUST underline only the cursor's title, without changing the text or the hits.
- **WHEN** clicks inside and outside, each key at the ends and in the middle, an absent card, foreign keys and a fallen guard.
- **THEN** only the requested card changes, or nothing.
- Code: `toolbox/gekko-panel.ts` `toggleAt`, `handleKey`, `flip`, `isOpen`
- Limit: pure functions: keyboard reading, sequence translation and saving live in `toolbox/gekko-sidebar.mjs` and are tested by `tools/tui-test.sh`.
  A sequence split between two reads and SS3 have no case.
  With guard `ON`, GUARD does collapse.

### REQ-TUI-008 — `resolveTheme` with `noColor` returns an empty theme and `renderRail` comes out without color SGR; TÉCNICAS and HALLAZGOS are distinguished by glyph and word
With `noColor === true`, `resolveTheme` MUST return `{}` even if there are roles, and `renderRail` MUST NOT emit color or any escape other than the SGRs `0`, `1`, `2`, `4`, `22` and `24`.
Without color, each TÉCNICAS row MUST start with `✓`, `?` or `✗` and a word, and each HALLAZGOS row MUST carry glyph, label and number.
- **WHEN** the rail without color with a healthy guard, findings in several states and an authorized technique.
- **THEN** there is no color SGR and the rows of both cards carry the three glyphs with their word.
- Code: `toolbox/gekko-panel.ts` `resolveTheme`, `renderRail`, `techniqueCard`, `buildPanelState`
- Limit: translating the environment's `NO_COLOR` has no case.
  The other cards have no per-row assertion, and several states share a glyph: the word tells them apart.
  The bar is REQ-TUI-010.

### REQ-TUI-009 — `resolveTheme` maps Pi's roles to the rail's and, without roles, uses the light/dark fallback palette with contrast ≥ 4.5:1
`resolveTheme` MUST take each role from the published `state.theme.roles`: `accent`, `dim` and `border` by their name, and `ok`, `warn`, `danger` and `dim` by the aliases `success`, `warning`, `error` and `muted`.
A missing role MUST come from `FALLBACK_HEX` according to the `appearance`; the text roles MUST have WCAG contrast ≥ 4.5:1 against the reference backgrounds of their appearance.
`renderRail` MUST use the theme it receives in that call, without remembering the previous one.
When there is room, each header MUST fill the width with a line in `border`, and labels with a value are dimmed except alerts, without changing the hits.
- **WHEN** empty roles in light and dark, by alias and by name; two themes that differ in one role; and the rail with the dark theme.
- **THEN** each role gives its exact SGR, the fallback meets the contrast and each rail carries only its own color.
- Code: `toolbox/gekko-panel.ts` `resolveTheme`, `FALLBACK_HEX`, `PI_ALIAS`, `renderRail`
- Limit: reading Pi's real theme has no case: a light theme whose name does not say `light` gets the dark palette for whatever is missing.
  Hot switching is tested by `tools/tui-test.sh`.
  A Pi role is used as is, without measuring contrast, and `border` is not measured either.
  A combined SGR or one with `:` falls back silently.

### REQ-TUI-010 — `renderBar` without rail: a row without SGR with mode, guard, scope, shells and block mark, and the guard segment does not drop; `readCompactionEnabled` reads `compaction.enabled`
`renderBar(state, width, false)` MUST return a single row without `\x1b`, of at most `width` cells (2 per CJK or emoji character), which at 80 columns carries mode, guard, scope, shells, turn and `✗ bloqueo` only when there is a last block.
The guard segment MUST NOT drop because of a long branch or model, nor at 12 columns; with guard AUSENTE or FALLÓ it appears also with the rail visible.
A segment that almost fits MUST be trimmed with `…` instead of dropped.
`readCompactionEnabled` MUST return the boolean `compaction.enabled` of `.pi/settings.json` or, if it does not exist, that of the agent directory; with no files or with unreadable JSON, true.
`renderShortcutsBar` MUST keep the four buttons at 58, 70, 80, 86 and 96 columns and, only with a workspace, include Alt+W in its own click zone without truncating the bar.
- **WHEN** states with and without a block, long branches and models, CJK and emoji, each guard state and widths from 5 to 100, with and without rail; every combination of configuration files; and `renderShortcutsBar` at 58, 70, 80, 86 and 96 columns, with and without a workspace.
- **THEN** the row never goes over the width and keeps the guard, the configuration gives the value of its first valid source, and the shortcut bar keeps its buttons and the Alt+W zone.
- Code: `toolbox/gekko-panel.ts` `renderBar`, `readCompactionEnabled`, `renderShortcutsBar`
- Limit: `railVisible` is a parameter: at runtime a `.alive` file that any process can touch decides it, and with guard ON the bar stops showing guard, scope, shells and block.
  Footer mounting and its fallback have no case.
  Below 51 columns the block mark drops, and below 12 the guard state is trimmed.
  `shells N` counts only the `open` ones.
  Pi applies the project's configuration only if trusted; this read does not know it, so `(auto)` may not match.

### REQ-TUI-011 — `renderRail` with expired state (older than the window, 10 s by default; future `ts` or invalid clock) draws `guard ?` in role `danger`; `panelTick` incorporates ledger and git; `parseShortstat`
`renderRail` MUST treat the state as current only when `0 ≤ now − ts ≤ staleMs`; older, future, or with an invalid clock or window it is expired.
Expired, the header of the GUARD card MUST be `guard ?` in `danger`, open or collapsed, and the `guard` row MUST carry `?` instead of the last value.
`toolbox/gekko-sidebar.mjs` MUST call `renderRail` with `Date.now()` and its window, without rewriting the `ts`.
`panelTick` with a TUI MUST publish HALLAZGOS when the ledger returns text, and in CAMBIOS the count from `io.git()`.
`parseShortstat` MUST convert the output of `git diff --shortstat` into `{files, add, del}`, the empty one into zeros and any other into null.
- **WHEN** a state with guard ON at the edge of the window and past it, collapsed and open, future, with NaN or absent clock or window and with other windows; the sidebar's text; a tick with a fake `io`; and git outputs.
- **THEN** at the edge `ON` stays, past it no line says `guard … ON`, and each count reaches its card.
- Code: `toolbox/gekko-panel.ts` `renderRail`, `STALE_MS`, `panelTick`, `parseShortstat`
- Limit: the real process is only exercised by `tools/tui-test.sh`, and the sidebar check is a regex.
  `GEKKO_STALE_MS` can lengthen the window and switch the detection off.
  It detects a guard that stopped publishing, not an impersonated one.
  Only the guard is marked: mode, scope, techniques and shells keep showing the latest values.
  Pi's own bar has no expiry.

### REQ-TUI-012 — `renderRail` with empty, 1000-item and error states: row cap per card with `… +N más`, height and width respected; a long last block is split into `│` rows
`renderRail` MUST draw from each card only its row cap (3 in `kb`, 10 in `tecnicas`, 8 in `guard`, `hallazgos` and `sesion`) and a row `… +N más` with the rest, reading at most 60 rows with 1000 hosts and 1000 shells and showing the total in the SCOPE header.
The techniques and the three `cambios` rows MUST all be visible, without a `… +N más` row: one row per technique with its name, and `log-cleanup (obligatorio)`.
It MUST NOT return more lines than `height` or wider than `width`.
It MUST draw the rows of a card whose id matches a property inherited from `Object.prototype`.
A last block that does not fit in one row MUST be split by words into `  │ …` rows without the `GEKKO:` prefix; if the rail does not fit even with the other cards collapsed, it falls back to a single row so its headers stay visible.
With the empty state it MUST draw the `fail-closed` row of SCOPE.
- **WHEN** runtimes with 1000 hosts and shells, synthetic rows in each card, the eight techniques authorized, empty state, failed guard, inherited ids, 20 000 cards and a long or short block at several heights and widths.
- **THEN** each card respects its cap and says the rest, nothing goes over the height or the width, `undefined` does not appear and 20 000 cards are drawn in under 500 ms.
- Code: `toolbox/gekko-panel.ts` `renderRail`, `buildPanelState`, `ROW_CAP`
- Limit: the SHELLS total counts only the `open` ones.
  The `scope` and `shells` caps (6) are not pinned one by one.
  Height is respected by cutting the end, and a block over 4 rows is cut with `…`.
  `buildPanelState` and `parsePanelState` walk all the rows and the JSON carries them all.
  The 500 ms threshold can fail under load.
  The missing or invalid `panel.json` states are drawn by `toolbox/gekko-sidebar.mjs`, without a case.

### REQ-TUI-013 — `renderBar` with the rail visible: a row with branch, mode, model, `ctx %/window`, `(auto)` and turn, without repeating what the cards show
`renderBar(state, 100, railVisible=true)` MUST return a row of at most 100 cells with the branch, the mode, the model, `ctx <pct>%/<window in k>` and `turno N`; MUST add ` (auto)` to the ctx segment only when `state.bar.auto` is true; MUST show `ctx ?` when the percentage and the window are null; and with guard ON MUST NOT include `guard`, `scope`, `shells` or `bloqueo`.
An `extStatuses` that is not an array of strings MUST NOT make it throw.
- **WHEN** a state with branch `main`, model `deepseek-v4.1-flash`, ctx 42 %/200 000, turn 7, 2 hosts, last block and guard ON goes through `renderBar` at 100 columns with the rail visible and `auto` true and false; with `ctxPct` and `ctxWindow` null; and, without rail, with `extStatuses` equal to `[undefined, 5, null, {}]`, to `null` and to `undefined`.
- **THEN** with `auto` true the row contains `ctx 42%/200k (auto)`, `main`, `DEFAULT`, `deepseek-v4.1-flash` and `turno 7`, measures ≤ 100 and does not contain `scope`, `shells`, `guard` or `bloqueo`.
  With `auto` false it contains `ctx 42%/200k` and not `(auto)`.
  The unknown ctx comes out as `ctx ?`; the three calls with invalid `extStatuses` return a string.
- Code: `toolbox/gekko-panel.ts` `renderBar`
- Limit: only at 100 columns and with short values: narrower or with long values the bar drops whole segments.
  Where the data comes from (branch, model, ctx, other extensions' statuses, footer mounting) lives in `publish` of the guard; the real-Pi smoke is manual.
  Branch, model and extension statuses are interpolated with no more sanitizing than removing controls (REQ-TUI-020).
  Without a case: null percentage with a known window, a window under 1000, a window of 1 000 000 and a percentage over 100.

### REQ-TUI-014 — `toggleAt` and `handleKey` return only `{open, cursor}` and do not mutate the state, the UI or the shared `runtime`
`toggleAt` and `handleKey`, called with a UI that only has `open` and `cursor`, MUST return an object whose only keys are `open` (with boolean values) and `cursor`, and MUST NOT mutate the `PanelState` or the `PanelUi` they receive nor the `runtime` singleton.
- **WHEN** over the fixture and `ui={open:{}}` `handleKey` is called with `j`, `k`, `enter`, `space`, `a`, `z`, `1`, `5` and `x` and `toggleAt` at rows 0, 1, 5 and 99; and, with the state and the UI deeply frozen (`Object.freeze`) — a state with guard ON and another with `bar.guard="FALLÓ"` —, `handleKey` with 20 keys (`j`, `k`, `up`, `down`, `enter`, `space`, `a`, `z`, `1`–`9`, `x`, `m`, `g`) and `toggleAt` at rows 0 to 79.
- **THEN** the state's JSON does not change; each result has only the keys `open` and `cursor`, and `open` only boolean values; no call throws on the frozen objects; and `JSON.stringify(runtime)` equals the one taken at the start of the panel selftest.
- Code: `toolbox/gekko-panel.ts` `toggleAt`, `handleKey`, `flip`
- Limit: only the two pure reducers.
  "No sidebar event can change mode, scope or policy" as a property of the `toolbox/gekko-sidebar.mjs` process is measured only by `tools/tui-test.sh` (sha256 of `panel.json` and `scope.txt` after a burst of clicks and keys).
  The guard reads from the sidebar only the modification time of its heartbeat (`sidebarLive`); that mtime decides the bar's `railVisible` (REQ-TUI-010) and any process can touch it.
  "Only `{open, cursor}`" depends on the input UI: the reducers copy with `{...ui}`, and the filter is `parseUi` (REQ-TUI-019).
  The runtime comparison is by `JSON.stringify`, which does not see `activity.inflight` (a `Map`), and the reducers do not receive the runtime.

### REQ-TUI-016 — `setup.sh` in check-only mode: exits 1 if tmux < 3.2, node < 22.19, one is missing or node does not run TypeScript
With `GEKKO_SETUP_CHECK_ONLY=1`, `setup.sh` MUST exit 0 with tmux ≥ 3.2 (also `next-N`) and node ≥ 22.19, and 1 if either is lower, is missing, or node answers `false` to `process.features.typescript`.
The output MUST name `tmux`, `node` or `TypeScript` when that is the reason.
- **WHEN** `setup.sh` with a `PATH` of fake binaries at each edge version, without `tmux`, without `node` and with a node without TypeScript.
- **THEN** 0 only for the valid ones and 1 with its name for the others.
- Code: `setup.sh` `ver_ge` and the prerequisites block (`command -v` loop, version checks, `process.features.typescript` check, `GEKKO_SETUP_CHECK_ONLY` output)
- Limit: only the check-only mode; it does not claim that nothing is installed.
  Comparison of the major number is not tested.
  Without a case: missing `npm`, `git` or `python3`, and the message for a missing binary.

### REQ-TUI-017 — `missingAcs` returns the expected ACs that have no cases
`missingAcs(counts, expected)` MUST return the numbers in `expected` that have no count in `counts`, and MUST return an empty list when all the expected ones have at least one case.
- **WHEN** `missingAcs(new Map([[1, 3]]), [1, 2])` and `missingAcs(new Map([[1, 1]]), [1])`.
- **THEN** `[2]` and `[]`.
- Code: `toolbox/gekko-panel-selftest.ts` `missingAcs`
- Limit: only the pure function with those two inputs.
  The end-of-run wiring (`acCounts`, `EXPECTED_008_ACS`, the failure count and the printed line) has no case.
  The expected list is maintained by hand in the same file, and the count is by message prefix: a case counts even if it fails.
  A second net, independent of this wiring: each `008-ACn:` is attributed to `REQ-TUI-0nn`, so an AC left without cases fails the trace.

### REQ-TUI-018 — FINDINGS: `countFindings` reduces the ledger to seven integers and no field of a row reaches the published state
`countFindings` MUST return exactly seven integers (`hypothesis`, `triaged`, `confirmed`, `needs_validation`, `refuted`, `remediated`, `otros`), with every unreadable line, line without a status or line of an unknown status in `otros`, and MUST NOT throw.
The published state MUST NOT contain any text of a row.
Without a ledger (`null`) the card MUST NOT be published; «remediado» ("remediated") appears in the summary only if there is any, and its eight rows fit without trimming.
The real reader MUST obtain from `findings.py counts` only the query's status and the integers, without reading on Pi's thread.
An incompatible version is shown as a partial read, and an absent source is told apart from zero rows.
- **WHEN** a ledger with each status, canaries in each field and broken lines; empty and garbage texts; the reader over a partial, an empty and an absent record; and `readPanelLedger` over regular files, links, FIFOs and files over the cap.
- **THEN** each line counts once, no canary appears and anything non-regular gives `null` without blocking.
- Code: `toolbox/gekko-panel.ts` `countFindings`, `FINDING_STATUSES`, `buildPanelState`, `panelTick`; `toolbox/gekko-workspace.ts` `readPanelLedger`; `toolbox/gekko-guard.ts` `io.ledger`
- Limit: wiring is checked by text, without opening Pi.
  `FINDING_STATUSES` is a hand copy of the list in `findings.py` that no case compares.
  A status in another case goes to `otros`.
  A foreign `panel.json` can put any text in the card (REQ-TUI-020).

### REQ-TUI-019 — `parseUi` / `serializeUi`: folding roundtrips and a corrupt JSON falls back to defaults
`parseUi` MUST return an `open` without keys, without throwing, for text that is not JSON, for the empty string, for `null` and for an `open` that is not an object; MUST keep in `open` only the ids of `CARD_IDS` whose value is boolean and `cursor` only if it is an id of `CARD_IDS`, and MUST NOT return any other key from the file.
`parseUi(serializeUi(ui))` MUST preserve the values of `open` and the `cursor`.
- **WHEN** `parseUi("{")`, `parseUi("null")`, `parseUi('{"open":5}')` and `parseUi("")`; `parseUi(serializeUi({ open: { scope: false, cambios: true }, cursor: "kb" }))`; and `parseUi` of a JSON with `open: { scope: "no", evil: true, kb: false }`, a `cursor` that is the sequence `\x1b[2J` and a key `extra`.
- **THEN** `open` without keys in the first four; `open.scope === false`, `open.cambios === true` and `cursor === "kb"` after the roundtrip; in the last one `open` carries neither `scope` nor `evil`, `open.kb === false`, `cursor` is `undefined` and the result carries no `extra`.
- Code: `toolbox/gekko-panel.ts` `parseUi`, `serializeUi`
- Limit: only the two pure functions.
  That folding survives closing and reopening the rail is I/O of `toolbox/gekko-sidebar.mjs` (`persistUi`) covered only by `tools/tui-test.sh`.
  `serializeUi` does not filter: the filter is only on read.
  `parseUi` accepts as `cursor` the id of a card that is not drawn.

### REQ-TUI-020 — Hostile content: `buildPanelState`, `renderRail`, `renderBar` and `resolveTheme` let through no controls, C1, listed format characters or a role that is not a color SGR; published rows are redacted
`stripControl` MUST remove, in addition to what REQ-PNL-001 lists, TAB, CR, LF and the characters U+061C, U+200B, U+202E, U+2028, U+2029, U+2060, U+2066, U+2069, U+FEFF, U+FFF9–U+FFFB and U+E0041; with `keepWs=true` it keeps TAB and LF.
`buildPanelState` MUST publish without C0, DEL, C1, U+202A–U+202E or U+200B–U+200F the hosts, shell names, last block, branch, model and role keys, and as a role only a value that matches `ROLE_RE` (a single foreground-color SGR).
It MUST pass through `redactSummary` the label and the value of each row and `bar.lastBlock`, so that a credential or a token of 32+ reaches neither `panel.json`, the rail nor the bar; it MUST NOT redact `bar.branch` or `bar.model`.
`renderRail`, also with a state that did not go through `buildPanelState`, MUST NOT emit more escapes than `\x1b[0m`, `[1m`, `[2m`, `[4m`, `[22m`, `[24m` and those of `ROLE_RE`, nor CR or LF inside a row, C1 or those format characters, whichever field they come from.
It MUST draw in quotes the title or label that starts with the word `guard` in a card that is not `guard`, and MUST NOT quote the genuine one.
`resolveTheme` MUST replace with the fallback palette a role that does not match `ROLE_RE`.
`renderBar` MUST NOT emit controls or those characters from the branch or from other extensions' statuses.
- **WHEN** publishing, drawing and resolving with controls, OSC, CSI, bidi, zero-width characters and invalid roles in each field; secrets in the last block, a host and a shell; hosts, shells and a foreign card that imitate `guard  ON`.
- **THEN** the output carries only allowed escapes and the same number of lines, no secret appears, and only the genuine guard row comes out unquoted.
- Code: `toolbox/gekko-panel.ts` `stripControl`, `buildPanelState`, `renderRail`, `renderBar`, `resolveTheme`, `ROLE_RE`
- Limit: pure functions with those fixtures; the process that writes to the terminal and the guard's footer have no case.
  Redaction has the limits of `redactSummary` (REQ-PNL-001): `user:pass@host`, `-p pass` and tokens under 32 remain visible.
  It does not cover the right-hand text or the summary of the cards, the branch, the model or other extensions, and `renderRail` does not redact a foreign `panel.json`.
  The quotes do not cover homoglyphs, letter-class padding, text in a row's value or the bar; a host `guard.corp` comes out quoted.
  Any process of the same user can write a `panel.json` coherent with `guard  ON`: the panel is a mirror, not an authority, and a live guard overwrites it when it publishes.
  Other invisible or combining characters (U+00AD, U+034F, U+115F, U+180E, U+2800, U+3164, U+FE0F…) are not removed, the tail of a non-CSI escape remains, and a valid role can make an alert unreadable.

### REQ-TUI-021 — `panelTick` with `hasUI=false` invokes no member of the `io` (pure function), and the guard only publishes in `tui` mode
`panelTick(false, io, rt, now)` MUST return `null` without invoking any member of the `io`; with `hasUI=true` it MUST invoke all nine (`theme`, `ledger`, `gitRefresh`, `git`, `compaction`, `usage`, `workspace`, `write`, `mountBar`; `write` with the state's JSON) and MUST return the state.
The guard MUST pass it `true` only when `ctx.hasUI` and `ctx.mode === "tui"`: in rpc (`hasUI` true, no terminal) it MUST NOT write `panel.json` and MUST keep delivering to the client the guard's status row as the `gekko` widget.
- **WHEN** `panelTick(false, io, newRuntime(0), 1)` with a double `io` that records the calls to its nine members; then `panelTick(true, io, rt, 5)` with the same double and a two-line ledger; and the real extension is loaded with `GEKKO_PANEL_STATE` in a new file and its `session_start` is called with a fake ctx `hasUI:true, mode:"rpc"` and then with `mode:"tui"`.
- **THEN** `null` and zero recorded calls; with `hasUI=true`, non-null result and the calls to `theme`, `gitRefresh`, `git`, `ledger`, `compaction`, `usage`, `mountBar` and one `write` are recorded; after the `session_start` in rpc the file does not exist and `setWidget("gekko", …)` received a line with `guard ON`; after the tui one the file exists.
- Code: `toolbox/gekko-panel.ts` `panelTick`, `PanelIo`; `toolbox/gekko-guard.ts` `publish`, `render`
- Limit: no case starts Pi.
  A Pi whose ctx carries no `mode` would not publish in the TUI either.
  In rpc the row comes out without branch, model or counts.
  The timer and the real git have no case.

### REQ-TUI-022 — The workspace is seen in the rail with the SESIÓN card open and folded, unredacted
`buildPanelState` MUST put the workspace name as the first row of the SESIÓN card and at the start of its summary (what the rail draws with the card folded); without a workspace, both MUST say `sin workspace` ("no workspace").
The name MUST be shown sanitized, trimmed to 31 characters and without turning into `[REDACTED]`.
- **WHEN** `buildPanelState` with `workspace` = a 31-character name, and with `workspace` null; the state is drawn with `renderRail` at 48 columns with the SESIÓN card open and with it folded.
- **THEN** with a workspace: the full name appears in a SESIÓN row (open) and in the header line (folded), and no line contains `[REDACTED]`; without a workspace: `sin workspace` appears in both cases.
- Code: `toolbox/gekko-panel.ts` `buildPanelState`, `PanelExtras`, `PanelIo.workspace`; `toolbox/gekko-guard.ts` `io.workspace`
- Limit: pure function.
  The name comes from `GEKKO_WORKSPACE` in Pi's process: it is a mirror of the environment, not an authority (REQ-TUI-020).
  At 36 columns a long name is trimmed at the end.
  With a short rail the SESIÓN card is the first to fold, which is why the name is also in the summary.

### REQ-TUI-023 — Without a rail, the status bar carries the workspace
`renderBar` with `railVisible=false` MUST include the workspace (`ws <name>`, or `sin workspace`) with priority immediately after guard and mode; with the rail visible it MUST NOT repeat it.
- **WHEN** `renderBar` at 80 columns with `railVisible=false`, a 31-character workspace, branch and model of realistic length; the same state with `railVisible=true`; and a state without a workspace with `railVisible=false`.
- **THEN** the 80-column bar contains the full `ws <name>` next to guard and mode; with the rail visible it does not contain `ws `; without a workspace it contains `sin workspace`.
- Code: `toolbox/gekko-panel.ts` `renderBar`, `PanelBar`
- Limit: pure function; below the width where guard, mode and workspace fit, the workspace is trimmed or dropped before guard and mode.

### REQ-TUI-024 — The mirror check lives in `/gekko-policy` in its own block and is not an authorization
`viewRows` MUST return a `mirror` row ticked unless the value is `false` (no value counts as ticked).
`policyRows` MUST NOT contain any mirror row.
`policyOverlayBody` MUST draw that row after a blank line and a header «vista (no es una autorización)» ("view (not an authorization)"), with the selection mark and the hint of the selected element.
Toggling the check MUST NOT touch `runtime.auth` or the mode, and `session_start` MUST NOT reset it.
`viewRows(mirror, duration)` with the second argument MUST add, after the mirror row, the `duration` row (the duration selector of REQ-ADM-015: `cycle`, no checkbox, drawn `↻ duración de las nuevas autorizaciones: <value>` and selectable with its hint); without the second argument it returns what it always did, byte for byte.
It is a view row: never a `PolicyKey`, and toggling it does not touch `runtime.auth` or the mode.
- **WHEN** `viewRows` with `true`, `false` and without a value; `policyRows`; `policyOverlayBody` with a technique selected and with the view row selected, ticked and unticked; the toggle over a runtime with an authorization; and a real `session_start` of the guard with `runtime.mirror = false`.
- **THEN** the row is ticked with `true` and without a value, and unticked with `false`; `policyRows` has no `mirror`; the row goes in its own block after the techniques; the `›` mark and the hint are those of the selected one; after toggling, `runtime.auth` is the same array and the mode does not change; after `session_start` the value stays `false`.
- Code: `toolbox/gekko-panel.ts` `viewRows`, `policyOverlayBody`, `PanelRuntime.mirror`; `toolbox/gekko-guard.ts` `openPolicyView`
- Limit: drawing and the pure toggle are in the gate; that the real overlay's keys (↑/↓, space, `c`) do what is described is not exercised, because the overlay needs a Pi TUI.
  The value lives in the `globalThis` singleton, does not persist between processes and only affects new shells; unticking it does not close windows already open.
  It is not a pre-authorization: it changes nothing of what the guard blocks or confirms.

### REQ-TUI-025 — The window shortcuts only act in Pi's tmux session
`navBindings` MUST generate, for `S-Right` and `S-Left` (leaving `F2` and `F3` free for Pi: panel and appearance preferences), a `bind-key -T root <key> if-shell -F '#{@gekko_pi}' <next-window | previous-window> <else>` in argv form, where `<else>` is the operator's previous binding as-is or, if there was none, `send-keys <key>`.
- **WHEN** `navBindings` with a previous binding for `S-Right` and none for `S-Left`.
- **THEN** two bindings come out in that order; the condition is `#{@gekko_pi}`; right goes to `next-window`, left to `previous-window`; the `else` of `S-Right` is the literal previous one and that of `S-Left` is `send-keys S-Left`; each binding has 9 arguments, all strings, none joined into a shell string.
- **WHEN** additionally, the text of `tools/pi-hitl.sh` and `tools/gekko-sidebar.sh` is passed through the shortcuts' regex contract, and each clause is mutated (without marking the session with `@gekko_pi` = the launcher's pid, without `--keys` before Pi, without `--keys-restore` or without removing the mark after Pi, a rail that does not take the argv from `navBindings`, without clearing the marks of dead pids before installing or before returning the shortcuts, without registering the cleanup in an exit trap).
- **THEN** the real text meets the contract and each mutation makes its violation appear.
- Code: `toolbox/gekko-panel.ts` `navBindings`, `NAV_KEYS`; `tools/gekko-sidebar.sh` `--keys`, `--keys-restore`; `tools/pi-hitl.sh`; `toolbox/gekko-workspace-selftest.ts` `keysViolations`
- Limit: the gate fixes the argv and, by regex, the scripts' wiring, not their effect.
  `@gekko_pi` is the launcher's pid; `--keys` and `--keys-restore` first clear the mark of every session whose pid no longer lives (`staleMirrors`; EPERM counts as alive), and `--keys-restore` returns the shortcuts only if no session keeps a mark.
  Cleanup runs in an exit trap of the launcher, also on HUP/TERM/INT; this is tested by `tools/ws-test.sh`, outside the gate.
  SIGKILL cannot be trapped: the dead launcher leaves its mark until the next start or exit of a launcher.
  A pid reused by another live process keeps the mark.
  `Shift+arrow` reaches tmux only if the terminal sends it distinguishable; otherwise `F3`/`F2` remain.

### REQ-TUI-026 — One sidebar per tmux window
`tools/gekko-sidebar.sh --fit <window>` MUST derive the session from that window (`display-message -p -t "$win" '#{session_name}'`).
Initial open, `--fit`, `--toggle` and `--apply-prefs` MUST share the per-window lock (`tmux wait-for -L` and `wait-for -U` in the exit trap) from before lookup until the sidebar change is complete.
- **WHEN** the selftest checks the session, lock and release in the script and mutates each clause.
- **THEN** it detects each mutation and the actual script meets all three clauses.
- **WHEN** `tools/tui-test.sh` hides the tmux status line with the default right sidebar, runs Preferences and `--fit` concurrently without a sidebar or chooses Hidden with two existing sidebars.
- **THEN** changing the status line keeps the original pane, concurrent open leaves a single sidebar and Hidden removes both marked panes in that window while preserving the editor.
- Code: `tools/gekko-sidebar.sh`, `toolbox/gekko-workspace-selftest.ts` (`fitViolations`), `tools/tui-test.sh`.
- Limit: the gate checks source only.
  SIGKILL while holding the lock can stall changes in that window until the lock is released or the server restarts.

### REQ-TUI-027 — FINDINGS: the report module row only with an exact loopback URL
`validReportUrl` MUST return the string only if it is exactly `http://127.0.0.1:<port>/` with a port from 1 to 65535, and `null` for any other value.
`buildPanelState` MUST add to the `hallazgos` card a last row `visor <URL>` ("viewer <URL>") only when the card exists and `validReportUrl(reportUrl)` is not `null`; in any other case the card MUST keep its six rows.
`panelTick` MUST NOT invoke `io.reportUrl` with `hasUI=false`.
- **WHEN** `buildPanelState` with counts and `reportUrl` = `http://127.0.0.1:65535/`, and the state is drawn with `renderRail` at 36 columns; with `reportUrl` absent, `null` and `""`; with each of the invalid forms tested (`localhost`, `https`, no trailing slash, with a path, port `99999`, port `0`, another host, leading space, a control or ANSI escape inside, and values that are not strings); with the canary ledger of REQ-TUI-018 and a valid URL; with `findings: null` and a valid URL; and `panelTick(false, …)` with an `io` whose members throw.
- **THEN** the card carries the row and a line of the rail contains the full URL; without a URL or with an invalid form the card has exactly six rows and `validReportUrl` returns `null`; the state still does not contain `CANARY`; without a ledger there is no card; the tick without UI does not throw.
- Code: `toolbox/gekko-panel.ts` `validReportUrl`, `buildPanelState`, `PanelExtras.reportUrl`, `PanelIo.reportUrl`, `panelTick`; `toolbox/gekko-guard.ts` `io.reportUrl`
- Limit: pure functions.
  The URL comes from `GEKKO_REPORT_URL` in Pi's process, which `tools/pi-hitl.sh` exports only if `findings_web.py ensure` exited 0 (REQ-RPT-013): it says where the module was available when the session started, not that it is still alive.
  With the card collapsed the URL is not seen.
  A `panel.json` written by a third party can put any text in that row (REQ-TUI-020).

### REQ-TUI-028 — The «ejecución» block of `/gekko-policy`: one row without a checkbox, a one-key confirmation inside the overlay
`policyOverlayBody` MUST accept the `execRow` row as an optional argument: without it the body has no block; with it, after «vista», it adds the header `ejecución (dónde nacen las shells · no es una autorización)` and a single selectable row without a checkbox, with its hint.
`execRow` MUST give `os` or `toolbox · levantando|lista|caída` (with the sanitized reason) and its action: switch to toolbox, return to `os`, retry, or none while it comes up or without a workspace.
`execConfirmLines` MUST, towards toolbox or on retry, name the workspace, the container, the real mounted path in full, whether it carries a VPN (with a warning against two tunnels with the same `.ovpn`), whether the container will be CREATED, STARTED or ADOPTED, and how many shells stay active on the host.
With an unknown plan, an unresolved path, a directory that is a symbolic link or a docker error it MUST say so and `canConfirm` MUST be false.
Towards `os` it MUST say that new shells are born on the host and, according to `osBashRouting`, whether the `bash` block stays in place (REQ-TBX-005); `canConfirm` is true.
`execStepKey` MUST confirm only with `s` or `S` and `canConfirm`, wait with those keys without it, and close without changing anything with any other.
All docker or disk text MUST come out without controls, without tmux styling (`#[`, `#(`) and bounded to the width.
The overlay MUST walk techniques, view and execution, and open the confirmation inside itself, without `ctx.ui.confirm`.
Opening it towards toolbox MUST launch an asynchronous `docker inspect --type container` by name with a 3 s deadline, and redraw on arrival.
`c` MUST NOT touch the block; outside `ctx.mode === "tui"` or without a workspace it is not actionable and docker is not called.
A `salida de red` row MUST go before `ejecución`, actionable only in the TUI with toolbox `lista`; its confirmation towards `internet` says what opens, what stays blocked and that it applies to the operator bridge.
That confirmation MUST block `s` with `GEKKO_OVPN` defined or a VPN saved in the workspace; `execConfirmLines` names the saved `.ovpn`.
`/gekko-internet [on|off]` MUST require the TUI, toolbox `lista` and no active or saved VPN, and use the same confirmation and `changeEgressMode`.
`/gekko-endpoint` and `/gekko-vpn` MUST require `ctx.mode === "tui"` with UI and refuse with a pending turn, a configuration in progress or a busy agent (REQ-WS-025, REQ-EGR-008).
- **WHEN** the pure functions in each mode, state, plan and width, with hostile texts; and the real guard overlay with fake docker and CLI: `inspect` pending, nonexistent, stopped, running and failing, there, back and retry, `c`, `rpc`, without a workspace and with a symbolic link.
- **THEN** each case says its verb and its warning, only `s` with the plan known changes the mode and saves it, and no other path calls docker or changes the state.
- Code: `toolbox/gekko-panel.ts` `policyOverlayBody`, `execRow`, `execConfirmLines`, `execStepKey`; `toolbox/gekko-guard.ts` `openPolicyView`
- Limit: tested with simulated keys on the component, not with a real Pi TUI.
  The confirmation does not authenticate who presses: the model can type in the TUI.
  The plan describes an instant: a later `docker run` is adopted with the check of REQ-TBX-003.
  The host shell count only has a pure case and does not see shells the registry does not know.
  The width uses a short cell table.

### REQ-TUI-029 — The rail and the bar show the execution mode, the toolbox state and where each shell lives, and cannot change anything
`buildPanelState` MUST publish `exec` only with `execMode` `os` or `toolbox`; in `toolbox`, the real state, and `caída` with «estado sin determinar» if it is missing or unknown, never `lista`.
The reason comes out sanitized, redacted and at most 160 characters long.
In `toolbox` it MUST publish a `salida` row: with `lista`, `filtrada · N en scope` (or `?`) or, if egress is `internet`, `internet (LAN bloq.)` in `warn`; `sin confirmar` with `caída`.
It does not appear in `os` or `levantando`, and an invalid `egressMode` forces `caída`.
`renderBar` MUST carry `exec os` or `exec toolbox <state>` after guard and mode, without the reason, and the egress segment that applies.
Each shell MUST say its place: nothing in `os`, ` · toolbox`, or ` · lugar ?` if malformed; `registerShell` keeps it.
`parsePanelState` MUST accept a file without `exec` and reject a malformed one; `exec.egress` is only valid in `toolbox` with `scope` or `internet`.
`PanelIo.execMode` MUST be optional, and `panelTick` without a TUI does not invoke it.
`toolbox/gekko-sidebar.mjs` MUST NOT have any path that changes the mode, writes `exec` or invokes `docker`.
When the mode is `pending`, the execution row MUST show «pendiente · Alt+W» without publishing `exec`; the rail stays read-only.
- **WHEN** each mode, state and egress, also absent, invalid and with hostile reasons, at several widths; valid and invalid forms of `exec` and of place; the real guard mounted; the sidebar's text and bent copies; and the real rail in `tools/tui-test.sh`.
- **THEN** each row and segment says its own without moving the `guard` row, each bent copy gives a violation, and clicks or keys in the rail change no file.
- Code: `toolbox/gekko-panel.ts` `buildPanelState`, `parsePanelState`, `renderBar`, `PanelIo.execMode`; `toolbox/gekko-sidebar.mjs`
- Limit: the sidebar contract is a regex: it does not see a dynamically built path; its guarantee is that it imports only `fs`, `path` and `gekko-panel.ts`.
  It holds for that process: the model has `bash` on the host and can rewrite `panel.json` (REQ-TUI-020).
  At 36 columns a long reason is trimmed.

### REQ-TUI-030 — The remaining time of each technique with an active authorization shows in `/gekko-policy`, `/gekko-panel` and the TECHNIQUES card, without adding rows
`remainingLabel(until, now)` MUST give `<m>m` below 60 minutes, `<h>h` or `<h>h<m>m` from one hour (minutes rounded up, minimum `1m`), `>999h` above 999 hours and `sesión` for `until >= Number.MAX_SAFE_INTEGER`.
`techniqueBoard` MUST append ` · <remaining>` (of the longest active authorization) to each technique with an active authorization, with or without its own target and whatever the symbol (`✓` auto, `?` ask), and nothing to one without or expired.
`policyRows` MUST carry `remaining` only on a checked active row and `policyOverlayBody` MUST draw it as `[x] <technique> · <remaining>`.
`panelDetailLines` and the TECHNIQUES card (`buildPanelState`) MUST carry it in the row label; the card summary MUST stay just the names, and the suffix MUST NOT add rows (one per technique, within `ROW_CAP.tecnicas = 10`, today 9) nor make any rail line exceed the width.
- **WHEN** `remainingLabel` at the edges (1 ms, 59 min, 59 min + 1 ms, 3 h, 5000 h, session); `techniqueBoard` in AGGRESSIVE and DEFAULT with authorizations of 37 min, session, another IP at 125 min, 90 s, 4 h and an expired one; `policyRows` and `policyOverlayBody` with those authorizations; `panelDetailLines`; `buildPanelState` and `renderRail` at 24, 36 and 60 columns with the card open; and the real guard overlay after toggling with different durations.
- **THEN** `37m`, `sesión`, `2h5m`, `2m`, `4h`, `1m`, `59m`, `1h`, `3h`, `>999h`; the expired and the missing ones without suffix; 9 card rows, no `+N más`, no line wider than 24, 36 or 60 cells; the overlay shows `[x] … · 1h30m`, `· sesión` and `· 8h` for what was ticked with 90 min, session and bruteforce in session.
- Code: `toolbox/gekko-panel.ts` `remainingLabel`, `techniqueBoard`, `techniqueCard`, `policyRows`, `policyOverlayBody`, `panelDetailLines`, `ROW_CAP`
- Limit: the remaining time is computed on each draw with the drawer's clock (the rail repaints every 2 s, so it can lag up to 2 s); only the text is published, not `until`.
  An authorization given with `/gekko-auth` for an IP shows the same (`(10.0.0.1) · 2h5m`) even though it is not an overlay checkbox.

### REQ-TUI-031 — Shared frame for Policy, Summary and Preferences
The three overlays MUST share the frame geometry, colour roles and header/footer position.
Policy MUST show the out-of-scope block notice untruncated at 54 or more columns.
In `NO_COLOR` mode the frame MUST be drawn without ANSI sequences.
Preferences' clickable zones MUST match the visible content and the preview MUST use the chosen theme's palette.
- **WHEN** the three overlays are drawn with a shared palette at 54 and 76 columns in 24 rows, again in `NO_COLOR`, and Preferences is drawn with pending changes at 46 columns.
- **THEN** all three keep a full border and show their shortcuts; Policy keeps the full notice and the monochrome version keeps the structure; in Preferences the button zones match their labels and field zones stay outside the options.
- Code: `toolbox/gekko-panel.ts` `renderPolicyOverlay`, `renderSummaryOverlay`, `renderPreferencesOverlay`
- Limit: the selftest checks the pure render and resulting coordinates; the final width depends on the terminal.

### REQ-TUI-032 — Shared background in the tmux console, tmux status line hidden by default and the F2 focus line
Pi's console launched inside tmux and GEKKO's bars MUST share the chosen appearance's background, and the `tmuxStatus` preference MUST be `Oculta` (hidden) by default from the start of the session.
The focus line MUST say "Panel activo" in text and respect `Sin color`.
The launcher MUST restore the Pi pane's previous styles and the previous tmux `status` state on exit, and the preview MUST respect `GEKKO_TMUX_THEME=0`.
- **WHEN** Dark, Light, Violet and No-colour are selected and F2 is drawn at 80 columns.
- **THEN** F2's background matches the console and the shortcut bar, and the text identifies the focus in every theme.
- **WHEN** a pending workspace is opened in tmux with Violet saved and is activated without restarting.
- **THEN** the pane keeps the chosen background on activation and recovers the previous style on exit.
- Code: `toolbox/gekko-panel.ts` `renderPanelFocusBar`, `tmuxConsoleStyle`; `toolbox/gekko-guard.ts` `applyConsoleAppearance`; `tools/pi-hitl.sh`
- Limit: the selftest verifies the palette and pure render; the console style affects Pi's pane inside tmux, and elements Pi paints with their own background keep their styles.

### REQ-TUI-033 — Framed rail sections without losing the GUARD card
The `Secciones` preference (`Planas` | `Cajas`, default `Cajas`) MUST draw each card as a box `╭─ ▾ TITLE … ╮`, `│ … │`, `╰─╯` with the own role `box`, without inheriting Pi's `border`.
The fold hit MUST fall on the top border of each box and no line MUST exceed the requested width or height.
With a panel under 16 usable cells, when the boxes do not fit even when folding, or with a state without `prefs` (a legacy `panel.json`), the rail MUST draw exactly what `Planas` draws (same folding, header and hits): never a cut box, and the GUARD card always visible.
Saved preferences without `sections` MUST validate and take the default value.
With `Cajas`, if the cards do not fit, the rail MUST first remove the blank lines between boxes and, after folding, MUST reopen the cards that fit in the free space, first the chosen one (`ui.cursor`) and never one the operator folded.
- **WHEN** AGGRESSIVE mode with the eight techniques ticked, at 40×40, with the cursor on TÉCNICAS or on GUARD.
- **THEN** the chosen TÉCNICAS stays open with every technique ticked, GUARD stays open, and SCOPE is not left folded with free room below.
- `Planas` MUST draw exactly what it drew before this preference.
- **WHEN** the test state is drawn with `Cajas` at 46×55, 34×40, 60×24 and 46×12, without color, at 12 columns, and with `Planas`.
- **THEN** the boxes open and close aligned, the hits match the top borders, without color no color SGR is emitted, at 46×12 and 12 columns the rail is flat with GUARD, and `Planas` is byte-identical.
- Code: `toolbox/gekko-panel.ts` `renderRail`, `toolbox/panel/rail.ts`
- Limit: the selftest verifies the pure render.
  The glyphs `╭ ╮ ╰ ╯ │ ─` are assumed to be 1 cell wide, like `▾ ▸`.

### REQ-TUI-034 — The TUI in English or Spanish, with the same security meaning
The `Idioma` preference (`Español` | `English`) MUST apply instantly to overlays, bars and the side panel, and cancelling MUST restore the previous value.
Lite defaults to `English` when no appearance file exists; an otherwise valid file saved without the key keeps `Español`, and the choice is saved with the other appearance preferences.
In English the GUARD card, the policy and the execution mode MUST keep the same rows and states as in Spanish.
The published state, the guard's decisions and what the model receives MUST NOT depend on the language.
Values inserted into a text and SCOPE targets MUST be shown literally.
If any of the expected catalogs is missing or damaged, the whole interface MUST stay in Spanish, with no mixing and no startup failure.
An `appearance.json` that the guard's validator rejects, including an incomplete one or one over 1024 bytes, MUST NOT activate English.
When Pi opens, every extension MUST register its commands in the saved language, including those that load before the guard.
- **WHEN** a file without the key, with a foreign value, incomplete or oversized is validated; an incomplete or damaged set of catalogs is loaded; preferences, panel and bar are drawn in both languages; and a target equals a fixed word of the catalog.
- **THEN** a valid legacy file without the key rules Spanish and the invalid ones do not activate English; the failure of any catalog leaves the whole interface in Spanish; in English only the fixed texts change, with the same rows and published state, and the target appears literally.
- Code: `toolbox/panel/i18n.ts` `language`, `setLanguage`, `loadLanguage`, `t`; `toolbox/panel/appearance-schema.ts`; `toolbox/panel/en-panel.json`, `en-guard.json`, `en-workspace.json`
- Limit: with Pi open, command descriptions change with `/reload`.
  That the language rules at startup was checked in a real Pi, not in the selftest.
  Messages shared between operator and model stay in Spanish.

### REQ-TUI-035 — Ctrl+Z does not suspend Pi
In the TUI, the guard MUST consume Ctrl+Z before Pi receives it, in the classic, kitty and `modifyOtherKeys` formats, and MUST let every other key through: Pi binds that key to stopping its whole process group and, under the launcher, `fg` does not bring it back.
`tools/pi-hitl.sh` MUST cover the startup, before Pi reads the keyboard in raw mode: on the tmux path with a tty it saves the state (`stty -g`), applies `stty susp undef` right before running Pi and restores it after.
- **WHEN** the real `session_start` handler receives a TUI and its input listener gets Ctrl+Z in each format and other keys; and the text contract reads `tools/pi-hitl.sh`.
- **THEN** only Ctrl+Z is consumed, and the launcher wraps Pi's launch between saving and restoring the tty.
- Code: `toolbox/guard/tui-host.ts` `isCtrlZ`; `tools/pi-hitl.sh`; cases in `toolbox/gekko-guard-selftest.ts` and `toolbox/gekko-panel-selftest.ts`
- Limit: that Pi stays alive was checked in a real Pi, not in the selftest. A `SIGTSTP` sent from outside still stops it.
