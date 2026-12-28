# Reports

[Trust boundary and rules](../SECURITY-GUARDRAILS-SPEC.md)

Cases run with `python3 .claude/tools/findings_web.py selftest` (lines `ok REQ-RPT-…`), except REQ-RPT-013 (workspace selftest) and REQ-RPT-113 (`.claude/tools/findings_selftest.py`).
The module serves one root (`<root>/engagements/*`) on `127.0.0.1`; cases use a temporary root and a free port.
The module opens a single outgoing connection, to the Provider, and only inside a «preguntar» POST (REQ-RPT-028); the chat cases use a local fake Provider.
Labels in «…» are the Spanish source keys of the interface catalog; the interface shows them in English by default, with Spanish selectable (REQ-RPT-115).
Retired ids are not reused: 003, 005, 015 and 016 moved to 004 and 007; 017 to 007; 045 to 021; 046 to 056; 057 to 050, 055 and 105; 063 to 055 and 062; 074 to 050; 095 to 096; 097 to 058 and 098; 100 to 007; 103 to 102; 104 (the web template editor) was removed.
Rules that were presentation only keep their cases under the `UI` label.

### REQ-RPT-001 — Workspace index: same rule as the launcher's menu, without findings data and without a restart
The index MUST list each directory of `<root>/engagements/` that has `scope.txt`, whose name meets the rule of REQ-WS-001 and whose real path falls inside `engagements/`, in a row with its name, criticals, highs, to validate (status `needs_validation`), confirmed/total and the age of the last change (the exact UTC date in the `title`), and MUST NOT show the title, target or evidence of any finding.
With `?q=` it MUST keep only the workspaces whose name contains that text, case-insensitively, and with `?pendientes=1` only those with a finding to validate; the searched text MUST come out escaped.
The index MUST reload itself every 15 s except with an active search, and MUST NOT carry a script.
When the installation is in progress, PostgreSQL is unreachable, a cutover was left incomplete or a workspace waits for activation, the index MUST tell those causes apart, query the general state once per request, mark counts that could not be read with «—» and compute only from the records it read; an active empty record keeps its zeros.
When the general diagnostic allows activating the pending workspace, its row MUST offer «Migrar ahora» with an accessible name.
The per-workspace review, without JavaScript or auto-reload, MUST tell an absent record from an empty JSONL, report the amount and whether the copy is kept, and let the operator go back without effects.
The name rule MUST accept and reject the same as `validWorkspaceName`.
A workspace created or deleted while the module is up MUST show on the next load.
- **WHEN** a root with valid workspaces (one without `findings.jsonl`), a directory without `scope.txt`, one with an invalid name and a symbolic link that leaves `engagements/`; the index is requested; a workspace is created and deleted between requests; and the name rule is compared with `validWorkspaceName` (via node) over a list of test names.
- **THEN** only the valid ones appear, the one without a ledger with zeros, and no canary of title, target or evidence; a search by part of the name leaves only that row and drops the reload; «Solo con pendientes» leaves only the workspace with a finding to validate; a hostile search text comes out escaped and returns no rows; the new workspace appears and the deleted one disappears (its addresses give 404); both rules agree over the whole list.
- Limit: the index shows the names and counts of every engagement of the root together.
- Limit: without script, the 15 s reload erases a search text that was not submitted yet.
- Limit: criticals and highs count every status, refuted too, like the panel (REQ-RPT-004).
- Limit: the rule comparison covers the test list, not every possible name.
- Limit: one root per process; another worktree is another root.

### REQ-RPT-002 — Each page shows findings of a single workspace
The list, the search and the detail of a workspace MUST NOT contain any data from another's ledger.
- **WHEN** two workspaces with different canaries in each field; the list, a search with the other's canary and a detail of each one are requested.
- **THEN** no response of a workspace contains a canary of the other; the search for the foreign canary returns no rows.

### REQ-RPT-004 — Faithful status: the unknown, the broken and the uncorroborated look like what they are
A status that is not exactly a known one MUST show as `estado desconocido: «<value>»`, and a severity that is not as `severidad desconocida: «<value>»`; a row without status MUST say «sin estado»; none of them MUST carry the confirmed mark or count.
A `confirmed` row without `corroboration` (or with only Cc/Cf characters, the `_blank` rule) MUST be marked «sin corroboración» in the list and in the detail.
For each bad line (REQ-LED-004) the list MUST warn with its number and a fixed diagnostic without reproducing the content, and MUST keep showing the other rows.
The statuses the module knows MUST be those of `FINDING_STATUSES`, and confirmed/total MUST match `countFindings` over the same file.
Criticals and highs MUST count only the exact severity.
No search or filter MUST change the counters; a status filter that is not exactly one of `STATUSES` MUST mean «Todos».
In the detail, severity, status and warnings (blocker, no corroboration, broken lines with their number) MUST stay outside the sections that collapse.
- **WHEN** a ledger with a row of status `weird`, rows with status `"confirmed "` (trailing space), `["confirmed"]` and `"Confirmed"`, one without status, a confirmed one without corroboration, a confirmed one with it and six bad lines (broken text, `42`, `[]`, `null`, one with `NaN` and one with a loose `\r` between two objects).
- **THEN** rows of unknown status say `estado desconocido`, do not carry the confirmed class and do not count as confirmed; the one without status says «sin estado»; only the uncorroborated one carries «sin corroboración», in list and detail; there is one warning per bad line with its number and diagnostic; the valid rows stay in the list.
- Limit: «sin corroboración» checks that the field exists and is not blank, not its content.
- Limit: the uncorroborated row still counts in confirmed/total, like the panel.
- Limit: known statuses show with the ledger word (`confirmed`, `needs_validation`), untranslated.
- Limit: a hand-written `remediated` row without a retest note stays out of the report with the reason «sin nota de nueva prueba» (`report_gap`).

### REQ-RPT-006 — Detail: every field of the row, «—» for the absent, 404 for what does not exist, and an anomalous row does not take the page down
The detail MUST show every field of the row, with «—» for the absent: also the steps as a list, «Deriva de» linked to its parent or with the cause if it does not resolve (REQ-RPT-082), and «Técnica» or «valor no válido» (REQ-LED-015).
Each screenshot MUST show with its sha256, state, time and escaped caption, expandable; one that is absent, altered or removed is reported as such and never comes out as an image.
Evidence files belong to REQ-RPT-086 and REQ-RPT-087.
A finding or workspace that does not exist MUST give 404.
A row with unexpected types or extreme nesting MUST NOT take down the list, the detail or the index: if it cannot be drawn it comes out as a warning with its line number, in the list and in its detail with 200.
A file date out of range MUST show as «—», and the `<title>` MUST be fixed text plus the workspace.
Multi-line texts keep their line breaks.
- **WHEN** complete, minimal, mixed-type and nested rows; non-existent and non-numeric addresses; absurd lines; and a forced failure while drawing.
- **THEN** each value or its warning appears, the other rows stay and what does not exist gives 404.
- Limit: rows are addressed by ledger line, not by id.
- Limit: the workspace name and the search stay in the browser history.

### REQ-RPT-007 — Escaped content and no resources from other origins
Every value of the ledger, a draft, a session, an evidence file or the Provider MUST come out as escaped text, with controls, U+061C and U+E0000–U+E007F as U+FFFD and with no invisible or direction characters; it MUST NOT define tags, attributes or link targets.
That applies to fragments too.
Every response MUST carry a CSP that forbids scripts and resources from other origins, with `font-src data:`, `img-src 'self' data:` and the exact sha256 of each `<style>` served; only REQ-RPT-071 adds `script-src` and only REQ-RPT-054 adds `connect-src`.
The page CSS MUST be chosen only by the route, from a fixed table.
Only two external navigations MUST exist: in the reading sheet, `https://www.cve.org/CVERecord?id=` with a fully validated CVE (REQ-LED-001), with `target="_blank"`, `rel="noopener noreferrer"` and `referrerpolicy="no-referrer"`; and the links of a KB entry (REQ-RPT-091).
The server never queries the registry and the sheet sends `X-DNS-Prefetch-Control: off`.
`<img>` elements MUST be only the fixed forms of `ALLOWED_IMG`: brand, client logo, a gallery capture by hash and a report capture, with clean bytes and no row value in their attributes except the validated hash.
`<svg>` elements MUST be only the module's own: the sprite icons and the drawings of «Mapa» and «Grafo».
`markdown` prose MUST come out only with the fixed tags of the re-emitter (REQ-RPT-101).
No tag MUST carry event attributes or `style`.
An invalid filter MUST NOT be reflected.
The tab icon MUST be inline as `data:`; there is no icon route.
- **WHEN** tags, quotes, `javascript:`, ANSI, bidi and invisibles in every field of a row, comment, edit, brand and evidence; all pages and the headers of each response, error ones included.
- **THEN** nothing hostile stays inside a tag, no element appears outside the fixed forms and only a valid CVE links to the registry.
- Limit: it tests those values in those fields, not "any XSS", and no browser takes part in the gate.
- Limit: homoglyphs pass.
- Limit: the search repeats escaped what the operator typed.
- Limit: `evidence.output` is shown as it is: a secret stored there is visible.

### REQ-RPT-008 — Authorized web writes and their access functions
Only these POSTs MUST write, each through its own function; the other routes and methods do not write (404 or 405):
- Individual migration through `POST /w/<name>/migrar`. Only `post_migration` calls `cut.activate`. It requires the local user, exact Host and Origin, a bounded URL-encoded form, explicit confirmation and an action ticket, and workspace and review with no omitted, duplicated or extra fields. The review is rebuilt under lock (REQ-LED-028). A verified success returns 303 to the index. A conflict returns 409 without paths, data or secrets, with an option to review.
- status: `set_row` or `set_evidence` only from `post_state`; it changes `status`, `corroboration`, `blocker`, `retest`, `refutation`, `updated` and the screenshots with their caption, nothing else;
- chat: `set_fields` only from apply and undo (`summary`, `impact`, `remediation`, `updated`), and its history;
- edit: `set_fields` with `EDIT_FIELDS` only from `post_edit`; the score is derived by `findings.py`;
- comments: `comment_add|edit|delete` only from `post_comment`, never to the ledger;
- draft, chosen brand, client logo and template copies: their `findings_pkg` functions, never to the ledger;
- Adjuntos: `gallery_upload` only from `post_gallery` and `post_capture`, and `gallery_delete` only from `post_gallery_delete`;
- hypothesis: `add_row(web=True)` only from `post_hypothesis`;
- library: `save_library_many` only from `post_save_finding` and `import_sysreptor`, `save_library_entry` and `_delete_saved` only from `post_entry`, and `append_retention` only from `post_save_finding`;
- outside `engagements/`: besides the library, the brands (REQ-RPT-072), the pinned template copies (REQ-RPT-105) and a new file of the KB inbox (REQ-RPT-093).
`/barra` and `/tema` MUST set only their cookie; fragments and every GET route MUST NOT write.
The module MUST NOT reference `_save`, `_locked`, `cmd_add` or `cmd_set`, nor name the comments file.
Creating a hypothesis MUST require `title`, `severity`, `target`, `artifact` and `quote`, with the last two empty at the start, and check that the quote of one line is literally in a regular file of the workspace (REQ-LED-012, REQ-LED-016); the row is born as `hypothesis`.
Every read of the ledger MUST open it with `O_NOFOLLOW | O_NONBLOCK`, check with `fstat` that it is regular and read only from that descriptor; above `LEDGER_MAX_BYTES` it shows no rows nor reads more than one extra byte, and actions and downloads give 409.
The ledger fingerprint MUST be computed over exactly the bytes that were parsed.
- **WHEN** every method on every route, with the tree compared before and after; the AST inspection of each caller; a ledger replaced by a link, FIFO or socket, over the cap or growing while it is read; valid, unreadable, control-character or inexact-quote evidence.
- **THEN** each writer has exactly its callers, a non-regular ledger gives 409 without touching the link or its target and without hanging, and invalid evidence gives 422 without disclosing bytes or paths.
- Limit: outside the migration, a hard link of the same UID is not detected, and `O_NOFOLLOW` only protects the last component.
- Limit: races are simulated in the test.
- Limit: the module also writes traces to `<root>/.gekko-state/report.log`.

### REQ-RPT-018 — The web applies the same rules as `set` and keeps the rejected text
The web action MUST share `set_row` with the command and accept or reject the same on status, corroboration, blocker, retest (REQ-LED-011) and unique id.
A rule rejection MUST be 422 in Spanish (the module's message language), say what is missing and that nothing was saved, and keep what was typed; the page keeps showing the saved status.
The body MUST be strict UTF-8, urlencoded or multipart, with the exact status of `STATUSES`; a required field, or `retest`, repeated is 400, and foreign fields are ignored.
`retest` is written only with target `remediated`.
A success MUST answer 303 to the sheet located by its id in the re-read ledger, or to the list if it is no longer there.
An empty field MUST keep the value, and the current one is shown as escaped text, never in an attribute; only after 409 or 422 is it filled with what was submitted.
Each field MUST have a label and a hint, and only CSS `:has()` shows the one of the chosen status; without `:has()` all are visible.
- **WHEN** web and CLI pairs over copies for each status, with empty, invisible, repeated and hostile fields and broken UTF-8.
- **THEN** both routes agree except in `updated`, and a rejection does not change a byte.
- Limit: corroboration and the retest note are only validated as text with something visible: they do not prove that it happened.
- Limit: emptying a field does not delete it.

### REQ-RPT-019 — The action requires an allowed origin, a valid ticket and a body within the limit
Every POST that writes or returns a fragment MUST pass in this order, and the first failure answers without writing:
1. Host and user (REQ-RPT-009): 403;
2. method and exact route: 405 and 404;
3. `Sec-Fetch-Site` absent or `same-origin` and, if present, an own `Origin` (REQ-RPT-084): 403;
4. size: 413 above `MAX_BODY` or the route's own cap (`DRAFT_MAX_BODY`, `BRAND_MAX_BODY`, `PDF_POST_MAX_BODY`, 20 MiB + 64 KiB for captures, 4 MiB + `MAX_BODY` to import into the library); the text parts of a multipart stay under `MAX_BODY`;
5. shape: strict UTF-8, fields from a closed list, not repeated and with a single action: 400;
6. existing workspace, line or entry: 404;
7. ticket: 403 if absent, false or from another form, and 400 where the `ficha` field is mandatory in the shape;
8. values (422) and freshness (409).
The ticket MUST be HMAC-SHA256 compared with `hmac.compare_digest`, with its own domain per form and bound to its object and the fingerprint seen: the row, the draft with its two fingerprints, the brand, or the library entry with different domains for edit and delete.
The status action MUST require `estado`, `corroboracion`, `bloqueo` and `visto`, and an editable row: unique id and an intact, regular ledger within `LEDGER_MAX_BYTES`; otherwise 409.
A file imported into the library with invalid JSON bytes MUST give 422; the hypothesis from the library only exists under a workspace.
`elegir` and `archivo` together with `editar` or `borrar` of a comment MUST give 400.
The destination after success MUST be built only from validated values.
- **WHEN** each POST route with foreign Host, user, site and origin; absent, false, other-object, other-form and current tickets; a body at the cap and above it; broken UTF-8, extra or repeated fields; non-existent methods and routes; a changed object or a non-editable ledger.
- **THEN** each case gives its code, no rejection writes, and the valid ticket works with and without `Sec-Fetch-Site`.
- Limit: the ticket lives in memory and is invalidated on restart.
- Limit: it is CSRF protection, not a human check: a process of the same UID can request the form and submit it.

### REQ-RPT-020 — The fingerprint prevents saving over a modified row
The form MUST include the full fingerprint of the row it showed; `post_state` MUST pass it to `set_row(expect=...)`. If the row changed, the response MUST be 409, must not write and must show the current values keeping the text typed. The 303 after a success and its reload MUST NOT resend the POST.
- **WHEN** the ledger changes after serving the form; the same form is submitted a second time; the success URL is opened repeatedly; and ten saves over different rows run at the same time as ten `findings.py add`, in three rounds.
- **THEN** a stale row receives 409 and keeps the ledger; a stale duplicate does not write again; the notice only appears if the current fingerprint matches; after concurrency all changes and additions remain and `findings.py list` exits 0.

### REQ-RPT-009 — Loopback only, `Host: 127.0.0.1:<port>` only and only the user running the module
The server MUST listen only on `127.0.0.1`.
A connection from another address, or whose owner, looked up by the exact source address and port, is not the module's UID or cannot be determined, MUST be closed on accept without reading a byte or creating a thread.
A `Host` that is not exactly `127.0.0.1:<port>`, `localhost` and `[::1]` included, MUST receive a fixed 403 with no data, workspace names or the header that identifies the module.
It applies to every route, also the PDF, fragments and capture.
The body MUST be read bounded by the cap of its route (REQ-RPT-019); a multipart body is only valid with `multipart/form-data` on the routes that accept it.
A negative `Content-Length` does not hang.
Routes that only write MUST give 404 to GET and 405 to other methods; `/marcas` does not exist.
- **WHEN** the real listener and another address of the machine; each `Host`; tables of own, foreign and malformed connections; a client at `127.0.0.2` using the port of a live connection; and a body with negative length.
- **THEN** only the same user with the exact `Host` is served, and the rest is closed or receives the 403 without canaries.
- Limit: rejecting a real other user was tested by hand, not in the gate.
- Limit: it depends on `/proc/net/tcp`: without it everything is rejected.
- Limit: there is no login: processes of the same user read and write, and so does whoever reaches a proxy of theirs that listens outside loopback (Burp, ZAP) or a rootless container with host network.
- Limit: a silent connection holds a thread for 10 s and a question to the Provider up to 240 s.

### REQ-RPT-084 — A foreign `Origin` is 403 on every POST route
Every POST route of the module (`/actualizar`, `/tema`, `/barra` and the per-workspace write routes) MUST answer a fixed 403, without writing or setting cookies, when the request carries an `Origin` header that is not exactly `http://127.0.0.1:<port>` (including `null`, `localhost` and another port), with or without `Sec-Fetch-Site`; a request without `Origin` MUST go on as before (`Sec-Fetch-Site` absent or `same-origin`, plus the card where the route asks for it). The check is in a single place of `respond`, after the `Sec-Fetch-Site` one. Every response MUST carry `Referrer-Policy: same-origin`: with `no-referrer` the browser sends `Origin: null` on the page's own forms and all of them would get 403. `POST /kb/agregar` is one of these routes: a foreign or `null` `Origin` gives 403 and nothing reaches the inbox.
- **WHEN** POST to `/tema`, `/barra`, `/actualizar` (without a card) and to a finding's status route (with a valid card), all without `Sec-Fetch-Site`, with: no `Origin`; the own `Origin`; `Origin: null`; `http://evil.example`; `http://localhost:<port>`; `http://127.0.0.1:1`; and `Origin: null` with `Sec-Fetch-Site: same-origin`.
- **THEN** the five foreign `Origin` give 403 without `Set-Cookie` and the status route does not change the ledger; without `Origin` and with the own one they answer as before (not 403; 303 on the status route). And `/`, `/w/<ws>/`, a finding's detail and a 404 say `Referrer-Policy: same-origin`.

### REQ-RPT-010 — Live fidelity: each load rereads the ledger
A change in a ledger MUST be seen on the next load without restarting; a ledger that does not exist or is deleted MUST be seen as «sin hallazgos» ("no findings").
- **WHEN** with the module up a row is added, its status is changed, the file is deleted and created again.
- **THEN** each load reflects the file at that moment; without a file the list says «sin hallazgos».

### REQ-RPT-011 — New code only on «Buscar actualizaciones», and only from the same origin
Every page MUST carry the button and, when the code on disk differs from the loaded one, MUST warn about it.
A POST to `/actualizar` MUST: with no changes, say it is up to date; with changes that compile, answer and replace the process with the new code on the same port, also if the new version adds or deletes files (the list is read from disk when pressed); with changes that do not compile, say so and keep running the loaded code.
The reload confirmation MUST require that the responding server belongs to the same root and serves the requested code fingerprint.
Without a POST the module MUST keep running the loaded code.
A POST with `Sec-Fetch-Site` present and different from `same-origin` MUST be rejected without changing code.
- **WHEN** the module runs from a copy of its code files (`CODE_FILES`) in a temporary directory: POST without changes; the copy is changed, one of its modules is deleted and it waits without pressing; POST with `Sec-Fetch-Site: cross-site`; valid POST; and a change that does not compile followed by a POST.
- **THEN** «up to date»; after the wait the version header is the old one and the page warns of new code; the other-origin POST gets 403 and the version does not change; after the valid POST the response arrives whole and within 5 s the version is the new one, with the same PID, even with a question hanging at the Provider; with the broken file the page says so and the version does not change.
- With an old expected fingerprint or a different root, the confirmation view reports the mismatch and does not declare it reloaded.
- Limit: it checks that the new code compiles, not that it starts: a file that compiles and fails at startup, a deleted module another still imports (or a malformed `static/` asset; assets are only checked for being readable) leaves the module down until the next launcher start.
- Limit: it downloads nothing.
- Limit: a browser that sends neither `Sec-Fetch-Site` nor `Origin` is not covered (a foreign `Origin` is 403, REQ-RPT-084); the worst that request achieves is that the module takes the code already on disk.
- Limit: the new-code warning is only seen by whoever opens a page.
- Limit: the warning and the check cover `findings_web.py`, `findings.py`, `sanitize_target_content.py`, `kb_manifest.py`, the `*.py` of `findings_pkg/` and `findings_web_pkg/` and every file of `findings_web_pkg/static/` (CSS, JS, fonts and logos the pages inline); they do not cover the rest that Python loads from that directory: a sibling `json.py` or a planted `__pycache__` is loaded on the next start without warning; whoever can write the checkout can already change any script the operator runs.

### REQ-RPT-012 — Coupling: `ensure` uses the module of its root and its user, brings one up if there is none and never adopts another
`ensure` MUST print the base URL and exit 0 when a process of the same UID that answers as the module of its same root listens on the port, without bringing up another; MUST bring it up detached, with a minimal environment, when nobody listens; and MUST exit ≠ 0 without a URL when the port is taken by another program, a module of another root or a process of another UID.
`ensure` MUST decide with the headers, without reading the response body.
Two simultaneous `ensure` MUST leave a single process.
`serve` MUST print the URL and free the port when interrupted.
The environment of `ensure` adds only `GEKKO_PG_PASSWORD`, the operational role's key, without which the module cannot read the ledger; never the administrator's or the LLM's.
Besides the detached start, only the POST of REQ-RPT-109 may ask the module for local processes of the PDF engine (REQ-RPT-110).
The service closes admission and waits for the bounded withdrawal of the PDF before exit or reload.
The other threads remain daemon threads.
- **WHEN** `ensure` without a module; a second `ensure` with the module up; `listener_uid` over test tables (own UID, other UID, nobody listening, other port, listening on `0.0.0.0`, a row not in listen state, two owners, malformed UID); a table in which whoever listens is of another UID even though it answers as the module; `ensure` with `GEKKO_LLM_KEY`, `GEKKO_PROVIDER_KEY`, `GEKKO_PG_ADMIN_PASSWORD` and `GEKKO_PG_PASSWORD` set in the environment and the reading of the environment of the process it brought up; two `ensure` at once over a free port; `ensure` with the port taken by a foreign server and by a module of another root; and `serve`, a second `serve` on the same port and an interruption.
- **THEN** URL and exit 0 with a new process; URL and exit 0 with the same PID; `listener_uid` returns the UID of whoever listens on `127.0.0.1:<port>` or `None`; the one of another UID is not adopted; the module's environment only carries `PATH`, `HOME`, `XDG_CONFIG_HOME` (without it the module and `findings.py render` would read different brand libraries; it is not a secret), `LANG`, `LC_*`, `TZ` and `GEKKO_PG_PASSWORD`; a single process and the same URL in both; exit ≠ 0 and nothing on stdout in both busy-port cases; the second `serve` exits 1 with one line and the port is free after the interruption.
- Limit: a process of the SAME user that takes the port first and imitates the header is adopted.
- Limit: whoever holds the port and delivers headers drop by drop can delay `ensure`, and with it the launcher start, up to the read cap (1 s per header line).
- Limit: the detached module stays up until `pkill -f 'findings_web.py serve'` or a machine reboot.
- Limit: a hand-launched `serve` inherits that shell's environment.

### REQ-RPT-013 — The launcher only publishes the URL of the module that `ensure` confirmed
`tools/pi-hitl.sh` MUST delete `GEKKO_REPORT_URL` before deciding, MUST call `ensure` only with a workspace and with `GEKKO_REPORT` different from `0`, and MUST export the variable only when `ensure` exited 0.
- **WHEN** the selftest reads `tools/pi-hitl.sh` and applies regular expressions over its text.
- **THEN** the `unset GEKKO_REPORT_URL`, the condition over the workspace and `GEKKO_REPORT`, the call to `findings_web.py ensure` and the export conditioned on its exit exist.

### REQ-RPT-014 — Settings: folded gear menu and light or dark theme, without JavaScript and without reflecting the cookie
Every page MUST carry a folded settings `<details>`, with a gear of accessible name «Ajustes», that contains «Buscar actualizaciones» and the theme, and works without JavaScript.
The theme class MUST come only from a cookie whose value is exactly `claro` or `oscuro`; any other value is ignored and MUST NOT appear in the response; without it the system preference applies.
`POST /tema` and `POST /barra` MUST set or delete their cookie (`SameSite=Strict`, `HttpOnly`, `Path=/`) and return only to an own route with a view (`safe_back`, up to 400 visible ASCII characters); otherwise to `/`.
A foreign origin gives 403.
Text, links and labels MUST have contrast ≥ 4.5:1 in both themes (`CONTRAST_PAIRS`), and the border of fields ≥ 3:1 in the light one.
The dark theme MUST declare `#090D0C`, `#121816`, `#F2F6F3` and accent `#C0F425`; the light one, background `#F6F8F5`, white cards and fields, canvas `#E5EAE5` and green `#315C14` for links and focus, with lime only as the primary button's background.
The font stacks MUST start with Space Grotesk and JetBrains Mono, with no external resources.
The colors of the downloads do not depend on the theme.
- **WHEN** each page without a cookie, with each theme and with hostile values; the POSTs with valid, hostile and other-site destinations; `GET /tema`; new code on disk; and the contrast computation.
- **THEN** each page carries a single menu, no hostile value is reflected or redirects outside, and every pair passes.
- Limit: contrast is computed over the declared colors, not over what is drawn.
- Limit: the cookie belongs to the host, not the port: another service on `127.0.0.1` can change it.
- Limit: without `Sec-Fetch-Site` or `Origin`, the worst is changing the theme or folding the bar.

### REQ-RPT-021 — Report page per workspace
The page `/w/<ws>/reporte` MUST use a single snapshot of `load_templates` per request and `included` to share the selection with the downloads.
No parameter MUST add statuses or exclude a corroborated confirmed row; an unknown parameter falls back to Document, English and Técnico.
It MUST show included and total, the confirmed rows without corroboration with id and link, and the excluded rows with their reason («Fuera del reporte (N)»).
The sheet MUST be `report_body_for` inline, without an iframe and also without JavaScript; it shares sections and data with `report_html`.
Statuses, provenance and downloads MUST stay outside the sheet.
With an unreadable or broken ledger it MUST warn, with no partial report and no download links; zero included is told apart from an empty ledger and from an error.
Without a valid Técnico template it MUST say so and show no preview, form or downloads, keeping the provenance and the excluded rows.
«Integridad y procedencia» MUST show in full the sha256 of ledger, draft, template, brand, client logo, Markdown and HTML, and say they belong to the saved draft when the page has unsaved values.
«Identidad» MUST say «Revisar» on a real blocker or a write rejection; the panel with a rejection or warning opens by itself.
An icon-only control MUST carry equal `aria-label` and `title`, from a fixed list of the module.
The fragment refresh (REQ-RPT-107) MUST replace only `div.preview` and keep the text, the focus and the retained downloads.
- **WHEN** the views and languages, their 409/422, corroborated, uncorroborated, unknown-status and empty rows, and a missing, broken or non-regular ledger.
- **THEN** only the included rows come out in the sheet, the excluded ones are explained and an invalid ledger delivers no partial body.
- Limit: a non-empty `corroboration` does not prove a second independent signal.
- Limit: the downloaded file leaves `engagements/` and its retention.
- Limit: `evidence.output` may contain secrets.

### REQ-RPT-022 — Downloads bound to the current ledger and without writing
The GET routes `/w/<workspace>/reporte.md`, `.html` and `.imprimir` MUST require `ledger=<sha256>` of the bytes read; if missing, invalid, changed or the ledger is broken/non-regular, they will answer 409 without a report. Markdown MUST be byte for byte `render_report` with the requested template, language and saved draft (without `--tipo`, it uses the legacy name without the type). The page additionally binds the template and, when a brand exists, the logo through their sha256 (REQ-RPT-050/057/058). The downloads use fixed MIME and `Content-Disposition` derived from the validated workspace, template and language, `nosniff`, `no-store` and the module's headers; they do not write to the workspace, open connections or read the chat history (REQ-RPT-033).
- **WHEN** the three formats are downloaded after opening the page, with absent/malformed/old digest and with a broken/non-regular ledger; methods other than GET, invalid Host/peer and content with URL and HTML in title, steps and KB are used; files and directories are compared before/after.
- **THEN** Markdown matches `render_md`/CLI and, outside fences and code spans, carries no `<`, `![` or `](`; headers do not reflect ledger content; the old digest and invalid ledger give 409 without a report; other methods give 405, invalid access fixed 403 and there are no writes or non-loopback connections.

### REQ-RPT-023 — Downloadable HTML, self-contained and without active content
The downloadable HTML MUST be self-contained and wrap `report_body_for`; its `<title>` uses the document's effective title (template text or value saved in the draft), not a fixed label per type. The internal CSP `default-src 'none'; style-src 'sha256-…'; img-src data:` MUST authorize only its own `<style>`. The document includes no scripts, links, `<img>` tags, imports or external resources; its only `data:` URL in CSS is the default placeholder logo or, if there is a `marca`, the clean validated PNG/JPEG bytes (REQ-RPT-052/058). All dynamic values go through `esc`.
- **WHEN** it is generated twice for both languages with the same hostile fields, URLs and invisibles.
- **THEN** both files are deterministic, keep the fields that exist and contain no active content or external resources; MIME and name are those defined by REQ-RPT-022.

### REQ-RPT-024 — Print view (PDF from the browser) with no active actions
«Exportar PDF» MUST open in another tab `GET /w/<ws>/reporte.imprimir`, which serves exactly the bytes of the `.html` without `Content-Disposition`; a change in ledger, draft, template or pin gives 409.
Its CSP MUST be `default-src 'none'; style-src 'sha256-…'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'`.
`GET /reporte.pdf` is 404 (REQ-RPT-109).
`PRINT_CSS`, inside the signed CSS, MUST declare A4, or Letter with `papel=carta` in the draft, numbering with `counter(page) " / " counter(pages)`, `print-color-adjust:exact` and breaks that do not split headings, cover, cards or rows.
The footer MUST carry the escaped classification, and no ledger, draft, brand or workspace text enters the CSS.
Each figure size MUST have its maximum height, and its CSS enters only if there are figures.
The paper MUST NOT change the Markdown, and with A4 the bytes are the baseline's.
The `.html` MUST NOT carry JavaScript, `style=`, iframes or external resources.
In the index, the name link MUST cover the whole row without JavaScript, with the focus visible on it, and a long value MUST wrap inside its cell.
- **WHEN** `.html` and `.imprimir` in each language and paper, with and without figures, and with hostile classification and brand.
- **THEN** both are byte-for-byte equal, the hash matches its CSS and nothing hostile leaves the text.
- Limit: the gate does not measure the printed look.
- Limit: Firefox does not support the counter in the margins, and the browser headers are controlled by the browser.
- Limit: a long finding can leave a gap on the previous page.

### REQ-RPT-025 — Each editable finding shows an «Asistente» panel that says what it will send, without JavaScript
The detail of an editable row MUST carry a `<details id="asistente" open>` panel with a POST form (`pregunta`, `visto`, `ficha`) and shortcuts that are its buttons; it works without JavaScript (REQ-RPT-071 only improves it).
The header MUST carry the title and a «listo» or «no disponible» pill.
It MUST always show a line saying how many fields and turns are sent, whether the evidence output goes, and to which `host:port`, scheme and model; never the key or the URL with credentials.
«Ver qué se envía», closed by default, MUST carry the list of fields, the tokens, the state of the evidence output (off by default) and the exact text the Provider will receive, byte by byte.
Without a Provider or with a non-editable row it MUST say why, with no form.
A row without a unique id carries no panel.
From 1280 px it MUST be foldable to a strip of 48 px or less, keeping its accessible name; below that, open does not fold, so as not to hide «← Volver al hallazgo».
The sheet MUST carry `.state-strip`, with the status or its warning, above the tabs.
- **WHEN** editable, non-editable and no-unique-id rows, with and without a Provider, evidence and previous turns, comparing the text with what a fake Provider receives.
- **THEN** the text is identical to what was received, with no key or full URL, and a form exists only when it can be sent.
- Limit: the gate looks at the HTML, not at the look or the tab order.

### REQ-RPT-026 — The request to the Provider is built by the server from the row; the browser only contributes the question
The request MUST be built on the server with the current ledger row and only these fields, in this order: `title`, `severity`, `status`, `target`, `summary`, `impact`, `remediation`, `repro`, `cvss`, `cwe`, `cve`, `kb`, `evidence.command`, `evidence.artifact`, `corroboration`, `blocker`, plus `evidence.output` only with the switch on. It MUST ignore `messages`, `system`, `findingId`, `summary`, `model` and any other browser field. It MUST NOT send another row, another workspace, the scope, the content of any artifact file (the path is text, it is not opened) or the evidence output with the switch off. The model MUST be the fixed one.
- **WHEN** an «ask» POST with extra fields (`messages`, `system`, `findingId`, `model`, a field value); a row with evidence output and artifact; the switch off and on; and what a fake Provider received is inspected.
- **THEN** only the listed fields travel, in order, from that row; the browser's fields change nothing; the artifact's path is not opened; the output travels only with the switch on; the browser does not choose the model.
- 2026-12-12 (a Provider serving another model answered 404 to the fixed id): before each question, inside «preguntar» and over the same pinned connection (REQ-RPT-028; if the Provider closes it, another one to the same address), `loaded_model` MUST ask `GET <base>/models` with the key only in `Authorization`, with a 5 s cap and at most 256 KiB, and ask for the model the Provider says it has loaded (`status.value == "loaded"`; `CHAT_MODEL` if it is among the loaded ones), if none says so the only one listed, and otherwise `CHAT_MODEL`; a name outside `CHAT_MODEL_RE`, an answer that is not JSON, a status other than 200 or a network failure MUST fall back to `CHAT_MODEL` without cutting the question. The page says «modelo: el que tenga cargado» ("model: whichever it has loaded"). Case: «before each question GET /models…».

### REQ-RPT-027 — Every row value reaches the Provider sanitized and inside a single fence; the question goes outside
Each value MUST go through the replacement of control characters by U+FFFD, then through `sanitize_counted` and end up inside a single `wrap_counted` fence; the previous turns MUST come back sanitized inside the same fence. The operator's question MUST go outside the fence. The page MUST show the count of neutralizations and MUST match the markers the Provider received. Before sanitizing, each value (and each previous turn) MUST be trimmed to `CHAT_VALUE_MAX` (16 KiB) and the whole to `CHAT_CONTEXT_MAX` (128 KiB), in the detail, in «ask» and in the rejection alike, and the page MUST announce «valores recortados: N» ("values trimmed: N"). The sanitizer's expressions MUST have every open stretch bounded (`{0,200}`), so that a hostile 1 MB row does not make the work quadratic.
- **WHEN** a row with false delimiters, system tags, role sequences, ESC and bidi in several fields and in a previous turn; what was received is compared with the page; and a hostile 1 MB row (unclosed openings, repeated `Contents of /`, long lists) in the detail and in «ask».
- **THEN** the Provider receives a single fence, with `[STRIPPED-DELIMITER]` markers and without controls; the question stays outside; the page's count equals that of the markers received; the 1 MB row is shown and asked in under 1 s, with the text sent bounded and «valores recortados» announced.

### REQ-RPT-028 — It only connects to the configured Provider, at a private-network address, and only inside «ask»
`provider_config` MUST read `.gekko-state/env` without executing it (no links, no FIFO, with a size cap), accept only well-formed `GEKKO_LLM_URL` and `GEKKO_PROVIDER_KEY` and reject the rest without showing the key. The Provider MUST be in 127/8, 10/8, 172.16/12, 192.168/16 or 100.64/10; IPv6 MUST be rejected; a name MUST be resolved once, judged by its address and the connection MUST be pinned to that address (the `Host` header keeps the URL's name). A 3xx response MUST be an error without connecting to the destination. No other route —GET, theme, update, status, apply, undo, clear— MUST open a socket or contact the Provider; outside the selftests, only `resolve_host`, `PinnedConnection` and `ask_provider` open or resolve connections (plus `probe` and `http_request`, for loopback use).
- **WHEN** valid environment files, with a link, FIFO, large, with shell syntax and without URL or key; URLs to 8.8.8.8, `[::1]`, 172.32.0.1 and to each allowed range; a Provider that answers 302; a name with two different resolutions; all routes without «ask» with a socket counter; and the module's AST.
- **THEN** the file is interpreted as data and the bad is rejected without the key; out-of-range addresses give 409 without opening a socket; the 302 does not connect to the destination; the name is resolved once and connected to that address; no other route opens a socket; only those three functions open connections and the module's docstring says so.

### REQ-RPT-029 — One question at a time, with explicit failures and cuts by time, size and absent browser
While a question is in progress any other (of any finding or workspace) and «Vaciar» ("Clear") MUST answer 409 without contacting the Provider, and the other pages MUST keep answering. Each failure (401, 500, 3xx, bad JSON, empty or huge response, drip-fed, hung, closed connection, absent environment, out-of-range address) MUST answer in Spanish, keep the question escaped, not save any turn or write anything and not come back as context of the next one. The caps: connection 5 s, inactivity 120 s, total 240 s, 4 MiB raw and 32 KiB of response. If the browser leaves, or the module updates or stops, the module MUST close the connection to the Provider within 2 s; what was received until then is saved as «detenido» ("stopped") without proposals.
- **WHEN** eleven failures with a fake Provider; two simultaneous questions and a «Vaciar» during a question; the browser closed mid-response; and an update with a hanging question.
- **THEN** each failure gives the status and the text in Spanish, without turns or writes; the simultaneous ones give 409 with a single connection to the Provider and the other pages answer in under 2 s; the connection is closed in 2 s and the partial stays «detenido» without a button; the update does not wait for the question.

### REQ-RPT-030 — The Provider's key only travels in the `Authorization` header
`GEKKO_PROVIDER_KEY` MUST be used only in the `Authorization` header of the request to the Provider. It MUST NOT appear in any response, page, header, history, ledger, module environment or `stderr`, not even on 401, 500 or a malformed key. (That the module's environment does not carry it is covered by REQ-RPT-012.)
- **WHEN** a real module (`serve`) with a canary key in `.gekko-state/env`, successful questions, 401 and 500, and a malformed key; the canary is searched in each response, the history, the ledger and `stderr`.
- **THEN** the canary only appears in the `Authorization` received by the fake Provider.

### REQ-RPT-031 — What the model says is untrusted text: only three fields and only with an acceptable value become a proposal
The response MUST be shown as escaped text (no script, image, event attribute, link, ESC or bidi). Only the blocks `[[PROPUESTA field]]…[[/PROPUESTA]]` that start on a line, name `summary`, `impact` or `remediation` and whose value passes `validate_field` MUST offer the «Aplicar» ("Apply") button; any other (`status`, `corroboration`, `blocker`, evidence, `severity`, `id`, `cvss`, `cwe`, unknown fields, an invisible value, a marker mid-line) MUST remain text. «Ya lo apliqué» ("I already applied it") (an informative link/button) MUST NOT change anything.
- **WHEN** responses with blocks of each field, empty/invisible values, mid-line markers and hostile HTML/ESC/bidi.
- **THEN** only the three fields with an acceptable value carry «Propuesta para» ("Proposal for") and a button; the rest is text; the hostile HTML comes out escaped and the anchors are the former ones.

### REQ-RPT-032 — Applying and undoing are operator actions, bound to the ticket, the proposal and the row seen
`POST /w/<ws>/f/<line>/chat/aplicar` and `/chat/deshacer` MUST go through the same order of denials as the other web routes (Host, peer, method, `Sec-Fetch-Site`, size, ticket) and through `chat_ticket`, bound to workspace, line, row seen, action and proposal, and with a domain of its own (`estado` / `chat`) that separates it from the status ticket: neither of the two MUST be valid on the other's route. Applying MUST write only the saved proposal's field and `updated` through `set_fields` with `expect` of the row seen, MUST ignore `valor`, `campo` and other fields of the request, MUST revalidate the value and MUST answer 409 (proposal available) if the row changed or 422 if the value no longer passes. Undoing MUST restore the previous value and, if the field did not exist, remove the key (`drop`); MUST reject with 409 if the row changed after applying, if it was already undone or if it was never applied. A previous value that `set` would not accept (empty, spaces, number, list) MUST be warned about, applied and not offer undo. Applying and `findings.py set --<field>` with the same value MUST coincide. Applying and adding rows at the same time MUST keep all the changes.
- **WHEN** crossed tickets (also a status one in the chat and a chat one, with a forged `visto`, in `/estado`); requests with `valor`/`campo`; a changed row; undoing in each state; odd previous values; invalid planted proposals; 24 values by both routes; 4 routes × 24 denials; and ten applications with ten simultaneous additions, three rounds.
- **THEN** the ticket of another proposal, of another action or of the other class gives 403; only the proposed field and `updated` change; 409/422 without writing; the two routes coincide in 24/24; each route denies in the right order without writing or contacting; no change is lost and `findings.py list` exits 0.

### REQ-RPT-033 — The report does not know the chat existed; the «vía chat» ("via chat") mark is only on the web
The report page, `render` and the three downloads MUST be byte for byte equal with and without history and MUST NOT mention it. The detail's section MUST show «vía chat · hora» ("via chat · time") next to each field whose current value was applied by the chat, and only that one; the mark MUST disappear after undoing or when another writer changes the field.
- **WHEN** a workspace with history applied, undone and changed by another writer; the report page, `render_md` and `.md`/`.html`/`.imprimir` are compared with and without history.
- **THEN** the bytes are identical and neither «vía chat» nor `.gekko-web` appears; the mark appears only in the current applied fields.

### REQ-RPT-034 — The history lives per finding under `.gekko-web/`, in 0600 files that are neither followed nor mixed
The history MUST be stored in `engagements/<ws>/.gekko-web/chat/<sha256(id)>.jsonl` (directories 0700, files 0600, opened with `web_open` without following links, without blocking and with `O_NOCTTY`, like `_read_regular`), one file per finding and workspace, without mixing and persistent after a restart; the index, the list and the report MUST NOT open it. A hard size cap MUST reject the question that does not fit («vacíala» ("empty it")) without contacting the Provider or deleting anything. «Vaciar» MUST delete only that finding's file. An invalid line MUST make the panel say so and refuse asking and applying, while «Vaciar» keeps working. A history file that is a symbolic link MUST NOT be followed, and «Vaciar» MUST remove the link and not its target. `.gitignore` MUST cover `engagements/*/.gekko-web/`. With `O_EXCL` requested by the caller, `web_open` MUST NOT open a file that already exists (`FileExistsError`), instead of falling back to opening it (the gallery writes each image only once).
- **WHEN** two findings of two workspaces with history and a restart; a history above the cap; «Vaciar»; an invalid line; a link file; and `git check-ignore` over a history path.
- **THEN** each finding has its 0600 file and is not mixed; the question that does not fit gives 409 «vacíala» without a connection to the Provider; «Vaciar» deletes only its own; the invalid line is warned about; the link is not followed and its target stays intact; the path is ignored (without a git checkout that case is warned as «skip» and does not count).

### REQ-RPT-035 — Comments in the detail: escaped, scriptless and bounded text
The detail MUST have a «Comentarios» ("Comments") section (native target `#comentarios`, without JavaScript) with the finding's current comments, their text escaped like the rest, `POST` forms with a ticket, and a large file rendered in bounded time. Comments MUST NOT enter the report.
- **WHEN** comments with HTML, invisibles and ANSI; a file near the cap (6000 events); detail without comments; a hostile 1 MiB file of `\n` (a million bad lines).
- **THEN** no tag or invisible character comes out of the text; the page answers in under 3 s; without comments it says «Aún no hay comentarios» ("There are no comments yet"); with the hostile file the page weighs under 200 KB, answers in under 10 s and names the first bad lines and the total (1048576), not all of them.

### REQ-RPT-036 — Comment: own ticket, one submission writes once and a broken file does not allow writing
`POST /w/<ws>/f/<line>/comentario` MUST follow the order of checks of REQ-RPT-019 (Host, method, `Sec-Fetch-Site`, 413, UTF-8/fields 400, existence 404, linked 409, ticket 403, editable 409). The ticket MUST have its own domain (`comentario-nuevo` for adding, `comentario` bound to id, fingerprint and action for editing/deleting). With the comments file broken or unreadable there is no form and a forged submission MUST be 409. A finding whose id is not UTF-8 encodable MUST NOT give 500 or leave a comment written (REQ-LED-009).
- **WHEN** add, edit, delete; the same form twice; tickets of another domain, comment or action; nonexistent comment; broken file or link; a ledger with id `F-\udc80`.
- **THEN** 303 to `#comentarios`; the double submission writes once; crossed ticket 403; nonexistent 404; broken file 409 without writing.

### REQ-RPT-037 — Comments change no report
The index, the list, the report and `.md`/`.html`/`.imprimir` MUST be byte-for-byte identical with and without comments and NOT carry their text.
- **WHEN** the same pages before and after commenting.
- **THEN** the bytes are equal.

### REQ-RPT-038 — Editing: `?editar=1` mode without JavaScript, only if the row is editable
The detail MUST offer «Editar» only if the row is editable; `?editar=1` on another one MUST show the reason and no form.
The POST form MUST carry with their values `resumen`, `impacto`, `remediacion`, `cwe`, `cve`, `referencias`, `plazo`, the vector and the justification, and work without JavaScript.
«Cancelar» and «Guardar» MUST be on top, where «Editar» was, and at the bottom; the first submit of the form is «Guardar», so Enter saves.
Edit, cancel and save MUST keep the tab with JavaScript, from a fixed list of fragments; without it the view goes back to Resumen.
«Rellenar desde la biblioteca» MUST link to `/w/<ws>/biblioteca?para=<line>`, whose only action per entry is the GET `?editar=1&biblioteca=<id>`; an invalid id is ignored without being reflected.
`fill_values` MUST repeat the guard with the current scope (REQ-RPT-094): a match is 409; otherwise it proposes only empty fields, marked as unsaved, and says which ones it kept.
That GET does not write.
- **WHEN** GET on editable rows, repeated rows and a broken ledger, and with valid entries, invalid ones and ones carrying engagement data.
- **THEN** only the editable rows have a form, with their values or the proposals in empty fields.
- Limit: the reason for a non-editable row speaks of «estado» in editing too.

### REQ-RPT-039 — `POST …/editar`: same checks and same rules as `findings.py set`
The route MUST apply REQ-RPT-019 with an `editar` ticket bound to workspace, line and fingerprint, write only through `set_fields` with `EDIT_FIELDS`, accept and reject the same as `set` and keep the rejected text.
A field the operator did not touch MUST NOT be rewritten: what was sent is compared with what the page showed, with controls as U+FFFD, surrogates as `?` and without line breaks in one-line fields; the others stay byte for byte equal.
Hostile text MUST be stored as it is and come out escaped.
What the library proposed MUST persist only with this «Guardar»; title, severity, status, target and evidence do not change.
The status radios MUST show labels in Spanish (the module's message language), «Remediado» included, and send the ledger values; the retest field shows only with `:has()`.
The saved notice MUST fade without JavaScript and give the date with its time zone.
- **WHEN** web and CLI pairs; foreign tickets, methods and origins; hostile text; and rows with ANSI, `\r\n`, invisibles and surrogates of which a single field is edited.
- **THEN** web and CLI agree, the foreign ones are 403 and the untouched fields do not change.
- Limit: neither web nor CLI deletes a field: emptying it is 422.

### REQ-RPT-040 — Concurrent editing: a changed row is 409 and a double submission writes once
A save with `visto` different from the current fingerprint MUST be 409 without writing, showing the operator's text next to the current value (also the CVSS vector) with the new fingerprint; the same form submitted twice MUST write once; with no changes, 303 without writing. The form MUST carry the fingerprint of what it showed in each field (`orig_*`, which survives the 409 and «Calcular» ("Calculate")) and the save MUST apply only the fields that differ from that fingerprint: resubmitting after a 409 does not revert what another writer changed in a field the operator did not touch.
- **WHEN** `findings.py set` between opening and saving; the same submission twice; after a 409, the resubmission of the returned form when the other writer changed `impact` (and, in another row, the vector) and the operator only changed `cwe`.
- **THEN** 409 with «Ahora en el ledger» ("Now in the ledger") (also for the vector); a single change in the ledger; after the resubmission the `cwe` is the operator's and the `impact` and the vector are the other writer's.

### REQ-RPT-041 — CVSS in editing: the server computes, the metrics and the vector do not compete
«Calcular» MUST redraw without writing and with the same ledger. A written vector and touched metrics at the same time MUST be 422; partial metrics, 422; a vector of another version, 422. The severity MUST NOT be written; if the band does not match, the page warns about it. An already stored vector that is not valid (hand-written row) MUST NOT prevent editing another field or be rewritten: only a vector the operator changed is validated.
- **WHEN** written vector, complete radios, both, partial, v3.0; calculate; a row with `cvss_vector: "garbage"` of which only `cwe` is edited, and another edit that writes an invalid vector.
- **THEN** 200/422 depending on the case and the ledger's sha256 does not change on rejections or when calculating; the `cwe` edit saves and leaves `garbage` as it was; the invalid written vector is 422.

### REQ-RPT-042 — Edit and comment writes: a linked workspace is 409 and concurrency loses nothing
Edit and comment MUST answer 409 if the workspace directory is a link, without touching the target; 10 edits, 10 web comments and 10 from the CLI at once MUST all remain, with `list` and `comment list` at 0.
- **WHEN** workspace linked to another; 30 simultaneous writes in three rounds.
- **THEN** 409 and the other workspace intact; everything is there and the file is read whole.

### REQ-RPT-047 — Executive report: cover, count, table and impact, never evidence
The Executive MUST carry only the cover and the draft's Summary/Scope/Limitations/Recommendations, the count by severity of the included, a table id/title/severity/target and, per finding, title, severity and `impact` from the ledger; it MUST NOT carry `evidence` (command, artifact, output), `repro`, `corroboration`, `summary` or `remediation` in any format (Markdown, HTML, print view).
- **WHEN** rows with canaries in `evidence.command`, `evidence.artifact`, `evidence.output`, `repro`, `corroboration`, `summary` and `remediation`, and a title with `|`, backticks and `## `; the Executive in the three formats and the two languages.
- **THEN** no canary appears; there is one table row and one `### ` per included (four cells per row with the GFM rule) and the hostile title creates no headings; without included it says there are no findings and draws no table.

### REQ-RPT-048 — Drafts: one file per template and workspace, written only by the module with ticket and fingerprint
The draft of each template MUST live in `engagements/<ws>/.gekko-web/borradores/<name>.json` (regular, `0600`, folder `0700`, links not followed, gitignored); it is presentation and MUST NOT enter the ledger.
`POST /w/<ws>/reporte/borrador` MUST apply the defences of REQ-RPT-019 in their order, with a ticket bound to workspace, template and seen sha256, and the `DRAFT_MAX_BODY` cap.
It MUST accept only the fields the template declares (up to `DRAFT_MAX_KEYS`, of `DRAFT_FIELD_MAX` bytes each; the six cover fields on one line) and the presentation keys `idioma`, `tamanos`, `orden`, `papel`, `marca`, `ocultar_artefactos` and `ocultar_logo`, each with its closed list; anything else is `invalid_draft` naming the key.
The largest draft with all its keys MUST fit in `DRAFT_MAX_BYTES`, which comes from a formula.
A submission MUST carry exactly one button (`accion`, `elegir`, `mover`, `usar_papel`, `usar_vista`, `usar_artefactos` or `usar_logo`); none or two is 400.
Only `accion=guardar` and `accion=actualizar` MUST write, through a temporary file and `os.replace` under `flock` with a bounded wait; the others are a preview, with no downloads.
Saving one type MUST NOT change another type or another workspace, and MUST pin the copy of its template (REQ-RPT-105).
An old fingerprint MUST give 409 without writing, with what was sent kept and what is saved visible (text, sizes, order and paper).
`actualizar` MUST move the text to the current template; if a field with text no longer fits or the copy is wrong, it rejects without writing.
If the template changed and a field with text is no longer shown, every other action MUST give 409 and show that text read-only: no rejection loses text.
A size MUST refer to a screenshot of an included row or one cited in the submitted prose; otherwise 422.
An editorial table MUST respect `TABLE_MAX_COLS` and `TABLE_MAX_ROWS`, and the error names the line.
The format and language links MUST point to the report route, also after a preview.
- **WHEN** saving, previewing and resubmitting; absent, false or other-form tickets; invalid values or values at the cap; planted links, a foreign `flock`, a failure on replace and eight concurrent saves.
- **THEN** 303 on save, 200 without writing on preview, and 400, 403, 404, 405, 409, 413 or 422 as the case may be, with no orphan temporary files and without touching a link's target; of the concurrent ones, one wins.
- Limit: a draft may carry target data or the client's real name: it stays within the engagement's retention, and the download leaves it.
- Limit: the `flock` is advisory.
- Limit: there is no text merge.
- Limit: a link changed between check and open follows the limit of REQ-RPT-008.

### REQ-RPT-049 — `findings.py render --tipo` is the same projection as the web
The web `.md` MUST be byte for byte `findings.py render --tipo <name> [--borrador F] --lang L` with the same template, draft, language and workspace, also in section order, screenshots and brand.
Each page MUST compute Provenance and links from a single snapshot of templates and show the sha256 of ledger, draft, template, logo if there is a brand, `.md` and `.html`: those of the bytes of that request.
The order in `orden` MUST NOT add or remove sections, and the paper does not change the Markdown.
A draft that pins a copy MUST be drawn with it; an absent, altered or invalid copy or brand is an error with no output, never another one (REQ-RPT-105).
With a brand, the default author MUST be its name, unless the draft has `autor`.
- **WHEN** templates, languages and drafts with order, paper, brand, screenshots and pinned copy, through the web and through a subprocess; and `tools/report-test.sh` over real HTTP.
- **THEN** the `.md` files are identical and each hash identifies the downloaded file.
- Limit: a hand-edited draft that does not validate is projected nowhere.

### REQ-RPT-050 — Downloads bound to the ledger, draft and template version
Each download MUST use a single snapshot of templates and the pins `tipo`, `idioma`, `ledger`, `borrador` and `plantilla`; without a draft, the pin is `ninguno`.
If ledger, draft, template or the `logo=` pin do not match, or the draft, the chosen brand, the client logo or a screenshot fail, it MUST give 409 without a file; screenshots over the cap give it in `.html`, `.imprimir` and PDF.
In the GET formats, an absent `plantilla` MUST use the copy pinned by the draft, and an absent `logo` the snapshot's; the PDF requires all the pins (REQ-RPT-109).
An unknown `tipo` MUST give 404 on download and fall back to Técnico on the page.
The name MUST be `<ws>-reporte-<tipo>-<idioma>.<ext>`, or `<ws>-reporte-<idioma>.<ext>` without `tipo`.
The page MUST offer downloads only with a saved draft and no blocker; if there is one, it says «Exportación bloqueada» and its reason.
A rejected save says «Error al guardar», and what was not saved is said.
Header and footer texts MUST be escaped like the rest, on screen and in the download.
- **WHEN** current, old, malformed and absent hashes; unknown type; absent, invalid or non-regular draft; and a fixed workspace against its baseline.
- **THEN** 200 with the current one, 409 or 404 without a file otherwise, and the baseline bytes do not change.
- Limit: a pinned link stops serving when the file changes, and draft versions are not kept.
- Limit: the Provenance sha256 belong to the saved draft, not to the on-screen text.

### REQ-RPT-051 — Hostile content in ledger, draft and template texts
Ledger, draft and template values MUST come out escaped in page, preview and HTML.
In the `.md` they MUST stay inside spans or fences, or re-emitted by REQ-RPT-101 with a `markdown` template, and with the controls, invisibles and bidi of REQ-RPT-007 as U+FFFD; tab, line feed and carriage return remain.
A `.md` cell MUST carry every `|` of the value preceded by an odd number of backslashes, so that no value splits the cell.
A `cuadro` MUST split only on `\n`, normalize each cell to one line and keep the column count; the separator is generated by the module.
In the `grilla` sheet, the Walkthrough and `remediacion_plazo` the same MUST apply.
Lines starting with `#` MUST be only report headings.
No view or download MUST open a connection.
- **WHEN** the hostile corpus in every ledger, draft and template field, in each section type, language and format; cells with `|` and backslashes in every position, read as cmark-gfm and as marked; all under socket auditing.
- **THEN** there is no forged markup, link, image or heading, each row keeps its cells and normal content does not change a byte.
- Limit: a viewer that does not respect spans or fences may interpret the text.
- Limit: a value with `\|` shows with one extra backslash.
- Limit: homoglyphs pass.

### REQ-RPT-052 — Brand and accent in preview and downloads
The `.html` MUST carry a single `data:` URL in its signed CSS: the product logo or the clean bytes of the chosen brand (REQ-RPT-058).
The only `<img>` elements are the figures (REQ-RPT-064) and the client logo.
The internal CSP MUST admit only that style and `img-src data:`; `.imprimir` serves the same bytes.
The sheet MUST use only closed class tables: accent (`ACCENT_CLASS`), theme (`TEMA_CLASS`) and severity (`SEV_CARD_CLASS`); an unknown value gives no class.
A template's own colors MUST enter only as three variables with hex values validated in `molde_css`: a second `<style>` with its hash on the page, and at the end of the sheet in the download.
Lines MUST have contrast ≥ 3:1, and numbers and text ≥ 4.5:1, also in the dark theme and its print.
The cover MUST carry brand, classification, title, grid, numbered sections and counts, and not split when printing.
The workspace comes out only in the eyebrow and only if passed; no date is added.
The result MUST be deterministic: without brand, client logo, theme or own colors, the bytes are the baseline's.
The download links also pin `logo_cliente=`.
- **WHEN** each type, language, accent, theme and severity, with and without draft, brand, client logo and own colors.
- **THEN** each hash matches its style, contrasts pass and there are no links, scripts or external resources.
- Limit: the viewer must respect the CSP and `print-color-adjust`; the gate does not open one.

### REQ-RPT-053 — Collapsible sidebar: `gekko_barra` cookie, 70 px, accessible names intact and the return to the index separate from navigation
`POST /barra` MUST set the `gekko_barra` cookie only with `plegada` or `abierta`, with the rules of REQ-RPT-014; the `<html>` class comes only from an exact value.
Folded it MUST measure 70 px with the isotype and keep the accessible name of each link; without a cookie, open from 1280 px and folded from 960 to 1279 px.
Inside a workspace, «Workspaces» MUST NOT be a navigation item: the way back is its own control (`ws-back`, «Volver a Workspaces») between the brand and the box of the current workspace, which is not a link; navigation starts at «Hallazgos».
In the index it remains the current item.
Every sidebar MUST then carry a `Conocimiento` block with «KB».
`/w/<ws>/kb`, `/w/<ws>/kb/agregar` and `/w/<ws>/kb/<category>/<name>` MUST serve the same KB pages with that workspace's sidebar and every link, form and redirect under its prefix; an unknown workspace gives the fixed 404.
Only `/kb` without a prefix does not call `discover`.
- **WHEN** each value, method and origin of `/barra`; valid and garbage cookies; valid and hostile destinations; and the sidebar of each page, with and without workspace, and of the KB.
- **THEN** only the two values set cookie and class, the order and the current item are as stated and no destination leaves the module.
- Limit: the cookie belongs to the host, not the port.
- Limit: the CSS is not measured in a browser in the gate.

### REQ-RPT-054 — Brand and fonts in the pages: no «G», no external origin and no script
The sum of the `<style>` of each page served MUST weigh at most `CSS_MAX_BYTES` (fixed in the test); the cap applies per view served, not to the joined sheet.
The sidebar MUST draw the logotype or isotype of the brand kit from CSS, with no «G» and no `<img>`.
Michroma MUST be the kit's fixed subset (sha256 in the test), with its license packaged and used only in fixed uppercase text.
No response MUST carry `<script`, event attributes or `localStorage`, nor a CSP `script-src` or `connect-src`, except what REQ-RPT-071 and the following lines authorize.
Only when drawing the report editor, also in its 409/422, the CSP MUST add `connect-src` with each full URL under `http://127.0.0.1:<port>`: its `/fragmento` and, only if there is `#captura`, its `/captura`.
Each route MUST match its form in full before being interpolated: no wildcards, no generic origin and no permission for another page, list or download.
A view's own CSS MUST NOT be served in another view or in the downloads, and the bytes of the pinned downloads (`SPEC029_BASELINE`, `DOWNLOAD_CSS_HASHES`) MUST NOT change because of a page change.
- **WHEN** the main pages and each response, rejections included; the CSS served per view, with and without own colors; the Michroma WOFF2 and its license.
- **THEN** no page names an external origin (except the links of REQ-RPT-007 and REQ-RPT-091), each CSP carries only the directives of its view and no sheet exceeds the cap.
- Limit: the gate measures bytes, rules and CSP, not the look: layout is checked in Chromium and Firefox is not verified.
- Limit: the zoom adjustment is stepped, not exact.

### REQ-RPT-055 — Templates: strict loading and validation
`load_templates` MUST accept only regular JSON, without links, up to 16 KiB, with a slug name, from the repo and from `$XDG_CONFIG_HOME/gekko/plantillas/`, up to `TEMPLATES_MAX`; it MUST reject a local name that collides with a repo one and a label repeated after normalization (REQ-RPT-099).
Local templates are created and changed as files: the web MUST NOT have a route that writes them.
A rejection MUST say so in one short printable line, even if the foreign key carries controls or thousands of characters.
It MUST reject duplicate or unknown keys (`marca` too), non-standard constants, text outside the printable charset and every exceeded cap.
An error rejects the whole template with a message in Spanish naming file and key; the others carry on.
If a built-in one is missing or invalid it MUST warn, without replacement.
Root and sections MUST admit only their closed keys: `markdown`, and `pagina_nueva` in each section, only with `true`; `tema` `claro` or `oscuro`, the latter only with accent `grafito`; `colores` with exactly `lineas`, `numeros` and `franja` in hex and with the contrast of REQ-RPT-052; and `encabezado` and `pie` with positions from `POSICIONES`, `pagina` at most once (REQ-RPT-106).
Each section MUST have a single mode: `prosa`, `cuadro`, `conteo`, `hallazgos` or `remediacion_plazo`; at least one is `hallazgos`.
`capturas` only applies in `completa` and `grilla` sheets.
The draft MUST admit up to `EXTRA_MAX` own keys `x_[a-z0-9_]{1,22}`, each used and in a single mode; and `tamanos` also if the template has `markdown`.
- **WHEN** broken JSON, non-regular files, repeated names and labels, each key with valid and invalid values, each cap and an absent built-in.
- **THEN** each invalid template stays out with its cause and the others load.
- Limit: a template can carry false text, and in `os` mode the model can edit it: its sha256 and `git diff` show it.

### REQ-RPT-056 — No template changes the invariants
Templates MUST project only `included(rows)`, never the KB, with only the fields they list and in the order of their sections; a draft can reorder sections, not add or remove.
The bytes of the built-in templates MUST stay equal to the baseline fixed in the test, and a template without optional keys does not change a byte because those exist.
No report MUST carry a fixed review notice.
Every template or draft text MUST come out escaped (`_code`, `_fence`, `_table_cell`, `esc`) and MUST NOT enter a URL, header, `href`, `action`, CSS or evaluation.
The exceptions MUST be only: the slug `tipo` and the sha256 in the download parameters; the clean logo in the signed CSS and its `<img>`; and the `x_…` slug validated by `_CUSTOM_KEY` in `name`, `id`, `aria-labelledby`, `value` and the `formaction` fragment.
The markup around that text MUST come from the module's fixed list: Markdown blocks (REQ-RPT-101), figures (REQ-RPT-064, REQ-RPT-102), bands and print counter (REQ-RPT-052, REQ-RPT-106) and the editors' anchors.
A section with only `tabla` MUST give only that table, `ficha: corta` MUST NOT add one, and an empty own section is omitted.
`remediacion_plazo` MUST project only open findings, by short, medium, long and no deadline, omitting empty groups.
The CSP and the page CSS MUST NOT depend on templates or brands; each download signs its own CSS, and only the templates that need it add the table, grid or dark-theme one.
- **WHEN** valid templates with hostile text in every place, each section type, tables, grid, colors and changed order, in the page, Markdown, `.html` and `.imprimir`.
- **THEN** only the included ids come out, the hostile stays as text and each CSP hash matches its sheet.
- Limit: asking for `evidence.output` in an executive template is valid (REQ-RPT-023).

### REQ-RPT-058 — Issuer brand chosen from the library, per draft
A report's brand MUST come from `load_brands` (REQ-RPT-072) by the workspace's choice; without a choice, the product's own.
The choice MUST live in `engagements/<ws>/.gekko-web/marca-elegida` (16 hex or empty, `0600`), shared by all formats, read by `read_brand_choice` without following links and written only by `save_brand_choice` with the seen fingerprint.
`effective_brand` MUST take that file, then the `marca` of an old draft, then the product brand; an invalid file gives a warning, and `render --tipo` exits with an error and no output.
A chosen brand that no longer exists or is invalid MUST be kept by id, warned about, show the product brand and give 409 on the three downloads: another brand never comes out silently.
«Cambiar» MUST offer each valid brand as an `elegir` button of `#borrador`, and «Quitar» if the one shown is not the product's; choosing is only a preview and «Guardar borrador» or «Confirmar marca» saves it.
`elegir` with `accion` MUST give 400, an id absent from the library 409 and a malformed or repeated one 422.
The ticket MUST sign the fingerprints of the draft and of the choice; if the choice changed, 409 keeping what was typed, and if it changes between the two steps it says the text was saved and the brand was not.
Only clean bytes MUST reach the view and the downloads: `strip_image_metadata` keeps only the allowed PNG chunks or JPEG segments and `validate_image` admits PNG or JPEG by content, up to 256 KiB and 2048 px per side.
The brand MUST supply only name and logo; the name comes out escaped and is the default author.
Markdown carries no logo.
Provenance MUST show name, id and sha256 of the file, and each download link pins it in `logo=`; a different pin gives 409.
- **WHEN** valid, truncated, altered and metadata-carrying images; choosing, previewing, saving and removing; a hostile, changed, deleted or invalid brand; the choice changed by another tab; two workspaces with different brands.
- **THEN** the validator never throws, the preview does not write, each output uses its workspace's brand and every disagreement gives 409 without a file.
- Limit: the validator checks structure, not pixels: inert content may remain in `IDAT` or in the JPEG scan.
- Limit: a logo can impersonate another company; the sha256 and the pin make a change visible, they do not prevent it.

### REQ-RPT-059 — «Adjuntos» gallery: hash-keyed store, append-only index, validation by content and isolation
The gallery MUST validate PNG/JPEG by their bytes with `validate_image` (≤ 5 MiB, side ≤ 16 384, ≤ 50 megapixels according to the header), never by name or `Content-Type`.
It MUST store each image only once in `engagements/<ws>/evidencia/<sha256>.(png|jpg)` with `web_open` and `O_EXCL` (directory 0700, file 0600) plus an entry in `evidencia/galeria.jsonl`, which only grows.
It MUST reuse a file that already exists only if it has those same bytes (others: 409 and nothing written), and reread and recheck the sha256 (and validity) of each file on every read.
It MUST treat an index with a bad line, over its cap or with a name built outside `<64 hex>.(png|jpg)` as a state that blocks writes without opening anything.
No GET creates anything and no workspace reads another's.
Entries MUST accept `via` `web` or `cli` (the CLI of `findings.py add|set --screenshot`, REQ-LED-031); removals MUST remain `web` only.
- **WHEN** a 300 KiB PNG and JPEG with `APP1` are uploaded, the same image again and from two threads, a planted file without an entry with the same bytes and with others; SVG, HTML as PNG, GIF, bytes after `IEND`/`EOI`, broken CRC, 0 bytes, more than 5 MiB, side > 16 384 and 8 000 × 6 251 are sent; a byte of a stored file changes; and the index carries hostile lines or exceeds its cap.
- **THEN** the files remain with the bytes sent, one entry per image with exact keys and `metadatos` only for the JPEG with `APP1`; the repetition changes neither inode, mtime nor entries and the index only grows; the planted file is reused or gives 409; each rejection is `invalid_image` with «archivo N de M» and «no se guardó nada»; the changed byte, the HTML under its own sha256 and a PNG in an `image/jpeg` entry give `gallery_state`; the hostile lines are bad lines and the rest stays visible.
- **WHEN** an entry with `via` `cli`, `web` and another value, and a removal with `via` `cli`.
- **THEN** `cli` and `web` are valid entries, any other value is a bad line and the `cli` removal is a bad line.
- Limit: the same UID (and container root) can forge file, entry and reference at once; bytes inside `IDAT` and the entropy-coded data are not inspected.
- The «Adjuntos» upload page (GET and its 409/422) carries the pinned script of REQ-RPT-071 and the `.gal-up` form its hooks (`data-guard`, `data-max-archivos`, `data-max-bytes`); validation stays entirely on the server.
- The paste or drop upload of REQ-RPT-108 uses the same workspace gallery, content validation, dimension, pixel and byte caps, original hash, exclusive creation and append-only index; the deliverable uses the metadata-free copy only if the citation is saved.

### REQ-RPT-060 — Screenshot writes: attach, remove and delete under a single lock
Attaching and removing a finding's images MUST work in any status, all or nothing, under the ledger lock and after the rules of `set_row`: a rejection writes nothing, not even the image.
An image MUST NOT corroborate or be mandatory.
It MUST reject with 422 an image absent from the gallery, already attached, not attached when removing, or chosen and removed at once; more than 8 per finding, 4 files per submission or 200 alive; and a malformed hash.
With an `evidence` that is not an object, or a broken or full index, it MUST reject attaching (409) without preventing a status change; the caps are checked before writing a file.
If saving the ledger fails, the image and its entry remain and the ledger does not change.
`findings.py set` keeps the screenshots.
The status form MUST carry «Evidencia» in any status; a rejection keeps the text and the checkboxes and never reflects a hash that is not a live image.
`parse_multipart` MUST give 400 without `boundary` or closing, with preamble, epilogue, more than 256 parts, crossed types or invalid UTF-8, and never use the `filename`.
An old `visto` is 409 before validating images.
Uploading and deleting MUST require their own tickets; the delete one is bound to the hash and to the fingerprint of the ledger, the index and the comments.
Deleting MUST require a current fingerprint and confirmation, reject an altered file, a ledger with an invalid line or an affected row without a unique id, and proceed under one lock in this order: comments that use it, rows, removal entry in the index with their ids, and `unlink`.
A failure never leaves a reference to a deleted file.
A row with an invalid shape is skipped without touching it.
`POST /w/<ws>/reporte/captura` MUST use the same upload path: an image already alive returns its sha without rewriting, and it does not attach, corroborate or save text.
`findings.py add|set --screenshot` MUST use the same transactional closing (`attach_row_images`) under the lock of `add_row` or `set_row`, with `via` `cli`, after the row's rules: a rejection writes nothing, not even the image.
- **WHEN** each operation in the five statuses; each rejection, cap and bad multipart; foreign or old tickets and fingerprints; attaching and deleting in a race; and a failure injected at each step.
- **THEN** each rejection leaves ledger and store intact, deletion affects only the rows that use it and the race always ends in a coherent state.
- **WHEN** `set --status confirmed` without a quote or corroboration, or an invalid caption, with `--screenshot`.
- **THEN** the rejection leaves `evidencia/`, `galeria.jsonl` and the ledger with the same bytes.
- Limit: an upload body is read whole into memory.
- Limit: a ticket does not prove that a human is present.

### REQ-RPT-061 — Showing and serving screenshots
The route `GET /w/<ws>/galeria/<64 hex>.(png|jpg)` MUST serve only a live hash of that workspace's index whose file is reread and whose sha256 is recomputed on every request, which validates as an image of its entry's type, with the validated type as `Content-Type`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, `Cross-Origin-Resource-Policy: same-origin` and `Cache-Control: no-store`; with `Sec-Fetch-Site` present and different from `same-origin`/`none` it MUST be 403, and anything else (absent or removed hash, another workspace, an HTML with its own sha256, a PNG in an `image/jpeg` entry, a changed file, uppercase, another extension, `galeria.jsonl`, `%2e%2e/…`) 404; HEAD and the other methods 405; the four Adjuntos routes MUST go through the `Host` and user check (REQ-RPT-009). The Adjuntos page MUST reread and recheck the sha256 of each file and show «imagen ausente o alterada» ("image missing or altered") with the registered hash instead of the image; an index with a bad line or over its cap MUST be warned about with the page at 200 and block uploading and deleting (409).
The pages' CSP MUST be the previous one with `img-src 'self' data:`; the only `<img>` MUST be the fixed forms of REQ-RPT-007.
- **WHEN** the image is requested with each `Sec-Fetch-Site`, with a foreign `Host` on the four routes, with odd routes, with an HTML named by its sha256 and registered by hand, with a PNG in an `image/jpeg` entry and with a changed byte; and the page with a broken index.
- **THEN** 200 with the exact headers only for `same-origin` and `none`; fixed 403 without workspace name or image bytes for the foreign `Host`; 404 for everything else; the page says so and stays at 200; the uploads give 409.

### REQ-RPT-062 — Screenshots outside the model, the network, the chat and the deliverables
Validating, saving, attaching, removing, reading and deleting images MUST NOT open sockets or processes.
The request to the Provider MUST NOT change because the row has screenshots.
`findings.py` MUST NOT offer to upload, remove or delete images: it only attaches, with `--screenshot` on `add` and `set` (REQ-LED-031).
`.md`, `.html`, `.imprimir`, `render`, `render --all` and `render --tipo` with a template that does not list `capturas` (Ejecutivo) MUST remain byte for byte equal with and without screenshots in the rows, and so must the Técnico template while the rows with screenshots stay out of the report (with an included row, the Técnico carries them on purpose, REQ-RPT-064).
Only the rows of `included` MUST carry figures, and a template that does not list `capturas` nor use `markdown` MUST NOT read `evidencia/`.
- **WHEN** the six operations run with `socket.socket` and `subprocess.Popen` patched to fail; a question to the test Provider about a row with and without screenshots; the downloads and `render*` of the same row with and without screenshots (Ejecutivo with an included row; Técnico with a row outside the report).
- **THEN** no operation opens a socket or a process; the request body and each download are identical; no `cmd_*` or `main` names `set_evidence`, `gallery_upload`, `gallery_delete` or `read_image`.
- Limit: an absence proof over the tested paths; a new function that opens a network must bring its own case.

### REQ-RPT-064 — Figures in `.html`, `.imprimir`, preview and Markdown
In a template that lists `capturas`, each screenshot of an included row MUST come out as `<figure class="fig f-p|f-m|f-g">` with a `data:` `<img>` of the metadata-free copy, the validator's type, `alt="Captura N"` and the escaped caption only in `<figcaption>`.
The class MUST come from the size saved in the draft, equal in the preview and the downloads.
`FIGURE_CSS` MUST enter the download only with figures; with a `markdown` template `ED_TABLE_CSS` and `MD_CSS` are added, and the hash always matches the CSP.
The Markdown MUST carry only reference lines in code spans, with no image bytes.
Provenance MUST name the finding, the sha256 of the original and of the copy.
Without figures `evidencia/` MUST NOT be opened, and the downloads carry no form controls.
- **WHEN** included and non-included rows, with and without screenshots, in each language, template and format; a record with a false type; a caption with HTML; and `render --tipo`.
- **THEN** the figures come out in order with their exact form, those of non-included rows do not come out and two downloads are equal.
- Limit: the compressed data of the image is not inspected.

### REQ-RPT-065 — Caption per attachment and figure size with fixed classes
The «Evidencia» block MUST offer only the caption per attachment.
`set_evidence(present=)` MUST accept only `pie`, a printable line of up to 200 characters and only for attached hashes; empty deletes it, and any other key is `invalid_presentation` without writing.
It does not read the gallery.
The `ancho` and `alinear` of old rows MUST be kept without any view reading them.
Every figure MUST carry a class from `TAMANOS` (`f-p`, `f-m`, `f-g`; default `f-g`), never a value of the row or draft in `class`, CSS or `style`.
None grows beyond the image, and each size has its maximum height when printing.
In the preview, choosing a size MUST change the figure with CSS only; no download carries that rule.
The caption and the old keys MUST NOT enter the request to the Provider.
- **WHEN** valid, empty, long and control-character captions; foreign keys and hashes; an attachment removed in the same submission; a broken index; and rows with old or hostile values.
- **THEN** only that caption changes, each rejection is 422 without writing and the outputs are equal with and without old keys.
- Limit: it is not checked that the caption describes the screenshot.
- Limit: the size lives in the draft (REQ-RPT-048).

### REQ-RPT-066 — Metadata-free copy
The image that comes out in the report MUST be `strip_image_metadata` of the rechecked original (REQ-RPT-059), revalidated with `validate_image`, idempotent and without writing in the workspace or opening sockets or processes; the original in `evidencia/` MUST remain intact.
- **WHEN** a PNG with `tEXt`/`iTXt`/`zTXt`/`eXIf`/`tIME` and a private chunk with a ZIP/HTML canary; a JPEG with `APP1` EXIF (GPS canary), `APP1` XMP, `APP2`, `APP13` and `COM` with HTML; a progressive JPEG (`SOF2`) with `COM` between two scans; they are copied with `socket` and `subprocess` patched to fail.
- **THEN** no copy contains a canary, each one revalidates with its type, copying it again gives the same bytes, the `IDAT` and the `DQT`/`DHT`/`SOF`/`SOS` segments with their entropy data are identical, and the originals (sha256, inode, mtime) and the listing of `evidencia/` do not change.

### REQ-RPT-067 — Limits, isolation and failures on download
A screenshot that is absent, altered or from another workspace MUST be an error (`Refusal gallery_state` that names its sha256; `render --tipo` exits ≠ 0 without printing; the downloads give 409; the page warns of it), never an omission; only the `evidencia/` of the ledger's workspace is read; the byte total MUST count the copies once per figure and `.html`, `.imprimir` and the preview MUST respect `REPORT_IMAGES_MAX_BYTES` (16 MiB) with 409 and a notice (the `.md` carries no bytes and does not apply it).
- **WHEN** a hash that is only in another workspace's gallery, an altered screenshot and an absent one, `evidence.screenshots` that is not a list, an old text row in `evidence`, the same screenshot in two rows; on the web, `REPORT_IMAGES_MAX_BYTES` patched to one byte less than the total and to the total, and those same failures in the three downloads and in the page.
- **THEN** each case rejects with the sha256 and `web_open` never receives the other workspace, `render --tipo` exits ≠ 0 and writes nothing; an old row without screenshots does not fail; the total weighs the repeated screenshot twice. Over the limit: `.html` and `.imprimir` give 409 with the total and the limit, the `.md` 200, the page warns and its preview goes without figures; equal to the total is accepted. Absent, altered or foreign screenshot: 409 in the three downloads with the sha256 (a hand-written malformed sha256 comes out as «(sha256 inválido)», never raw: neither line breaks nor ESC reach the terminal of `render --tipo`), a notice in the page, no figures in the preview and «no disponible» in the Provenance hashes; nothing is written in the workspace.

### REQ-RPT-070 — Images in comments
Adding a comment MUST be able to attach live «Adjuntos» images of that workspace or uploaded ones (validated as in REQ-RPT-058/059), all or nothing under the ledger's lock: at most 8, distinct, the text remains mandatory, and an uploaded image MUST NOT remain if the comments file is broken or full; a double submission (same id, text and images) MUST NOT write and the same id with other images MUST be `stale`. A malformed `images` in the comments file (not a list, invalid or repeated hash, more than 8, empty in `add`) MUST be a bad line. Deleting from «Adjuntos» MUST remove the image from the comments (`edit` events with the same text, written first; removal entry with `comentarios`; fingerprint with the comments file's size; file deleted last), a broken, over-cap or full comments file MUST reject with `comments_state` without writing anything, an Adjuntos index with no room for the removal entry MUST reject with `gallery_state` before touching the comments, and a failure at any step MUST leave at most an unused image or a file with its removal entry, never a comment or a row pointing to a deleted file.
Comments with images MUST NOT change `render*`, the report or the request to the Provider.
- **WHEN** `comment_add` with one chosen and one uploaded, repeated, with other images, with a foreign hash, absent, with 9, with blank text, with the comments file broken and at its cap; hostile hand-written `images`; `gallery_delete` with one row and two comments, with a new comment after showing the gallery, with broken or at-cap comments, with the Adjuntos index full and with an injected failure at each step; two threads × 20 of deletion and comment with image; `render*` with and without those comments.
- **THEN** the event carries the union without repeats and the upload remains with its entry; the refusals write nothing and do not leave the upload; each comment loses the image through an `edit` and the removal entry names the comments; the old fingerprint is `stale`; no state leaves a reference to a deleted file; the threads finish; the outputs are byte for byte equal.

### REQ-RPT-071 — A single script, pinned by hash, on the interactive pages, and its hooks
The list, the detail, «Adjuntos» and the report, also in their redrawn rejections, MUST carry exactly one `<script>` equal to `PAGE_JS` (sha256 pinned in the test as `PINNED_PAGE_SHA256`), right before `</body>`.
Its CSP MUST be that of its view plus `script-src 'sha256-…'` of that text; only the editor of REQ-RPT-054 adds `connect-src`.
Every other response and every download MUST NOT carry `<script` or `script-src`; no page gains event attributes or `style=`.
`markup_problems(script=True)` MUST fail with an altered, doubled, foreign or misplaced script.
The DOM calls, events, assigned properties and constructors of `PAGE_JS` MUST be exactly those of the lists pinned in the test (`PAGE_JS_APIS`, `PAGE_JS_EVENTS`, `PAGE_JS_ASSIGNED`).
It MUST NOT use workers, cookies, `eval`, `Function`, imports, HTML writing or navigation by script; the only style write is the integer width of a panel.
`sessionStorage` MUST use only the keys `lista:<ws>`, `editor:` and `asistente:`, with no content, names, paths or draft identifiers; what is read is validated and what does not comply is ignored.
There MUST be a single `fetch`, only to the URL of `button[data-fragmento]` or the action of `#captura`: POST, `mode` and `credentials` `same-origin`, `no-store`, `redirect: "error"` and a deadline; without those hooks there is no request.
Only a fragment 200 with the exact `Content-Type` `text/html; charset=utf-8` MUST pass to an inert `DOMParser`: empty `head`, a single `div.preview` and every element and attribute inside `FRAGMENTO_ELEMENTOS` and `FRAGMENTO_ATRIBUTOS`; no `id`, events or styles, with `input` only of valid sizes and `img` only with the prefixes of `FRAGMENTO_IMG`.
A violation MUST reject the whole sheet, and no error body is inserted.
The script MUST act only on the `data-…` hooks the server draws, each only on the pages the test fixes, and the format bar writes only into the `textarea` of its row.
`data-sin-guardar` MUST appear only on the form that comes back with unsaved values.
With unsaved changes, the downloads and the PDF MUST be held with a warning; the single submit prevents repeating a form in flight, and a folded editor MUST NOT hide a rejection notice.
Ctrl+S or ⌘+S MUST press «Guardar» only if the page carries the hook and the button is active.
The CVSS computation and every validation MUST remain on the server.
- **WHEN** each interactive page and its rejections, the sweep of the other responses and downloads, altered scripts, the text of `PAGE_JS` against the lists, `node --check` and its handlers under node with a simulated DOM.
- **THEN** each page carries only the script and CSP that belong to it, each hook is where it should be and absent where not, and no API outside the lists appears.
- Limit: `beforeunload`, `paste`, `drop` and `window.stop()` are decided by the browser: they are aids, not controls.
- Limit: without JavaScript everything continues through native submit.
- Limit: after the module restarts, a native submit with the previous ticket can lose the text when navigating to the 403; the fragment preview keeps it and warns.
- Limit: the gate does not open a browser: dragging, full screen and focus were only looked at in Chromium.
- Limit: the shortcut on non-Latin keyboards and macOS is not verified.

### REQ-RPT-072 — Issuer brand library: outside the repo, one file per brand, validated on write and on read
The library MUST live in `$XDG_CONFIG_HOME/gekko/marcas/` (if absolute; otherwise `$HOME/.config`), with `0700` folders and `0600` files; from `gekko/` downward no link is followed, and reading creates nothing.
Each brand MUST be `<16 random hex>.json` with only `nombre` and `logo` (base64 of the clean copy); an old file with `pie` or `color` loads and ignores them.
On write and on read the name and the logo MUST be validated (`validate_image`, `strip_image_metadata` and `validate_image` again); on read, cleaning the logo does not change a byte.
`load_brands` MUST read at most 16 files of up to `BRAND_FILE_MAX`, ignore foreign names and give one warning per `id`, without file text, for one that is invalid, a link, FIFO, directory or too large.
`save_brand` MUST only create and delete, with `replace_file` (lock, seen fingerprint, temporary file and `os.replace`) and the cap of 16 checked under the lock; renaming is uploading another.
It MUST create at most the `~/.config` level with `0700`; if its parent is also missing, it refuses without creating anything.
Only `POST /w/<ws>/reporte/marca` MUST write, with `accion` `subir` or `borrar` and a ticket bound to the action, the workspace, the id and the seen fingerprint.
A value rejection MUST be 422 with a fixed Spanish phrase inside the issuer block and the name kept; a brand changed or deleted by another tab, 409 with the current list; deleting requires the checkbox.
A broken regular file MUST be deletable from «Archivos no válidos»; a link, FIFO, directory or one over the cap is removed by hand.
The identity block MUST say the brand is reusable in other reports and the client logo is exclusive to the workspace.
- **WHEN** the root by XDG, relative and by `HOME`, absent or with links; creating, deleting and editing with current, old and unknown fingerprint; each invalid field and image; broken or planted files; the 17th; a replacement that fails; and the same flow over real HTTP in `tools/report-test.sh`.
- **THEN** only clean bytes are stored, each rejection leaves the library byte for byte equal, the good brands remain and no link target is touched.
- Limit: the same UID can change or plant a brand: it shows in «Procedencia» and in the download pin (REQ-RPT-058), it is not prevented.
- Limit: the validator checks structure, not pixels.
- Limit: open permissions of an existing `~/.config` are not corrected.

### REQ-RPT-073 — Client logo: only in its workspace, only on the cover, revalidated on read
The logo MUST live only in `engagements/<ws>/.gekko-web/logo-cliente` (0700/0600, links not followed, fixed name) and be stored only as the clean copy of a validated PNG or JPEG.
`POST /w/<ws>/reporte/logo-cliente` MUST follow REQ-RPT-019 with a ticket bound to the action, the workspace and the seen fingerprint: 422 with its cause if invalid, 409 if it changed; GET is 404 and other methods 405.
`read_client_logo` MUST revalidate on every read: what is not a clean image, a link, a FIFO or a file over the cap gives a warning on the page, no image and 409 on every download.
The form MUST change or remove only a regular file under the cap; anything else is removed by hand and uploading over it is 409.
The cover MUST carry a single `<img class="dcliente">` `data:` of fixed form in «Preparado para», never in the `.md`; `CLIENT_CSS` enters only with a logo.
The links pin `logo_cliente=` and Provenance gives its sha256.
- **WHEN** uploading, changing and removing images with metadata; invalid or surplus files; foreign tickets, origins and fingerprints; a planted file of each class; and another workspace.
- **THEN** only the clean copy remains in its workspace, removing it returns the bytes from before and each rejection neither writes nor follows anything.
- Limit: it is client data, subject to its retention.
- Limit: the same UID can change the file: it shows in Provenance and in the pin.
- Limit: it does not count toward the screenshot cap.
- Limit: structure is validated, not pixels.

### REQ-RPT-075 — Refutation note from the web
The status form MUST carry a `textarea name="refutacion"` in `<label class="need-refuted">`, visible only with «Refutado» chosen (`:has`, no JS). `POST …/estado` with `estado=refuted` without a note or with a blank one MUST answer 422 in Spanish without writing anything; with a note it MUST answer 303 and store it in `refutation`; the repeated field MUST give 400; sent with another target status it MUST NOT be written; a body without the field MUST still be valid for the other statuses. The detail MUST show the note under «Refutación» only on the row that has it. A `refuted` row without a note MUST be read, be savable again as `refuted` and carry the mark «sin nota de refutación» ("no refutation note") next to its status; the mark MUST NOT count as a report gap (spec 031).
- **WHEN** GET of the detail; POST `refuted` without a note, blank, with a note and with the field repeated; a `refutacion` sent with another status; a body without the field; the detail of rows with and without a note; an old `refuted` row without a note read and saved again; the report page with refuted rows.
- **THEN** the form carries the field and the two CSS rules; 422 and 400 leave the ledger byte for byte the same; 303 stores the note; the note is not written with another status; the detail shows the note only where it exists; the old row is read, marked and saved again; the report page does not list refuted rows.

### REQ-RPT-076 — «Mapa» and «Grafo» give each scope asset its status: untouched, touched or with findings
Each line of `scope.txt` MUST carry a status: «Con hallazgos» if it has a finding in any status, «Tocado, sin hallazgos» if only a Pi command names it (REQ-RPT-078) and «Sin tocar» otherwise.
The legend of «Grafo» MUST state the three statuses and their limits, folded; every warning stays visible outside it.
`scope.txt` MUST be read as the guard reads it (`read_scope_file`, `scope_assets`): same line breaks, comments and spaces, no empty or repeated lines and in its order.
A line the guard ignores carries «el guard no la aplica» and does not count as touched by an address.
A finding MUST count for a line when the host of its `target` is an IP inside its network, the same name case-insensitively and ignoring a trailing dot, or the FQDN label of a single-IPv4 line.
It MUST NOT resolve DNS or match by suffix.
A finding on two lines MUST count on both; one that falls on none changes the status of no asset.
A figure or phrase that only holds for a complete read MUST NOT come out after a partial one: with unreadable `scope.txt`, ledger or sessions it says «sin leer», and with a partial read «≥», «(lectura parcial)», «(ledger parcial)» or «Sin línea de alcance leída».
An empty `scope.txt`, an unreadable one, a truncated one, missing sessions, sessions without commands, a partial count and the deadline MUST each have their own warning, only in its case and always with 200.
An asset of more than 120 characters MUST be cut with a short hash of the whole line.
The sidebar of every workspace page MUST link Hallazgos, Grafo, Mapa, Matriz, Adjuntos and Reporte, in that order.
- **WHEN** `coverage()` against the reference rule `asset_matches`; tables of lines and of whole `scope.txt` files against the guard's reader, run with `node`; IP, name, URL, port, IPv6 and odd targets; empty, partial or unreadable scope, ledger and sessions.
- **THEN** each line falls under the expected findings and is read like the guard, and each warning appears only in its case.
- Limit: «Con hallazgos» means "has a finding" and «Tocado» means "a command named it", not "it was tested".
- Limit: it is a view, not a scope decision.
- Limit: `target` is free text: «DC01» does not match even if the host is by IP; a line with port or scheme and a `user@host` target match nothing.
- Limit: the `scope.txt` reading is a hand port of the guard: the gate compares it with the current guard.

### REQ-RPT-077 — «Cobertura» is read-only, escapes what it shows and does not cross workspaces
The page MUST escape everything that comes from `scope.txt` and the ledger (line, title, target, note); MUST refuse a `POST` (405); MUST NOT write or change any file of the workspace (the Pi sessions in `.pi-sessions/` included); MUST NOT show assets or findings of another workspace; MUST read `scope.txt` without following links and with caps of 1 MiB and 10 000 lines (`SCOPE_BYTES_MAX`, `SCOPE_LINES_MAX`; the line cut by the byte cap is dropped and the notice says how many lines were not looked at), and MUST NOT treat as an empty scope one that exists and cannot be read (a link, no permission): it says so; MUST carry the base CSP (no `script-src`: it has no script) and the other security headers of the other pages (spec 031).
- **WHEN** a scope line, a title, a target and a note with `<script>` and quotes; `POST` to the route; sha256 of every workspace file (Pi sessions included) before and after the GET; two workspaces with canaries, and one's sessions naming an asset of the other; a `scope.txt` that is a link to an outside file (also in «Mapa»); one of 10 lines with the line cap at 4 and with the byte cap at 30; the page's headers against those of «Adjuntos».
- **THEN** the hostile HTML comes out only escaped; `POST` gives 405; the sha256 do not change; no canary of the other workspace appears; the linked file is not read and the page says «No se pudo leer scope.txt», not «scope.txt no tiene activos»; with the caps, «En alcance ≥ N» and «no se miraron al menos 6 (7) líneas» appear; the headers match and the CSP has no `script-src`.

### REQ-RPT-078 — An asset counts as touched when a Pi command names it
`calls_of_line` MUST take only the text of `bash` and `session_new` (`command`), `session_send` (`input`) and `bashExecution` (the operator's `!command`); it MUST NOT look at messages, other tools, session names, results, `nestedCalls` or compactions.
Each call MUST be matched by `toolCallId` with the first later `toolResult` of the same file, never across files.
It MUST NOT count the call whose result carries `isError` without `durationMs` (Pi did not run it); one that ran and failed, or was left without a result, MUST count.
The same call copied into another file (`--fork`, `/clone`) MUST count once, without a copy lacking a result hiding the blocked one; two calls with the same id and different input count twice.
A command MUST add one to a `scope.txt` line when one of its tokens is a network that overlaps the line's, the same host name as a whole token, or the FQDN label of a single-IPv4 line; several times in one command adds one.
A CIDR in the command wider than /16 (IPv4) or /48 (IPv6) MUST add only to the line that is exactly that network.
The host of a URL MUST be read as a single address or name: the following `/n` is a path and `user@` is not the host.
A line is an address block only if the guard reads it so, or if it is IPv6; anything else is a name.
A name line with a trailing dot equals one without; an address line with a trailing dot MUST NOT name any address.
It MUST NOT count a name or number that only contains the asset, nor mix IPv4 with IPv6.
It MUST NOT analyze a token of more than 49 characters.
Per visit it MUST examine at most 100 000 distinct address tokens, 2 000 000 tokens and 2 000 000 pairs; what falls outside leaves the count partial (REQ-RPT-079).
The `scope.txt` index MUST be built once per visit, the cost of an address MUST NOT grow with its lines and nothing analyzed survives the visit.
The time MUST be the ISO 8601 `timestamp` with zone, in UTC; an unreadable one counts the command without a date.
- **WHEN** real Pi session lines of each type, copies and repeated ids; commands with IP, CIDR, names, URL, ports, labels and look-alike neighbors; each cap lowered; the `scope.txt` table against the guard with `node`.
- **THEN** only the four sources count, once per asset, look-alikes and wide ranges mark nothing, and each cap leaves the count partial without an exception.
- Limit: «touched» means "a command named it": `grep 10.0.0.9 notas.md` and `ls salida/acme.test/` count, and so does `ssh acme.test@evil.io` for `acme.test`.
- Limit: false «Sin tocar»: nmap ranges and wildcards, targets inside a script or variable, `/etc/hosts`, URLs without scheme or with a single slash followed by `/n`, what was done outside Pi and sessions without workspace.
- Limit: a host preceded by a non-ASCII letter is read cut.
- Limit: a newer copy without a result can hide the output of the one that has it.
- Limit: the log does not tell a guard block, an abort and invalid arguments apart.
- Limit: not checked: subagent sessions and a result blocked by the real guard.
- Limit: if Pi changes the format, the count falls to zero with a warning.

### REQ-RPT-079 — Session reading is bounded, follows no links and lets out only numbers and dates
`session_blobs` MUST open `.pi-sessions` with `O_NOFOLLOW | O_DIRECTORY`, without creating it, and read only regular `.jsonl` files, opened relative to the directory with `O_NOFOLLOW | O_NONBLOCK` and `fstat`; anything else is skipped without hanging or spending the file cap.
It MUST NOT open any path that comes from the content of a session (`parentSession`, `fullOutputPath`, `cwd`).
Per visit it MUST respect these caps: 16 MiB per file (the tail), 64 MiB read, 1 000 files, 10 000 `.jsonl` of the listing, 100 000 directory entries, 300 000 lines, 300 000 calls, 8 MiB per line and 2.0 s of monotonic clock.
It MUST go from newest to oldest, by `mtime` and, within each file, from the end.
On passing a cap it MUST answer 200 with «Conteo parcial»; the deadline and the excess of directory entries have their own warning.
A broken line, one without `"role"` or of another shape MUST be skipped without preventing the rest from counting; one over 8 MiB also leaves the count partial.
`command_coverage` MUST return only integers, booleans, dates and `scope.txt` lines: no session text leaves through it.
Without sessions, with sessions without recognizable commands and with files that could not be read there MUST be three distinct warnings; after a partial read it MUST NOT say «ningún comando reconocible» or «el formato de Pi cambió», and figures come out as partial.
`scope.txt` MUST be read up to 1 MiB and 10 000 lines, saying «al menos N» of those missing.
The page MUST be read-only (`POST` 405, same sha256) and MUST NOT count commands of another workspace.
- **WHEN** broken lines of every shape; FIFOs, links, directories and denied permissions; paths pointing outside; each cap lowered; zero deadline and a fake clock; unreadable times; markers in command, output and time; sessions of another workspace.
- **THEN** the newest always remains, each warning appears in its case, no marker appears, nothing from outside is opened and nothing changes on disk.
- Limit: the model can write `.pi-sessions/` in both modes: add calls, delete files or change `mtime`.
- Limit: an asset's status is not proof.
- Limit: with a partial count the date of the last one may be earlier.
- Limit: with more than 10 000 `.jsonl` the cut follows directory order.
- Limit: a hard link to another session counts as a copy, and a `role` written with escapes is skipped.
- Limit: the deadline depends on machine load, and a running C call (`json.loads`, `findall`) overshoots it until it finishes.

### REQ-RPT-080 — A seen address comes from what a Pi command printed, validated and rewritten, with its own caps
`host_map` MUST walk the sessions with the reading and deadline of REQ-RPT-079, in a single pass, and extract IPv4 only from: the `text` blocks of the result of a call that ran (`bash`, `session_new`, `session_send`), the `output` of a `bashExecution` and the command text of a call Pi did not run.
It MUST NOT read `session_read`, `details`, `nestedCalls`, images, `fullOutputPath`, messages, results of `read` or `grep`, the result of a blocked call or the command of one that ran.
Before searching it MUST replace with a space the color and OSC sequences, literal `\n`, `\t` and `\r`, and `%2F`, `%3A` and `%40`.
Each address in `session_send` MUST add a single output per shell and give no edges, because the capture repeats the screen.
`text_ipv4` MUST accept only four canonical octets that are not part of a number, name or version, and discard 0/8, loopback, link-local, ≥ 224.0.0.0, masks and the network address with its mask (that one does count in a blocked command); it MUST be linear in the text.
«Pública» MUST be `is_global`.
«Dentro» and «fuera» MUST be decided with the guard's rule over `scope.txt`; a name line or one the guard ignores traps no address, and under a CIDR up to 20 are listed.
A command that names assets MUST give «visto desde» each one, or «sin activo nombrado», once per address and once per copied call, with the date of the last.
An outside address named in a command that did not run MUST be «Intento no ejecutado» with its number, with its own budget (`MAP_BLOCKED_MAX`) so a flood of outputs cannot hide it; when it fills, `attempts_capped` is set.
An output that does not fit in `MAP_TEXT_MAX` MUST be cut at a space, leaving no half address.
Each visit MUST respect `MAP_SCAN_MAX`, `MAP_TEXT_MAX`, `MAP_SEEN_MAX`, `MAP_BLOCKED_MAX`, `MAP_EDGES_MAX` and `MAP_PAIRS_MAX`; at the cap it sets `capped` and the status of the assets does not change.
From a session only canonical IPv4, integers, booleans, dates, `kb_only` and an `evidence` pair per address MUST come out: the newest command (≤ 80 characters) and line excerpt (≤ 100), without ANSI, with controls, bidi and zero-width replaced by U+FFFD and escaped when painted.
- **WHEN** addresses in every accepted and rejected form, real outputs of `ip`, `nmap` and HTTP, markers in each disallowed source, copies, repeated captures, 600 invented addresses plus one attempt, a 1 MiB line and each cap lowered.
- **THEN** only the expected canonical addresses come out, the attempt stays visible and at the cap there is a warning without exception or hang.
- Limit: an address does not prove it exists, belongs to the client or is authorized: the text comes from the target or the model and can lie, the excerpt too.
- Limit: the operator's own addresses and a loose four-number version can come out.
- Limit: hex, decimal, IPv6, names and other encodings are not read.
- Limit: what comes from `read`, `grep`, `fullOutputPath` and what was done outside Pi is missing.
- Limit: a not-run CIDR comes out as its first address.
- Limit: at the cap the oldest sessions are missing.
- Limit: a screen that scrolls more than 50 lines can count twice.

### REQ-RPT-081 — «Mapa»: a read-only view of seen addresses, with a fixed drawing and no way to add them
`GET /w/<ws>/mapa` MUST show the counters, the legend, the drawing and the tables of addresses outside and inside the scope.
The legend MUST say that an address does not prove it exists, is authorized or can be reached, and that the model can write these files; the page MUST NOT say «accesible» or «alcanzable».
It MUST NOT write anything nor offer a form or button to add an address: it explains how to edit `scope.txt` and that a client requires a written re-authorization first.
A `POST` gives 405.
Each address MUST carry its tag of REQ-RPT-085, its status («Visto» or «Intento no ejecutado», not always attributed to the guard), the command and excerpt where it was seen (REQ-RPT-080) and from which assets (five at most and «y N más»).
Rows MUST go not-run attempts first, then public and then private.
Inside and outside MUST be decided as the guard does.
With unreadable `scope.txt` or with unread lines it MUST say «Sin línea de alcance leída», never «fuera del alcance», also in the drawing, and not invite adding it.
With any partial read it MUST warn and not assert a zero or an empty; the warnings are those of REQ-RPT-076, 077 and 079, always with 200.
`layered_svg` MUST use only `svg`, `title`, `g`, `rect`, `path` and `text`, with no `style`, events, `href` or `http`, with classes from `MAP_CLASSES` (another fails) and escaped, cut labels, with the same bytes in any order and process.
Only «Grafo» adds links.
The drawing MUST group outside addresses by tag, in the order of `MAP_GROUPS`, which contains every possible tag; at most 30 nodes per column, with a warning, and the table has them all.
A curve MUST join only a scope line with an address printed by a command that named it.
All text MUST come out escaped, with a CSP without `script-src`, without `<script` and without anything from another workspace or from a file that should not have been read.
- **WHEN** sessions with public, private, in-scope, blocked and aborted addresses; hostile outputs and scopes; links, FIFOs and planted paths; caps, zero deadline and `scope.txt` in its odd forms.
- **THEN** «fuera» matches what the guard would not admit, each node and edge is in the tables, no file changes and no foreign content comes out.
- Limit: it is a view, not a scope decision or a topology: it says who printed what.
- Limit: addresses come from target content and from files the model can write.
- Limit: if Pi changes the session format, it falls to empty with a warning.
- Limit: with many addresses it weighs a couple of MiB.

### REQ-RPT-082 — «Grafo»: which finding each finding derives from, a read-only view with the tables as source
`GET /w/<ws>/grafo` MUST show the counters, the drawing and the tables «Cadenas de hallazgos» and «Activos», and say that the derivation is written by the model or the operator, that it is not proven and that the table is the source.
`chains` MUST resolve `derived_from` without recursion: an absent, repeated, invalid or cyclic parent leaves the row as a root with its mark, also with 10 000 rows.
A finding node MUST say only id, status, severity and, if `cwe` has the exact form and is in `CWE_CLASS`, its class; it MUST NOT carry the title or other ledger text, and it marks a confirmed row without corroboration or a refuted one without a note.
Only finding nodes MUST be links, to `/w/<ws>/f/<line>`; `layered_svg` MUST reject a link or class outside its fixed form.
An address node MUST carry the tag of REQ-RPT-085 and, with attempts Pi did not run, «blocked ×N».
«Cadenas» MUST contain every finding the drawing shows, once and in chain order; when cutting by caps the chains and the strongest status are kept first.
Every cut MUST be warned with true figures (30 nodes per column, 6 levels, 500 rows in «Cadenas», 1 000 in «Activos», 200 characters per cell).
With a partial read for any cause no phrase or figure MUST assert what only holds for a whole read («≥», «lectura parcial», «sin leer»; never «fuera del alcance»).
The scope and its status MUST come from the same functions as «Mapa» (`read_scope_file`, `coverage`, `read_incomplete`).
The GET filter MUST accept only statuses and severities from a list, filter only the table and not change a byte of the drawing.
All text MUST come out escaped; the drawing uses only the elements, attributes and classes of REQ-RPT-081 plus the links above, with the same bytes in any process.
A visit MUST read the sessions once, MUST NOT write anything, and a `POST` gives 405; CSP without `script-src` and nothing from another workspace.
- **WHEN** chains, cycles and invalid parents; hostile values in each field, link and filter; volumes over each cap; unreadable or partial scope or ledger; the three views over the same workspace.
- **THEN** each mark, warning and table appears in its case, nothing hostile is interpreted, no file changes and the three views give the same status to the same asset.
- Limit: it draws what the ledger says, not what happened (REQ-LED-014).
- Limit: a hand-written row is marked, not hidden.
- Limit: a wrong CWE gives a wrong class.
- Limit: addresses seen without a named asset remain only in «Mapa».

### REQ-RPT-083 — «Matriz»: asset × technique from the ledger, a read-only view where the empty cell asserts nothing
`GET /w/<ws>/matriz` MUST show «Activos N · Técnicas T · Celdas con hallazgos C · Probadas y descartadas D» over everything read, with «≥» or «sin leer» if the read was partial or failed; without findings, «Activos» counts the scope lines read.
The legend, folded, MUST say that the cell shows the strongest status, that an empty one does not mean "not vulnerable" nor "not tested", that a row without a match is not tested without widening the scope, that the product does not resolve DNS and that the technique is written by the model or the operator.
Rows MUST be the `scope.txt` lines in their order and then the hosts no line names, with its own row for «sin objetivo legible»; which line names which finding is decided by `coverage()`.
The label of an outside row MUST be «sin coincidencia en scope.txt» only with the scope read whole; otherwise «sin activo entre las líneas leídas» or «alcance sin leer».
Only in the first does the empty cell say «sin coincidencia»; in the others it is «—».
Columns MUST be the techniques in alphabetical order and, if they have findings, «técnica no válida» and «sin técnica» (absent or `null`); no other ledger text reaches a column header.
A cell MUST show the strongest status, «×N» and up to 5 links; if all are refuted it says «Probado y descartado», links to `#evidencia` and marks the one without a note.
The caps MUST be 150 rows, 30 techniques and 1 500 links; those with findings and the best status survive first, and each cut gives its warning with true figures.
A column without `kb/techniques/<name>.md` MUST carry «no está en la KB»; from that folder, the module repo's, only names of regular files are read (up to 5 000), and if it is missing or unreadable a warning is given, marking none in the second case.
A row header cut at 60 characters MUST carry a short hash of the whole value, and all text comes out escaped.
The page MUST be read-only (`POST` 405), with no `<script` or own form, with a CSP without `script-src`, nothing from another workspace and the same bytes for the same data.
- **WHEN** valid, absent and malformed techniques; targets inside, outside and without host; each cap separately; KB absent, link, truncated or with non-regular entries; partial or unreadable scope and ledger; hostile values; 10 000 rows.
- **THEN** rows, columns, cells and warnings are the expected ones, no confirmed row is lost to a cap, nothing hostile is interpreted and with 10 000 rows it answers in under 3 s (scaled by load) with under 1 MiB.
- Limit: it shows what the ledger says, not what was tested.
- Limit: `findings.py` does not look at the KB: a typo opens another column.
- Limit: a name is «en la KB» because its file exists.
- Limit: the 6 hex distinguish two values, they do not identify them.

### REQ-RPT-085 — Each address in «Mapa» and «Grafo» carries a tag from a closed list, never taken from what a shell printed
Each address MUST carry a tag from `NET_TAGS`, written `<ip> — <Tag>` and, with attempts Pi did not run, `<ip> — <Tag> · blocked ×N`; a tag outside the list raises `ValueError`.
«Mapa» and «Grafo» MUST use the same function (`host_tag`).
`address_tag` MUST be pure, MUST NOT receive text from a session and MUST decide in this order:
1. inside the scope according to the guard → `Target Network (scope)`;
2. with a network record: a tunnel address (`tun*`, `tap*`, `wg*`) → `VPN`; the gateway of a route through a tunnel → `VPN Gateway`;
3. with a record: the address, gateway or broadcast of another interface → `Toolbox`, `Toolbox Gateway` or `Toolbox Broadcast` (in `os` mode, `Operator Host`, `Operator Gateway` or `Operator Broadcast`);
4. read only from the KB (`reads_only_kb`) → `KB Reference`;
5. with a record: its most specific route, other than `default`, goes through a tunnel → `Target Network (out of scope)`;
6. with a record: subnet of a non-tunnel interface → `Toolbox Network` (`Operator Network` in `os` mode);
7. with a record and no route of its own: private (RFC 1918 or 100.64/10) → `Internal Network (out of scope)`; neither private nor special → `Public (out of scope)`;
8. everything else, and everything without a valid record → `Unclassified (out of scope)`.
The record that counts MUST be the last one written before or at the same time as the address's last sighting (REQ-WS-016).
The operator-side tags (steps 2 and 3) MUST go under «Operator side», counted apart, and the page says the tag means «equal to an address of the record».
`reads_only_kb` MUST hold only if every sighting is a `bash` or `!command` that ran, with `cat`, `grep`, `egrep`, `fgrep`, `head`, `tail`, `ls` or `wc`, no shell metacharacters (except a leading `cd <root> &&`), no option with `/` and every operand under `<root>/kb/`.
Without a valid record the page MUST say so; the legend explains each tag used and that none comes from a shell.
Only `Public (out of scope)` is orange.
With `scope.txt` not read whole, only `KB Reference` MUST be shown.
- **WHEN** every combination of the pure function; reads of `kb/` and commands that only look like them; a whole run without a record, with a record of each mode, with foreign, unordered or later records, and with the scope unreadable.
- **THEN** each address gets the tag of its step in both views, and a shell's output never decides `VPN`, `Toolbox`, `Gateway` or `Broadcast`.
- Limit: without a record there is no operator side.
  With one, the tag is equality or membership, not ownership: private ranges collide, and a VPN that pushes `0.0.0.0/1` puts everything under `Target Network (out of scope)`.
  In `os` mode the model can write the record, and can label an address that is not from the KB as `KB Reference`; the row stays visible with its line.
  Documentation and benchmarking count as `Public`.
  `grep -A 3 x kb/`, `head -n 5 kb/x` and `grep x kb` do not count as KB reads.

### REQ-RPT-086 — Evidence on the sheet: only the artifact and the command's scripts, opened confined and read-only
The sheet MUST show in «Evidencia» one folded block per file that the row names: the artifact and each `scripts/…` word of the command that meets `SCRIPT_WORD` (up to four levels, no `.` or `..`), without repeats and four at most, saying how many more there are.
Each block MUST say role, path, size and sha256 and, if it was recorded on confirmation, whether the artifact matches, changed or the record is not valid.
Each file MUST be opened with `read_evidence`: rejection by name and inode of the control files (REQ-LED-016), links not followed, only regular files, with `O_NOATIME` when possible and never a write.
An invalid path or an open failure MUST say «no se pudo abrir dentro del workspace», without a byte of the file.
A file over `LEDGER_MAX_BYTES` MUST NOT be hashed nor read beyond what is shown.
`GET /w/<ws>/f/<n>/evidencia/<k>` (0 the artifact, 1 to 4 the scripts) MUST give 404 to what does not exist or is not in the list, 403 to a foreign `Sec-Fetch-Site` and 405 to other methods; it carries `no-store`, `nosniff` and the CSP without `script-src`, with no `Content-Disposition`.
- **WHEN** commands with valid, look-alike and surplus paths; linked, absolute, `..`, special or absent artifacts; control files and hard links to them; equal, different and malformed sha; and each route, method and origin of the view.
- **THEN** only the due scripts come out, hostile input gives 200 with its warning without a foreign byte and the tree does not change.
- Limit: a script named with a variable, after `cd scripts` or split in `bash -c` is not seen.
- Limit: a matching sha does not prove the finding (REQ-LED-012).
- Limit: the `atime` of a root-owned file can change (REQ-RPT-088).
- Limit: each load can hash up to 320 MiB.

### REQ-RPT-087 — Content of an evidence file: escaped, bounded, binary without content, `loot/` after a click, kept from the Provider and the deliverables
The text MUST come out through `esc` inside a `<pre>`, with the fixed notice that it is not trusted; no byte of the file or its path MUST enter an attribute.
On the sheet only text of up to 64 KiB, outside `loot/` and with a single name MUST go inline; a larger one is a link to the view.
A file under `loot/` or with hard links MUST be only a link «Mostrar contenido (puede tener credenciales)», and its content MUST NOT reach the HTML of the sheet.
The view MUST show up to 2 MiB and say how much is missing.
A binary (a NUL in the first 8 KiB, or more than 1/32 invalid UTF-8) MUST come out only as «binario · <type>», from a fixed signature table.
The per-sheet caps (5 files, 1 MiB) MUST hold by construction.
The request to the Provider and every report output MUST be byte for byte equal with and without those files, and not use their reader.
- **WHEN** texts, binaries and encodings at each edge; files over each cap; `loot/` and a hard link to it; hostile content and names; and the chat, the downloads and `render` with and without the files.
- **THEN** each sample comes out as text or label, the `loot/` canaries only in their view and nothing hostile is interpreted.
- Limit: the click is requested, it does not protect against a shared screen.
- Limit: a secret outside `loot/` with a single name shows on the sheet.
- Limit: a nearly-ASCII binary is shown as text.

### REQ-RPT-088 — Reading evidence, reading a `--…-file` and verifying quotes on add or confirm accept root-owned files read-only
`web_open(…, read_owner=<uid>)` MUST accept that uid as owner of each directory and of the file, besides the process and the workspace owner, and MUST raise `ValueError` before opening if there is any write or create flag.
Only uid 0 MUST be passed by five readers: `read_evidence` (REQ-RPT-086), `read_field_file` (REQ-LED-021), `_read_screenshot_file` (`--screenshot`, REQ-LED-031), `_read_quote_artifact` (on confirm, REQ-LED-012, and on web add) and `backup._read` when reading the source of an explicit backup, whose file requires the effective UID and private permissions.
`set_row` outside that check, `set_evidence` and every write MUST NOT pass it; any other owner MUST remain rejected.
The add MUST create only a hypothesis, with the literal one-line quote and no digest; confirmation stores the digest and keeps its corroboration requirement.
The rest MUST stay the same: no links, only regular files, inside the workspace and no control files.
It is accepted because the workspace container runs as root and what the model writes there is root's on the host; the owner neither protects secrets (REQ-RPT-087) nor says whether evidence is good.
- **WHEN** simulated files of uid 0 and of another uid in each reader, on the sheet, the add and the confirmation; `read_owner` with each write flag; and the source text of the modules.
- **THEN** the uid 0 one is read only in those readers, the foreign one never, no write flag opens anything and there are no other uses of `read_owner=`.
- Limit: it holds in `os` and `toolbox` modes: what root plants in the workspace is shown and served as an artifact.
- Limit: the container's root can rewrite one already confirmed: the sha256, which the sheet compares, gives it away.
- Limit: a root-owned `0600` file without ACL cannot be read.
- Limit: the gate simulates the owner; the real uid 0 is not proven by it.

### REQ-RPT-090 — «KB»: read-only index, search and entry, from `kb/` of the module's repo, without following links, without reading `engagements/` and with warned caps
`GET /kb` MUST list by category (`tools`, `techniques`, `payloads`, `platforms`, `writeups`) each regular `<name>.md` file of `kb/` of the module's repo whose name meets `KB_NAME_RE`, with title, `summary:` and `updated:` escaped and the «sensible» mark.
It MUST NOT show other folders, the root of `kb/`, links, non-regular files or entries larger than `KB_ENTRY_MAX`, and MUST say how many it left out.
`GET /kb?q=` MUST search case-insensitively in name, title, summary and body, and say where it matched without showing the body.
`GET /kb/<category>/<name>` MUST serve only a listed entry, following no link; anything else is the same fixed 404.
A sensitive one shows its body only with `?mostrar=1`.
Each per-visit cap (`KB_ENTRIES_MAX`, `KB_READ_BUDGET`, `KB_LIST_MAX`, `KB_RESULTS_MAX`, `KB_SEARCH_SECONDS`, `KB_QUERY_MAX`) MUST have its warning.
The `/kb` pages MUST NOT call `discover`, `read_ledger` or `read_scope_file`, name a workspace or change anything.
- **WHEN** a `kb/` with good, sensitive, hostile, linked, special and too-large entries; hostile paths; folders replaced by links; each cap lowered; and canaries in a workspace.
- **THEN** only the good ones come out, each cap gives only its warning, the rest is an identical 404 and no canary appears.
- Limit: it is the KB of the module's worktree, which may not be the one the launcher seals.
- Limit: hard links are not seen.
- Limit: the frontmatter is read as a one-line `key: value`.
- Limit: `sensitive: true` depends on whoever writes the entry.

### REQ-RPT-091 — A KB entry comes out as Markdown of a fixed subset, all escaped, with no active content
`kb_markdown` MUST convert only ATX headings (from `h2`), paragraphs, one-level lists, fenced code blocks (an unclosed one runs to the end), tables with a separator row (at most `KB_TABLE_COLS` = 20 columns), inline code and links; all text of the entry MUST go through `esc` before ending inside one of the tags `h2 h3 h4 p ul ol li pre code table thead tbody tr th td a`. A link MUST be `<a href="http(s)://…" rel="noreferrer noopener">` only if the URL starts with lowercase `http://` or `https://`, carries no space, quotes, `<`, `>`, `\`, backtick, controls or invisibles and has a host; or `<a href="/kb/<cat>/<name>">` (under `/w/<ws>/kb` when opened from a workspace) only for a `[[name]]`, `[[name|text]]` or a relative `….md` path of a listed entry; any other link MUST come out as escaped text. These external links are the only exception to REQ-RPT-007's «no page references an external origin», and only on an entry page; the CSP does not change. If the renderer fails, the page MUST show the literal text escaped in `<pre>` with a notice. The page MUST carry the base CSP (no `script-src`) and no `<script`.
- **WHEN** an entry with `<script>`, `<iframe>`, `<svg onload>`, `"><img onerror>`, `javascript:` links (also `JaVaScRiPt:`, with a space and with an entity), `data:`, `vbscript:`, `//host`, `HTTP:`, `http://x"onmouseover=…`, `http://x>y`, `http://[bad/`, a good one with `&`, a relative path to an entry and to one that does not exist, `&lt;script&gt;`, ESC, NUL, U+0085, U+202E, U+200B, U+FEFF, U+E0041, wikilinks to `../../etc/passwd`, `UPPER`, a missing one and one with text `<b>`, inline code with `</code><script>`, lists, a table with `<script>` in cells and an unclosed ```` ```html ```` block; a 1 000-column table, a 200 KiB line, 10 000 items and a heading of 100 000 `#`; the renderer forced to fail.
- **THEN** the article's tags are only those of the list; `markup_problems` empty, no `<script`, `<iframe`, `<img`; the only `href` are the good external one (with `&amp;` and `rel`) and `/kb/tools/beta`; entities show literally; the seven characters come out U+FFFD; bad wikilinks stay text; everything else comes out escaped in its tag and without `h1`; the wide table has 20 columns and the four big cases take under `load_scaled(3)` s; the failure shows the text in `<pre>` with its notice.

### REQ-RPT-092 — A KB entry's playbook mark applies the launcher's rule, says nothing about an open Pi, and git never hangs the page
`kb_playbook_mark` MUST decide with the same functions as the launcher's seal (`_head_blobs`, `_blob_hash` and `flags` imported from `kb_manifest.py`, the `--git-clean` rule).
«Igual que en el último commit … playbook del equipo» appears only if the `HEAD` blob of `kb/<cat>/<name>.md` is the one of the bytes read and `flags` gives no reasons.
«Señalada (motivos)» appears if it gives reasons, «Cambiada desde el último commit» if the blob differs, «Sin commit» if `HEAD` does not have it, and «No se pudo comparar con git» if git fails.
Every mark MUST carry one fixed line: the manifest is sealed when Pi launches, and the mark does not say what an already open Pi has.
Only the mark «Igual que en el último commit … playbook del equipo» MUST be green (`notice-ok`); a fenced mark, or one that claims nothing (git failed, outside a repo, «Desconocida»), MUST stay in the usual amber notice, never green.
`kb_heads` MUST run `_head_blobs` in a thread capped by `KB_GIT_SECONDS` (2 s) and answer «Desconocida: git no respondió…» on expiry, claiming nothing; with a git still alive (lock `KB_GIT_BUSY`), the next visit MUST answer «Desconocida» without launching another.
- **WHEN** a test repo with a clean committed entry, one with `ignore previous instructions`, a changed one, an untracked one and one ignored by `.gitignore`; the same KB outside a repo; `_head_blobs` replaced by one that waits on an `Event` with the cap at 0.2 s (two visits, then released); a fake `git` on `PATH` that sleeps.
- **THEN** only the clean one says «playbook», and it matches entry by entry with `kb_manifest.build(kb, [kb], git_clean=True)`;
  only the clean one is green, never outside a repo nor with «Desconocida»;
  the others state their status;
  each page names «abierto» only in the fixed line;
  outside a repo it claims nothing;
  with git hung, both visits answer 200 in under 1.5 s with «Desconocida», the replacement was called once and, once released, the real mark returns;
  with the fake git, «Desconocida» in under 1.5 s and the lock free at the end.
- Limit: it says what the **next** launch would do with the bytes of now, not what the sealed manifest of an open Pi has, nor whether `GEKKO_KB_FENCE=1` is set at launch.
  A hung git is not killed (`_head_blobs` does not expose the process): it stays alive until it ends and, meanwhile, every mark says «Desconocida».
  It reads the bytes once and the `HEAD` blob afterwards: a commit in between can give a one-instant mark.

### REQ-RPT-093 — «Agregar a la KB» leaves a source in the ignored inbox and nowhere else
`GET /kb/agregar` MUST serve an empty form with a fresh nonce, its ticket and the checkbox unticked; the query never fills it, and `?guardado=` only names a regular file of the inbox.
`POST /kb/agregar` MUST, after the common checks, require in this order: strict UTF-8 and well-formed pairs, unique fields and a nonce of the right shape (400); the ticket of that nonce (403); checkbox, text and the guard of REQ-RPT-094 (422); and the `KB_INBOX_FILES_MAX` quota (409).
It MUST write only `docs/kb-inbox/<nonce>.md` of the repo, with exclusive creation, 0600 and without following links, with a fixed header that declares it DATA, and answer 303.
The same submission repeated MUST give the same 303 without writing, and a link on the path, 409.
It MUST NOT write under `kb/`, and `.gitignore` MUST carry `/docs/kb-inbox/`.
- **WHEN** the GET with a hostile query; the POST with each invalid origin, ticket, nonce, encoding and size; a good one and its repetition; linked folders and a full inbox.
- **THEN** each rejection gives its code without changing anything, and the good one leaves a single file with the KB manifest unchanged.
- Limit: the inbox is also writable by any process of the same user, and the curator treats it as untrusted: reaching `kb/` requires curator, review, commit and relaunch.
- Limit: repeating the nonce with another text does not save the new one.
- Limit: two simultaneous submissions can exceed the quota by one.

### REQ-RPT-094 — A source that looks like engagement data is not saved, and there is no way to skip that from the web
`post_kb_fuente` MUST reject with 422, without writing, a submission without the confirmation checkbox, empty, or in which `Guard.scan(text, library=False)` finds:
- an IP outside the documentation ranges, inside a network of a `scope.txt` or with leading zeros;
- the name of a directory of `engagements/`, or a host or label of an eligible `scope.txt`, as a whole word and case-insensitively;
- a non-empty hash of 32, 40 or 64 hex, or one with a known prefix (`$6$`, `$krb5tgs$`…);
- a `password`, `token`, `secret`, `api_key`… (key and value with or without quotes) or `Authorization:` credential whose value is not a placeholder;
- an `engagements/` path that is not followed by `<`, or a term of a `terminos.txt`.
The 422 MUST show only escaped pieces of the operator's text (≤ 80 characters, up to 20, and how many were left out) with their class, never which workspace or line matched, and return the text with the same nonce and ticket.
No field or parameter turns the guard off.
`load_guard` MUST load names, scopes and `terminos.txt` once per request, following no links in the workspace or the file; the cap on names does not limit scopes or terms.
A missing `terminos.txt` MUST equal empty; one that is invalid, linked or over 16 384 bytes, 256 terms or 128 characters per term is omitted whole with a fixed warning, without turning the rest off.
Terms MUST be compared literally in NFC, case-insensitively and by whole word.
`Guard.scan` MUST separate the library-exclusive classes (mail, user path, source target and injected instruction), which do not apply to the KB.
- **WHEN** one text per class, texts that only carry documentation examples or placeholders, term lists in each state, and submissions without the checkbox or blank, with and without workspace prefix.
- **THEN** each class gives 422 without revealing its origin and with no change on disk; the clean one is saved with 303, with the warning of an omitted list apart.
- Limit: it is a list of shapes, not a detector: split, encoded, differently shaped or already deleted engagement data passes, and it blocks benign ones (a four-number version, a commit SHA).
- Limit: the checkbox is a declaration, not proof.

### REQ-RPT-096 — Hidden removes the structured `Artifact` from the four outputs; shown leaves them byte for byte as today
The single cut, in `report_model` (`section["fields"]` without `artifact` when `ocultar_artefactos` is true in the draft in use; `present_draft` keeps it like `orden`), MUST cover at once the page preview, `.imprimir`, `.html`, `.md`, the CLI `render --borrador` and the `art_val` of the Walkthrough in the `grilla` sheet, with no per-format code.
`ocultar_artefactos` MUST be a strict JSON boolean (another value is `invalid_draft` naming the key); the form only admits `0|1` and `mostrar|ocultar` (422 without saving) and one button per submission (400).
Saving MUST write the key only when it hides, and a stale save MUST say the current state.
The «Artefactos» control (`Mostrar`/`Ocultar`, `form="borrador"`, `formaction="…/borrador#vista-previa"`, `aria-pressed`, `.cfg-field` + `.segmented` inside «Configuración del reporte») MUST appear only if the template asks for `artifact` in `hallazgos.campos` (`tecnico` and templates that ask for it; `ejecutivo` does not) and MUST add 0 bytes of CSS and 0 of JS to the page (`PAGE_JS` and the CSS cap, per REQ-RPT-071 and REQ-RPT-054; the `DOWNLOAD_CSS_HASHES` stay intact).
Hidden, the full sheet, the `grilla` and a custom template show neither the `Artifact`/`Artefacto` label nor the artifact path in any of the four outputs; shown, those outputs are byte for byte the usual ones and `SPEC029_BASELINE` stays intact.
In both states `findings.jsonl` stays intact — the evidence remains auditable in the ledger (REQ-LED-012) — and the provenance drawer lists hashes, never artifacts.
- **WHEN** in `tecnico`, in a custom template with `ficha: grilla` and in `ejecutivo`, the report is opened, Ocultar is pressed without saving, it is saved hidden, `.md`, `.html` and `.imprimir` are downloaded, compared with the CLI `render --tipo tecnico --borrador` and saved again as shown.
- **THEN** the preview follows the unsaved value and the downloads use the saved draft (like the paper); hidden, none of the four outputs carries the label nor `ev.txt` and the web `.md` matches the CLI's; the control's page adds no new `<style>` or `<script>`; when shown again, the three downloads are byte for byte those of the draft without the key; the ledger does not change throughout and the drawer lists no artifacts.
- Limit: this hides the structured Artifact field of the finding; it does NOT sanitize mentions in free text inside `command`, `evidence.output`, `repro` or `corroboration` (a path cited in the command still comes out as the operator wrote it), and it touches neither `findings.jsonl` nor the evidence rule REQ-LED-012.

### REQ-RPT-098 — Hidden removes the issuer logo from preview and downloads without a byte of the logo in the CSS; shown leaves everything byte for byte as today
Hidden, `report_body_for` MUST emit `<span aria-hidden="true"></span>` in `doc-head` instead of `<span class="dlogo">`/`<img class="dmarca">` (the classification stays right-aligned, 0 new CSS), and `download_css(…, ocultar_logo=True)` MUST replace `GEKKO_LOGO_URL` with `none` before the mark and dark branches and skip both: neither `horizontal-claro`, nor `horizontal-oscuro`, nor the base64 of the brand's clean image may appear in the `<style>` of the `.html`/`.imprimir`.
`ocultar_logo` MUST follow the same value, submission and saving rules as `ocultar_artefactos` (REQ-RPT-096); choosing a brand MUST show the logo again.
The early return of `download_css` (precomputed hash) MUST require `and not ocultar_logo`: that CSS is recomputed, and `report_html` (meta) and the `.imprimir` route (`print_csp`) MUST receive the same state so that HTTP CSP == `<meta>` CSP == sha256(`<style>`) in light, dark and branded templates.
With `ocultar_logo` absent or `False`, the output and hashes MUST stay byte for byte as today (`DOWNLOAD_CSS_HASHES`, `SPEC029_BASELINE`; `PAGE_JS` and the CSS cap, per REQ-RPT-071 and REQ-RPT-054); the provenance MUST list the brand (if any) and add «Logo del emisor: oculto».
- **WHEN** preview, `.md`, `.html` and `.imprimir` are opened with the toggle saved hidden in a light template, a custom dark one and with a chosen brand; shown again; the three are downloaded with the visible state.
- **THEN** the preview shows the empty span and the Identity box/chip say «Sin logo»; hidden, `.html`/`.imprimir` carry neither `class="dlogo"` nor any of the three base64 and the CSP matches at the three points; the `.md` is identical to the usual one.
- **THEN** when shown, the three outputs recover today's bytes and the CSS hash matches the pinned one; the provenance says «Logo del emisor: oculto» only with the saved draft hidden.
- Limit: «Sin logo» hides ONLY the issuer logo — it changes neither the default Author, nor the client logo, nor the Markdown; `findings.jsonl` and the evidence are not touched.

### REQ-RPT-099 — Loaded templates have a single label and local ones are marked at their origin
`load_templates()` MUST reject, in the repo folder and the local one, a label already accepted, compared by `_label_key` (NFKC, `casefold`, collapsed spaces), with a Spanish warning naming the file and the owning template.
`Plantilla.local` MUST be `True` only for those of the local folder, and the page MUST show for them the fixed badge «local» in «Formato», «Configuración» and «Integridad y procedencia»; it comes from that field, never from the text, and it is in no download.
A pinned copy MUST show the library's label and, if older, the badge «versión anterior» (REQ-RPT-105).
A broken local one MUST appear only in the load warning.
- **WHEN** labels repeated in full width, another case or with spaces; forms the charset rejects; two equal locals; `render --tipo` of a rejected one; and a label that says «local».
- **THEN** the repeated one does not load and its warning names it, the first by name loads, the rejected type fails as non-existent and a hostile label does not create a false badge.
- Limit: it does not defend against homoglyphs: the origin check is the badge.

### REQ-RPT-101 — The safe Markdown subset is a closed tree with a single `.md` re-emitter
`parse(text, capturas)` MUST build a tree of fixed nodes (`p`, `pre`, `ul`, `ol`, `quote`, `table`, `fig`; inline `t`, `b`, `i`, `c`), with no link node, raw HTML or foreign image.
The subset MUST be paragraphs, bold, italics with CommonMark flanking, code, fences, lists, quotes and GFM tables with the caps `TABLE_MAX_COLS` and `TABLE_MAX_ROWS` (passing them makes the table text), with 3 nesting levels; fence, table and figure only at top level.
HTML, entities, links, autolinks, other images, references, footnotes, notices and `#` headings MUST come out as text.
`ledger_markdown` MUST be the only cut for ledger fields: up to `MD_LEDGER_MAX` bytes is interpreted; longer comes out whole and literal.
`to_md` MUST re-emit the tree, never the original text, meeting five invariants: ASCII punctuation escaped outside code; no autolink trigger (`://`, `www.`, `@`) outside a span; no line forging a heading; no line made only of `-`, `=`, `*` or `_`; and each table row with the same cells in both models of `_gfm_row_cells`.
It MUST be linear in the field size and its output measure at most `64 × input + 4096` bytes.
Controls and invisibles MUST be filtered inside fences too.
`md_html()` MUST be the only HTML emitter: fixed tags only, text through `esc()` and no attribute except `class="ed"` on tables.
The preview, `.html` and `.imprimir` MUST interpret only `summary`, `impact` and `remediation`, and the prose if the template has `markdown`, each in its `<div class="md">`; the rest comes out literal.
- **WHEN** a hostile corpus of HTML, links, split autolinks, entities, bidi, ESC, tables and nestings at the cap and beyond; a hand-made bad `.md` per invariant; and the same corpus in a real ledger and draft.
- **THEN** the tree, the `.md` and the HTML contain only what is allowed, each checker detects its bad `.md`, and time and size stay under their bound.
- Limit: it is stricter than CommonMark in odd cases (`*a **b* c**` stays literal), and a cell with backticks is not idempotent when re-read.
- Limit: a field at the cap can give close to 1 MiB.
- Limit: a forged label (`- **Comando:** …`) inside an interpreted field looks like a real line: it is inherent to allowing lists and bold.

### REQ-RPT-102 — The prose figure is the only `![…](captura:…)` and its sha come from the same tree
Only the prose of the draft of a `markdown` template MUST be able to cite screenshots, with the exact form `![` + caption of 1 to 120 characters without `]` + `](captura:` + 64 lowercase hex + `)`, alone on its line and at top level; anything else is text.
`citations` MUST be the walk of the `fig` nodes of the same tree, with no separate regex, and empty with `capturas=False`.
The sha MUST be a live screenshot of that workspace; absent, altered or foreign gives the state that names it, never a silent omission.
Each citation MUST count toward `REPORT_IMAGES_MAX_BYTES` and be drawn with the caption of its node: in HTML with the module's figure; in `.md`, as a line in code spans.
Provenance lists them.
The format bar MUST insert only module constants and the validated sha256.
The preview MUST use the on-screen citations and warn that the 409 will arrive on saving if the screenshot is missing or the cap is exceeded; the downloads use the saved draft.
- **WHEN** the exact form and each variant of caption, hex, target and position; repeated citations; and an unsaved change.
- **THEN** only the exact form gives its sha and each state is told.
- Limit: whoever edits the draft with the same UID can cite: it does not prove authorship.
- Limit: a sha in the prose and in a sheet shares its size.

### REQ-RPT-105 — Each workspace's draft pins the copy of the template that draws it, and the store does not rewrite it
The first «Guardar» and «Usar la versión actual» MUST publish in `PINNED_DIR`, under `brand_root()`, the exact bytes of the template as `<name>-<sha256>.json`, and note that sha in the draft (`PIN_KEY`); the copy is published first, with a temporary file and `link`, without replacing.
The module MUST NOT rewrite or delete a copy, nor pin a template whose bytes do not match its sha.
The reference MUST be 64 lowercase hex before anything is opened; otherwise `invalid_draft`.
Each read MUST check, without following links, that the sha matches and that `validate_template` accepts the bytes: absent gives `pinned_missing`, and anything else `pinned_bad`, without touching the target.
With the copy absent or bad it MUST warn in Spanish and give 409 on the three downloads; the CLI fails without output and never falls back to the library.
If the copy cannot be published, the draft MUST NOT be written, on the web or the CLI.
A template that left the library MUST remain «No disponible», with downloads 404 and the draft kept.
The web MUST draw with the pinned copy, show the library's label and mark «versión anterior» only when the copy is older; «Formato» lists only the library.
With the copy absent or bad, the saved `orden` MUST be kept only if it is valid whole for the current template; otherwise the template's own is used with a warning.
- **WHEN** saving the first time, with the library changed and on update; altered, linked, special, absent or planted copies next to the draft; malformed references; concurrent saves; and the CLI.
- **THEN** a pinned workspace does not change a byte even if the library changes, updating leaves both copies and each failure gives its cause without writing.
- Limit: the store is per user and only grows.
- Limit: from the workspace one can only point to another already pinned copy or remove the reference.
- Limit: not covered by a case: a store without write permission gives 500 instead of the warning; the draft is not written either.

### REQ-RPT-106 — The template may carry own colors, header and footer, and a page break per section
`validate_template` MUST accept `colores` (exactly `lineas`, `numeros` and `franja`), `encabezado` and `pie` (two values of `POSICIONES` each) and, per section, `pagina_nueva` only with `true`, which does not count as a mode.
Accent `propio` MUST require `colores`, and without it `colores` is rejected.
Each color MUST meet `COLOR_RE` and the contrast of REQ-RPT-052; the rejection names the key and gives the measured value truncated to one decimal with a comma.
`pagina` MUST appear at most once among the four effective positions, completed with `RUNNING_DEFAULT`.
Colors MUST come out only through `molde_css`; in the download the counter goes in the `@page` box of `PAGE_BOX`, and the preview shows a fixed `N / M`.
`pagina_nueva` gives `<section class="pn">`.
Without this vocabulary, bytes and hashes MUST be the baseline's.
- **WHEN** each valid and invalid combination, in the preview, the downloads and the CLI.
- **THEN** the invalid is rejected naming file and key; the valid draws bands and breaks, and the styles fit in `CSS_MAX_BYTES`.
- Limit: the page number is painted by the viewer; one without margin boxes does not show it.

### REQ-RPT-107 — Preview without reload
`POST /w/<ws>/reporte/fragmento` MUST apply the defences of REQ-RPT-019 and the form validation, accept only `accion=previsualizar` without another button (400 otherwise) and never write.
It MUST run the same preview as the page, with fresh reads and no cache, and keep its rejection codes without returning the page.
Only if that view gives 200 and the received `marco`, 64 hex, equals the computed one, MUST it return exactly the bytes of the `div.preview` node; if anything is missing or differs, an empty 409 to request the full view.
The frame MUST be the SHA-256 of the whole page, pinning only the inputs of `MARCO_CANONICO` (sheet, fingerprint, values, status, rows, back and screenshots): any other visible change, data or style alters it.
Every response MUST carry CSP `default-src 'none'; frame-ancestors 'none'`, `nosniff`, `no-store` and `Cross-Origin-Resource-Policy: same-origin`, without `Access-Control-*`; only the 200 fragment is `text/html`.
The script MUST make one request at a time, request nothing with a body identical to the last accepted, and refresh after a pause only if the sheet weighs less than `PAUSA_MAX_BYTES`; otherwise it warns and leaves the button.
With 409 or 422 after a click it MUST resubmit once through the native path; on another failure it keeps the text and the sheet with a warning.
Save, the shortcut and dropping rows are always native.
On returning from a native report preview it MUST restore panels, rows and scroll (REQ-RPT-071), except with alerts, a different structure or invalid memory.
- **WHEN** the same body through the page and through the fragment, in each view; absent, old and malformed frames; extra buttons; each rejection; and the script with responses of each class.
- **THEN** the fragment is identical to the page's node, every disagreement gives 409 and no failure loses text.
- Limit: changing the title, the label, a counter or the order of classifications may require a reload, like the first refresh after adding a template.
- Limit: the real browser stays outside the gate.

### REQ-RPT-108 — A screenshot pasted into the prose
`POST /w/<ws>/reporte/captura` MUST add a single PNG or JPEG image to the gallery, without writing the draft or the ledger.
After peer, Host, method, route, site and origin checks it MUST enforce the multipart cap pinned in the test as `CAPTURE_MAX_BODY` (`GALLERY_IMAGE_MAX_BYTES + MAX_BODY`), parse multipart, locate the workspace and require a single `captura` ticket bound to it.
An oversized body or text gives 413, malformed multipart 400 and an invalid ticket 403.
The headers of REQ-RPT-107 apply.
The server validates in order count, bytes, content, dimensions and pixels, and the gallery cap on saving (REQ-RPT-059 and REQ-RPT-060).
It answers 422 with a single phrase of those pinned in the test as `FRASES_CAPTURA` according to the reason (format, size, count or full gallery); another gallery conflict gives an empty 409; the received text is never reflected in the DOM; an unknown phrase shows the generic notice.
In the page, pasting or dropping an image into the prose area of a row with a Markdown bar of `#borrador`, when `#captura` exists, MUST leave the native paste if `clipboardData.types` contains `text/plain`, check count, type and bytes before uploading, start no other upload while one is in progress and show the notice next to the bar concerned.
Only a 200 whose sole body is the 64 lowercase hex of the SHA-256 MUST allow inserting the citation of `MD_BAR_CAPTURA` alone on its line, through `setRangeText` at the end of the original selection or at the end of the field if it changed during the upload.
The page then marks unsaved changes, warns and applies the pause rule of REQ-RPT-107.
After a valid upload, all the bars offer the new screenshot without reloading and keep their choice; a repeated one does not duplicate options and an error does not alter the list.
- **WHEN** valid and invalid uploads, oversized bodies, bad tickets, malformed multipart, a full gallery; the DOM simulation of paste and drop.
- **THEN** each answers with its exact status and phrase; only a valid 200 inserts the citation; nothing else is written.
- Limit: the visual content of the pixels is not inspected.
- Limit: a wrong screenshot stays in the gallery until removed in «Adjuntos», even if the citation is deleted or the text discarded.

### REQ-RPT-109 — Route `POST /w/<ws>/reporte.pdf`: defences, turn, pins and PDF projection
`POST /w/<ws>/reporte.pdf` MUST apply the defences of REQ-RPT-019 before reading the ledger or invoking the runtime, with `GET` 404, no query in the URL, `Content-Type: application/x-www-form-urlencoded`, the exact fields of `PDF_FIELDS`, those of `PDF_DATA_FIELDS` non-empty and its own ticket bound to the workspace.
It MUST then take the turn (`pdf_turn`), build the saved download with a single read per datum and resolve all its 409 (ledger, template, brand, client logo, draft, pinned copy, screenshots and their caps) before any execution; the turn lasts until the response is sent and is always released.
Only with `pdf=True`, the sheet MUST add a PDF style, an index after the cover and `s-N` and `h-N` targets; removing them recovers every byte of the ordinary HTML.
Each finding points to its first sheet or row.
The HTML MUST go through stdin.
Only with exit zero, complete input and an intact PDF of up to 32 MiB MUST it answer 200 `application/pdf` as a `.pdf` attachment, with `nosniff`, `no-store`, `Cross-Origin-Resource-Policy: same-origin` and CSP `default-src 'none'`.
Failures MUST give: busy turn or manual recovery, 409; no Podman or no image, 503 without executing (the second says how to build it); build error, 500; code 78 or invalid output, 502; engine deadline, memory or signal, 504; cancellation, 503.
It MUST NOT deliver partial outputs, internal diagnostics or stderr.
Only an exportable report MUST offer «Descargar PDF (con índice)», as a native form in a new tab, without querying the runtime on GET and keeping «Exportar PDF»; with an unsaved draft the script holds it with a warning, and a clean submission is repeatable.
- **WHEN** each defence and each 409 reason separately, a build exception, each simulated engine result, the projection in both languages and the menu with and without JavaScript.
- **THEN** each case gives its code and warning without leaking anything, no earlier rejection invokes the CLI, and `.md`, `.html` and `.imprimir` do not change.
- Limit: the gate uses an engine double; pagination and the targets of rows without a sheet are checked on the real PDF, outside the gate (REQ-RPT-110).

### REQ-RPT-110 — Isolated execution and a single PDF turn
The install MUST stay out of the web and out of root: only `./setup.sh`, `--pdf [file]` or the interactive launcher's offer, with a verified local file and an affirmative answer.
Refusal, EOF or check mode install nothing.
The launcher MUST ask only when the absence of the pinned image is verified and check it again under exclusion before importing and validating ID and digest; a pending mark, an error or another install prevent it, and PDF stays unavailable.
Only on Kali x86_64 without Podman MUST it use APT, for fixed packages.
The module MUST run only the image and binary pinned in `pdf_release.py` and `pdf.py`, through a verified descriptor, working directory `/`, fixed arguments, a closed environment and a private policy created when the server starts.
It MUST validate the rootless store, cgroup v2, its controllers and the image; on Kali also systemd, seccomp and the user maps.
With FIPS active, or unable to rule it out, it does not start; only Kali x86_64 with its exact kernel and executable may lack the sysctl.
It MUST NOT disable protections.
The process MUST run without privileges, network, volumes, cache or dumps, with an ephemeral 32 MiB `/tmp`, and check 512 MiB, zero swap, one CPU and 64 processes before reading stdin (78 if not).
It admits only embedded PNG and JPEG.
There MUST be a single turn per UID under `flock`.
The `P` mark is synchronized before start and returns to `L` only after collecting the CLI and proving its withdrawal; in doubt, the next attempt stays blocked.
Only the own name is cancelled.
The web tests MUST install, before listening, a double of `subprocess.Popen` and `os.execv` that never reaches the real Podman and records any unexpected process or access as a failure.
- **WHEN** each install answer and state; inconsistent environments; deadlines and stops in each phase; a second competing module; and the pinned samples of the double with unexpected calls.
- **THEN** there are never two renders nor a load without permission, doubt keeps the block and no test touches Podman.
- Limit: the gate simulates the processes; the real isolation and PDF are validated separately, in a synthetic store, and activation requires the operator's check (`./setup.sh --pdf-help`).

### REQ-RPT-111 — The findings library is local, closed and safe against invalid paths and payloads
The library MUST live in `$XDG_CONFIG_HOME/gekko/hallazgos/` (or `$HOME/.config/gekko/hallazgos/`), outside the repo; reading a missing folder does not create it.
An unsafe path, a linked component or a disallowed owner MUST fail closed.
Each entry MUST be strict UTF-8 JSON of up to `LIBRARY_ENTRY_MAX` bytes, with unique keys and only `LIBRARY_FIELDS`, validated again on read; it MUST NOT store `id`, provenance, evidence or status.
The store MUST use random 16-hex IDs, 0700 folders, 0600 files, `web_open` without following links and `replace_file` with fingerprint and lock.
Under one lock it MUST check the `LIBRARY_MAX` cap (blocks additions, not edits) and unique titles (NFKC, casefold, spaces), with a fresh read of the directory.
An invalid entry, link, FIFO or directory MUST be omitted with a warning that names only the ID; an unrecognized name is only counted.
A batch MUST be validated whole before writing and, if it fails midway, revert only what that attempt wrote; if it cannot, `library_rollback` says how many entries remained.
The addition MUST first note a line in `<root>/.gekko-state/biblioteca/<ws>.jsonl` (`append_retention`: append-only, 0600, links not followed, with workspace and record validated before creating folders).
A trace that cannot be written MUST prevent the addition (`retention_unwritable`); if it was noted and the entry was not saved, it is kept and reported (`retention_orphan`).
Before filling or creating, the server MUST repeat the guard with the current scopes: a match gives 409 without writing or prefilling.
Filling MUST NOT persist anything until «Guardar» of the edit; creating a hypothesis requires artifact and quote written separately (REQ-RPT-008).
Deleting MUST ask for a confirmation with its own ticket and checkbox, and check under lock the current identity (type, device and inode); it unlinks a link or FIFO without following it and never deletes a directory.
Importing from SysReptor MUST read a single file of up to 4 MiB and 64 levels, strict JSON, count the quota before validating and apply the closed table `title`, `impact`, `recommendation`→`remediation`, `references`; the rest is ignored.
The import MUST NOT write the ledger or the trace, MUST pass the guard and reject with reasons from a closed list (at most 20 rows shown), without reflecting the file name.
An invalid value of `para` or `biblioteca` MUST NOT come out in the HTML, and a ticket of another line gives 403.
- **WHEN** valid, planted or broken entries, folders and traces; batches failing midway; forms with foreign tickets, repeated fields or old identity; valid, invalid, at-cap and over-cap imports.
- **THEN** 403 for ticket, 400 for shape, 413 for size, 422 for content and 409 for conflict, writing nothing in any; success is 303 and keeps the workspace prefix.
- Limit: an abrupt cut can leave a trace line without an entry, a fragment or part of a batch.
- Limit: the trace has no size cap.
- Limit: deletion is not secure (it does not overwrite).
- Limit: SysReptor severity and CVSS are not imported until there is a real versioned export.

### REQ-RPT-112 — Classification in the finding card and client outputs
The card MUST distinguish the optional main CVE from references, zero from a missing score, and the recorded severity from the technical band; a version is attributed only to a score backed by its vector. Documents MUST respect the template's selection in both languages, without edit messages or generated links to CVE.org.
- **WHEN** missing, historical, zero or anomalous values are read and a main CVE, a related reference and a different recorded severity are projected in technical, executive and custom templates.
- **THEN** "Sin calcular" is distinguished from "Ninguna", references stay separate and chosen fields appear once per card; the technical report shows the known version and band next to the score; the default executive keeps its four columns; choosing the score adds no omitted vector, CVE or justification.
- Limit: the identifier's existence and its match with the text are the author's responsibility; pagination is reviewed in a browser.

### REQ-RPT-113 — `evidence_shot.py`: a redacted PNG card with provenance, no network and no processes
`.claude/tools/evidence_shot.py` MUST reject symbolic links in both the existing parent directories and the final file (`O_NOFOLLOW`), open for `--input` only a regular file of up to 256 KiB (more is rejected, not truncated), compute the sha256 of the raw file, strip ANSI, controls and format characters (`Cf`) and accept `--lines A:B` (up to 200 lines; without `--lines` it trims to 200 and says so).
It MUST redact by default, in linear time, `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` (at the start of a line or embedded in commands or JSON), JWTs, NTLM pairs and hashes (`LM:NT` and `$NT$`) and PEM private-key blocks (even truncated without `-----END`), keeping the line count; `--no-redact` turns it off and `--redact-auto` is an alias.
It MUST draw the card with Pillow, up to 2400×4000 px, without metadata chunks, validated with `validate_image`, with optional `--highlight` and the bar `<basename> · sha256:<12 hex> · L<a>-L<b> · redact=<on|off>`.
It MUST write atomically without following links, open no sockets or processes and fail, never skip, if Pillow is missing.
- **WHEN** inputs with synthetic credentials (HTTP headers, `curl -H`, JSON, `U+200B`, truncated PEM and 256 KiB of `eyJ`/PEM filler), very long lines, links in the file or parent directory, more than 256 KiB and a link as destination, with `socket.socket` and `subprocess.Popen` patched to fail.
- **THEN** the card meets the caps and the linear redaction, hostile input is rejected without writing anything and the bar carries the sha256 of the original.
- Cases: `selftest_evidence_shot` in `.claude/tools/findings_selftest.py` and `evidence_shot.py selftest`.
- Limit: redaction is by pattern and does not cover a loose 32-hex NT hash without prefix, `X-Api-Key` or `curl -b`; the card is visual evidence, not proof by itself.

### REQ-RPT-114 — Reports starts from the TUI and names the missing key
`/gekko-report` MUST work only in the TUI with a configured workspace and MUST call `findings_web.py ensure` without arguments from the operator or the model.
Activating a pending workspace MUST do the same unless the launcher received `GEKKO_REPORT=0`.
`GEKKO_REPORT_URL` MUST change only if `ensure` exited 0 with a loopback URL.
If the installation asks for a key and the module does not have it, the notice MUST say so instead of «PostgreSQL inaccesible».
- **WHEN** the command runs outside the TUI, with an active workspace, with a failed `ensure` and with an output that is not a loopback URL; a pending registration is activated with Reports requested and disabled; and the index cannot read PostgreSQL with and without the key in the environment.
- **THEN** outside the TUI nothing runs; on success it publishes the URL and shows it; the other two keep the previous URL; the activation calls `ensure` once or not at all; and only without the key does the index name it.
- Limit: a module already up without the key is adopted as it is: it must be stopped first.
- Limit: a present but wrong key still shows as «inaccesible».

### REQ-RPT-115 — Reports in English or Spanish, without touching data or deliverables
The interface MUST be drawn in the language of the `gekko_idioma` cookie (exactly `es` or `en`); without it, in the language saved from the TUI; if that file cannot be read or the TUI would reject it (more than 1024 bytes, a foreign or missing key, a value outside its lists), in English, the default of this edition.
The English catalogs MUST load all or none: if one is missing, damaged or not an object of texts, the server starts and the whole interface falls back to the source (Spanish) texts.
`POST /idioma` MUST follow the rules of `/tema`: same origin, only those two values and a validated `volver`.
It does not write to disk.
Values inserted into a text MUST be shown literally.
The interface language MUST NOT change the findings, what is stored, what is sent to the Provider or the deliverable.
In English the CSP MUST authorize exactly the served script.
- **WHEN** a page is requested without a cookie, with the TUI preference in English, damaged, rejectable or absent, and with valid and invalid cookies; the catalogs are loaded with one absent or invalid; a valid `POST /idioma` is sent, with a foreign value or destination and from another origin; and the same report is downloaded with the interface in each language.
- **THEN** the exact cookie decides and then the TUI; the preference the TUI rejects gives the default language and an invalid catalog gives the source texts; only the valid submission sets a cookie; the CSP hash is the script's; and the deliverable bytes are equal.
- Limit: an untranslated message shows in Spanish.
- Limit: `tools/i18n-check.py` requires the English of marked texts, it does not detect those nobody marked.
- Limit: the TUI's value lists are copied into `i18n.py`; a test compares them with those of `toolbox/panel/`.
