# Findings ledger

[Trust boundary and rules](../SECURITY-GUARDRAILS-SPEC.md)

Cases run in `python3 .claude/tools/findings.py selftest` (lines `ok REQ-LED-…`), `findings_pg_selftest.py` and the report module's web tests.
All of them work on ledgers in temporary directories.

### REQ-LED-001 — Narrative and classification fields: optional, with validated format and no write on an invalid value
`add` and `set` MUST accept `summary`, `impact`, `remediation`, `cvss`, `cwe` and `cve` and store them in the row only when passed.
`cvss` MUST be a number from 0.0 to 10.0, `cwe` MUST have the form `CWE-<digits>` and `cve` the form `CVE-<4 digits>-<4 or more digits>`; on a value that does not comply, the command MUST exit ≠ 0 with a message that names the field and MUST leave the ledger byte for byte the same.
A row without those fields MUST keep working in `list`, `render` and `set`.
`cvss_vector` and `cvss_justification` go through the same single rule `validate_field` (REQ-LED-008) used by the CLI, the chat and the web editing.
- **WHEN** `add` with the six fields and `set` that changes each one; `add` and `set` with none; and, for each validated field, values out of form or range, comparing the ledger's sha256 before and after.
- **THEN** the row carries the values (`cvss` as a number) and only the keys passed; each invalid value exits ≠ 0 naming its field and the sha256 does not change.
- Limit: it validates the form, not that the value is true (a nonexistent CWE or CVE passes; the CVSS is what the agent wrote).
  The validation of `summary`, `impact`, `remediation`, `cwe` and `cve` lives in `validate_field`, which the report module also uses (REQ-RPT-031/032), so the web and the CLI accept and reject the same values.
  Through the CLI a written field cannot be deleted, only replaced; only `set_row(drop=)` (the chat's "undo", REQ-LED-007) removes a narrative key.
  A row written by hand in the JSONL skips the validation.

### REQ-LED-002 — `render`: confirmed and corroborated by default, six fields, two languages and fenced values
`render` MUST project by default only `confirmed` rows with visible `corroboration` (controls and invisible characters count as nothing) and, apart under "Remediated (N)", the `remediated` rows with corroboration and note (REQ-LED-011); with `--all`, every row.
It MUST show the six fields of REQ-LED-001 and, when present, `cvss_vector` and `cvss_justification` right after `cvss`.
Any value with backticks or line breaks MUST go in a fence longer than any run of backticks in it; `id`, `title`, `severity`, `status`, `target`, each step and the `kb` list MUST each be a single inline code span, so that outside those spans the Markdown does not change with the value.
No report MUST show the `blocker` of a `confirmed` or `remediated` row, nor the KB reference; the ledger keeps them.
`--lang en|es` MUST translate only the labels (`LABELS`), with `en` by default; an unknown language fails without printing.
`render --tipo <name> [--borrador F]` MUST produce exactly `render_report` with a valid template; without `--tipo` it produces `render_md`.
An unknown name, an invalid draft, `--borrador` without `--tipo` or `--all` with `--tipo` MUST exit ≠ 0 without printing a report.
`validate_draft` MUST require a JSON object with offered keys, text of up to 4096 bytes per field and one line in single-line fields.
`render_report` MUST carry a cover page with default values, numbered sections and counts in the document's language; without `--workspace` the name appears only when the ledger lives under `engagements/<codename>/`.
- **WHEN** rows in every state, with and without useful corroboration; the same hostile values (HTML, links, emphasis, backticks, `\`, `#`, `|`, empty) in each field; both languages; and each invalid combination of options.
- **THEN** only the due rows appear, EN and ES differ only in labels and, with the spans removed, the hostile report has the same skeleton as a neutral one.
- Limit: a non-empty `corroboration` does not prove a second independent signal.
  The spans oracle is a CommonMark regex, not a parser: a viewer that does not honour it may interpret the value.
  `render` prints the ledger and draft values to stdout without removing ESC or OSC.

### REQ-LED-003 — `confirmed` requires corroboration, `needs_validation` requires a blocker, and `add` accepts neither
**Shared creation.** Only `cmd_add` (`web=False`) and `library_views.post_hypothesis` (`web=True`) MUST call `findings_pkg.ledger.add_row`, which returns the id or raises `Refusal`.
The CLI keeps its rows, messages and exit codes.
The web MUST create exclusively `hypothesis` rows in an existing ledger, with the evidence of REQ-RPT-008.
Checking the quote at creation does not replace the corroboration nor the new check of the artifact on confirm (REQ-LED-012).
- **WHEN** `selftest_library_ledger` inspects the two callers, freezes the CLI clock and tries to force the status from the web, with a missing, corrupt, linked, FIFO and oversized ledger.
- **THEN** each caller uses its mode, the CLI row keeps its bytes and the status field foreign to the form is rejected without writing.

`set` MUST refuse to move a row to `confirmed` without `corroboration` and to `needs_validation` without `blocker`; a blank text (only spaces) MUST count as absent; the refusal MUST NOT write anything, nor the new fields the same call carries.
`add` MUST refuse to create a row in `confirmed`, `needs_validation` or `remediated` (the `remediated` rule is REQ-LED-011).
- **WHEN** `set --status confirmed` without corroboration and `set --status needs_validation` without a blocker, alone, accompanied by fields of REQ-LED-001 and with a one-space corroboration or blocker; the same `set` with their corroboration or blocker; and `add` with each of those two statuses.
- **THEN** the refusals exit ≠ 0 and the row stays as it was (status and fields); with corroboration or blocker the status changes and the text stays in the row; `add` exits ≠ 0 and the ledger gains no rows.
- Limit: the corroboration is a non-empty text: nothing checks that it describes a second independent signal.
  A row written by hand can say `confirmed` without corroboration; the report module flags it (REQ-RPT-004) with the same `_blank` rule, the ledger does not prevent it.
  The web uses `set_row` and shares these rules; it does not make them stricter.

### REQ-LED-011 — `remediated`: only from `confirmed`, with a retest note, and apart in the report
`set` MUST refuse (writing nothing) to move a row to `remediated` from a status that is not `confirmed` or `remediated`, without `corroboration` or, on entering, without a non-blank `retest` in that same call (a note from a previous cycle does not count).
`add` MUST refuse to create a row in `remediated`.
`remediated` → `confirmed` MUST be valid and `remediated` → `remediated` without `retest` MUST keep the note.
`retest` MUST be written only if the target status is `remediated`.
`included` MUST take the remediated rows with corroboration and note after the open ones; the count by severity MUST count only the open ones; without `remediated` rows every output MUST stay byte for byte the same.
- **WHEN** `set --status remediated` from corroborated `confirmed` with and without a note (also blank), from `triaged`/`hypothesis`, without corroboration; the same status over `remediated`; `set --status confirmed` over a remediated row; `add --status remediated`; `list --status remediated`; the real CLI with `--retest`.
- **THEN** the refusals exit ≠ 0 naming the rule and the ledger's sha256 does not change; with a note the status changes and the note stays; going back to `confirmed` leaves the note as history; `add` gains no rows; `list` filters.
- Limit: the note is text: it does not prove that the retest happened; one note per row (re-entering `remediated` replaces it); a model may call `findings.py set` (`ledgerCliOnly`) under the same rules as for `confirmed`.

### REQ-LED-012 — `confirmed` requires a quote that appears verbatim in the artifact
`set_row` MUST refuse, writing nothing, to move a row to `confirmed` if the quote is blank (`no_quote`), if the artifact cannot be read inside the workspace (`artifact_unreadable`) or if the quote does not appear in its bytes (`quote_not_found`), case-sensitive and with ASCII whitespace collapsed.
The artifact MUST be a relative path with parts, without `..` or NUL, to a regular file without links, with an accepted owner (REQ-RPT-088) and of at most `LEDGER_MAX_BYTES`; the one the same call carries is the one checked.
The message MUST name the cause with fixed words (does not exist, not regular or link, owner, permission, size) and MUST NOT include bytes of the file or the host path.
On confirming it MUST store the quote and the `artifact_sha256` of the bytes read; `add --quote` and `set --quote` store the quote.
`remediated` and re-saving a row that is already `confirmed` MUST NOT check it again, unless the call brings an artifact or a quote; going back from `remediated` to `confirmed` does require it.
The web MUST apply the same rule with a 422 in Spanish, never an exception.
Control files are covered by REQ-LED-016.
- **WHEN** confirming with an absent, different, differently-cased or whitespace-collapsed quote; with nonexistent, linked, special, foreign-owner, unreadable, out-of-workspace or oversized artifacts; binaries; re-saving and remediating; through the CLI and the web.
- **THEN** each refusal gives its class and cause with the ledger byte for byte the same, and a valid call stores the quote and the sha256.
- Limit: it proves that the artifact contains the quote, not that the quote proves the finding (that is judged by `finding-verifier`); one character is enough.
  A screenshot alone is not enough: a text excerpt is needed.
  Rows confirmed before the rule are not re-checked.
  The artifact may change later: the sha256 betrays it, nobody watches it.
  The web has no field for the quote and does not say the cause.
  The gate simulates uid 0 (`selftest_confirmar_root`); the real test is manual.

### REQ-LED-016 — A workspace control file is not an artifact
`set_row` and `add` MUST refuse (`artifact_control`, writing nothing) to take as `evidence.artifact` a control file of the workspace (the ledger's folder): the ledger itself (by its name), `scope.txt`, `AUTHORIZATION.md`, `exec`, `evidencia/galeria.jsonl` and any path under `.gekko-web/` or `.pi-sessions/` (case-insensitive).
Confirming and the web creation of hypotheses (`_check_add_evidence`) MUST refuse with the same code when the opened file is, by `(st_dev, st_ino)`, the ledger, `scope.txt`, `AUTHORIZATION.md`, `exec`, `.gekko-web/comentarios.jsonl` or the gallery index (a hard link with another name).
The refusal MUST also apply to a row that already names one of those files (it cannot be confirmed), in the CLI (`add`, `set`) and on the web (status: 422 in Spanish).
`notes.md`, `loot/`, `scripts/` and a `scope.txt` inside a subfolder (`evidence/scope.txt`) remain valid artifacts.
- **WHEN** confirming with each control file as the artifact (also `./findings.jsonl`, a new path under `.gekko-web/` and two hard links made after the last save, to the ledger and to `scope.txt`);
  `scope.txt`, `exec`, `AUTHORIZATION.md`, the ledger and those two hard links with a simulated uid 0 owner (with uid 0 accepted when confirming, a root hard link does not fall into `artifact_unreadable` because of the owner);
  with `notes.md`, `loot/a.txt` and `evidence/scope.txt`;
  the real CLI `set --artifact scope.txt` (confirming or not) and `add --artifact findings.jsonl`;
  the web's status form with the ledger, `scope.txt` and `.gekko-web/…` as the artifact. For the web creation, a control file by name and by hard link in `selftest_library_ledger` and `selftest_library_web`.
- **THEN** the web creation MUST answer 422 without writing or revealing content or host paths.
  The control files give `artifact_control` (CLI: exit 1 naming "control file"; web: 422 with "archivo de control") and the ledger stays byte for byte the same; the legitimate ones confirm.
- Limit: it is a list of names plus the file's identity, not a proof that the artifact is evidence: a copy of the ledger or of `scope.txt` under another name (`cp`, not a hard link) still counts, and a hard link made before the last save points to an old inode (the ledger is replaced by rename) and is not recognised either.
  `AUTHORIZATION.md`, `exec` and `scope.txt` are watched only at the workspace root.
  What the model writes in `loot/` or `notes.md` can still be quoted: the quote proves the file contains it, not that it is true (limit of REQ-LED-012).

### REQ-LED-017 — The CLI sends no control characters to the operator's terminal
Everything the CLI prints with ledger text MUST go through the same cleaning as `comment list`: `list`, the line of `set` and any exit message (`SystemExit`) that quotes values come out without control (Cc) or format (Cf: ESC, OSC 52, bidi, zero width) characters and each line of the message without hidden line breaks.
`render` MUST NOT change because of this rule (REQ-RPT-051 covers the `.md`).
- **WHEN** a row with `\x1b]52;c;…\x07\x1b[2K` and U+202E in title, severity and status; the real CLI `list`, `set --status remediated` (a refusal that quotes the previous status), `set --summary`, `set --cvss-vector` refused because of the severity; and a normal row with accents in `list`.
- **THEN** no output carries a control or format character and the text stays readable; the output of the normal row is the same as before.
- Limit: only the CLI flow; a Python traceback quoting a value, or a `print` that does not go through `main`, is not cleaned.
  `render` prints Markdown, not terminal text.

### REQ-LED-018 — `--command-file`: the command from a workspace file
`add --command-file PATH` MUST read `evidence.command` from the workspace file `PATH` (via `read_field_file`) and store it exactly as `--command` with the same text would, shell metacharacters (`| $ & ; > <`) included.
The reason is that the line the guard sees stays clean (REQ-LED-024); the value read goes through the same path as the inline one.
- **WHEN** `add --command-file` with a file whose content carries `| $ && >`, and `add --command` inline with the same text.
- **THEN** both rows store the same verbatim `evidence.command` (only one trailing `\n` is trimmed).
- Limit: the path is relative to the workspace (the ledger's folder), never to the cwd; the content is an assertion, not proof (as the inline one).

### REQ-LED-019 — `--output-file`, `--quote-file`, `--corroboration-file`: the value from a file
`add --output-file`/`--quote-file` and `set --quote-file`/`--corroboration-file` MUST read that field from the workspace file (`read_field_file`) and store it like the inline flag, metacharacters included.
- **WHEN** `add --output-file`; `set --status confirmed --quote-file … --corroboration-file …` on a row with an artifact, with content carrying `| $ &`.
- **THEN** the row stores `evidence.output`, `evidence.quote` and `corroboration` with the files' content, and the confirm proceeds.
- Limit: `set` has no inline `--command`/`--output`, so no `-file` for them either; each `-file` mirrors only an inline flag the subcommand already has.

### REQ-LED-020 — An inline flag together with its `-file` is rejected
`_resolve_field_files` MUST refuse (`field_file_conflict`, writing nothing) when both the inline flag and its `-file` are given for the same field (for example `--quote` and `--quote-file`), in `add` and `set`.
- **WHEN** the real CLI `add --command … --command-file …` and `set --quote … --quote-file …`.
- **THEN** both exit ≠ 0 with "not both" in the message and the ledger stays byte for byte the same.
- Limit: a blank inline value (default `""`/`None`) does not count as present; only an inline with text collides with the `-file`.

### REQ-LED-021 — The value file is confined to the workspace and is not a control file
`read_field_file` MUST refuse (reading no byte, writing nothing) a blank, absolute, `..`-containing or NUL-containing `PATH` (`field_file_unreadable`).
It MUST open with `web_open` without following links and only a regular file (an escaping link, a FIFO, a directory or a missing file are rejected).
It MUST reject a workspace control file by name (`refuse_control_artifact`) and by inode (`_control_files`).
As for `evidence.artifact` when confirming (REQ-RPT-088), a uid-0 value file (the rootful toolbox) is readable (`read_owner=0`): it is an assertion, not proof.
- **WHEN** `read_field_file` with blank, `/etc/passwd`, `../x`, `sub/../../x`, a NUL path, `scope.txt`, `findings.jsonl`, an escaping symlink, an internal symlink, a directory and a missing file; the real CLI `add --command-file scope.txt`.
- **THEN** each case raises `Refusal` and neither reads nor writes; the CLI exits ≠ 0 and the ledger is unchanged.
- Limit: `read_owner=0` only enables reading a uid-0 0644 file confined to the workspace.
  `evidence.artifact` accepts that same owner when confirming (REQ-RPT-088) and keeps its other checks (verbatim quote, stored sha256).

### REQ-LED-022 — A quote read from a file still goes through the verbatim match
A `--quote-file` MUST undergo the same check as `--quote` on confirm (REQ-LED-012): the value read must appear verbatim (ASCII whitespace collapsed) in `evidence.artifact`, or `confirmed` MUST be refused without writing.
- **WHEN** `set --status confirmed --artifact ART --quote-file Q` with a `Q` not in `ART`, and with one that is.
- **THEN** the first exits ≠ 0 (`quote_not_found`) and the ledger is unchanged; the second confirms.
- Limit: reading the quote from a file relaxes no validation; it only changes where the string comes from.

### REQ-LED-023 — The value file has a size cap
`read_field_file` MUST refuse (`field_file_too_large`, writing nothing) a file over `FIELD_FILE_MAX_BYTES` (64 KiB); a file exactly at the cap MUST be read.
Non-UTF-8 content MUST be rejected (`field_file_not_text`).
- **WHEN** `read_field_file` with a file of `FIELD_FILE_MAX_BYTES + 1` bytes, one exactly at the cap, and the real CLI `add --command-file` with the large file.
- **THEN** the large one is rejected and the CLI leaves the ledger unchanged; the one at the cap is read whole.
- Limit: the cap stops a file pasted by mistake; a real `--command`/`--quote` is a line or a paragraph, well under 64 KiB.

### REQ-LED-024 — With fields read from files, the CLI line passes the ledger exemption
With free-text fields read from files, a real `findings.py` call (`set --status confirmed … --quote-file … --corroboration-file …`) MUST contain none of `` ; & | $ ` < > `` so that `ledgerCliOnly` ALLOWS it; the same call with those values inline and metacharacters MUST stay BLOCKED.
The `ledgerCliOnly` function MUST NOT change because of this rule.
- **WHEN** `ledgerCliOnly` on a confirm line with `--quote-file`/`--corroboration-file` (clean) and on the equivalent with `--quote '… | $(id) > x'` and `--corroboration 'a & b'`.
- **THEN** the clean one gives `true` (allows), the inline one with metacharacters gives `false` (blocks).
- Limit: the guard is not loosened; the fix lives in `findings.py` (reading from a file) and in the model sending clean lines (the launcher's prompt, outside the boundary).
  `ledgerCliOnly` still rejects any metacharacter, also with `-file` if the model adds one.
- Cases: the guard selftest (`toolbox/gekko-guard-selftest.ts`).

### REQ-LED-013 — `refuted` requires a refutation note
`set_row` MUST refuse (`no_refutation`, writing nothing) to move a row to `refuted` from another status without a non-blank `refutation` in that same call; a text of only spaces MUST count as absent.
The note MUST be written only when the target status is `refuted`; `refuted` → `refuted` without a note MUST keep the previous one, and leaving `refuted` MUST leave it as history.
`render` and `render --all` MUST NOT change because of the note.
- **WHEN** `set --status refuted` without a note and with a blank note; with a note; a `refutation` sent with another target status; the same status on a row already `refuted`; leaving `refuted`; the real CLI with and without `--refutation`; `render` and `render --all` over rows with and without `refutation`.
- **THEN** the refusals exit ≠ 0 naming the rule and the ledger stays byte for byte the same; with a note the status changes and the note stays in the row; with another target status the note is not written; the old note survives re-saving and leaving `refuted`; both `render` give the same bytes.
- Limit: the note is text: it does not prove that the refutation happened or that it is correct (that is judged by `finding-verifier`); one note per row (re-entering `refuted` replaces it).
  A row can be refuted from any status, also from `confirmed`.
  `refuted` rows older than this rule have no note: they are read and re-saved the same, and the report module flags them (REQ-RPT-075).
  A row written by hand can say `refuted` without a note; the ledger does not prevent it.

### REQ-LED-014 — `derived_from`: which finding a finding derives from, validated against the ledger itself
`add --derived-from <id>` and `set --derived-from <id>` MUST store `derived_from` in the row (`add`: after `kb`; `set`: adds or replaces, with or without `--status`); without the flag the row MUST stay without the key and the ledger with the same bytes as before.
The value MUST be a visible text of up to 64 characters, without spaces or controls (`invalid`), and, against the rows loaded under the lock, MUST exist in exactly one row (`derived_from_missing`, `derived_from_ambiguous`), not be the row itself (`derived_from_self`) and not close a cycle (`derived_from_cycle`); every refusal MUST come before `_save`, with the ledger byte for byte the same.
The cycle search MUST be iterative and visit each row at most once: an old hand-written cycle that does not go through the row being changed neither hangs the CLI nor refuses it, and a chain of 10 000 rows does not exhaust recursion.
`render`, `render --all` and `render --tipo` MUST NOT change because of the field.
- **WHEN** values that are blank, with spaces or line breaks, with ESC, of 65 characters and not text;
  an absent id, the row's own, one repeated in two rows, and cycles of 2 and of 3 through `set`;
  `set` with `--status` over a ledger with a hand-written cycle unrelated to the row (with a 2 s cap);
  a chain of 10 000 rows with a `set` at the end and the attempt to close it from its head;
  the real CLI `add` with and without the flag, `add` with an absent parent, `set` with a valid and an absent parent;
  `render`, `render --all` and `render --tipo` technical and executive in `en` and `es` over rows with and without the field.
- **THEN** the refusals give the named code, the CLI exits ≠ 0 with `derived_from` in the message and the ledger's sha256 does not change; the valid cases store the field (without the flag, no key); the old cycle does not refuse and finishes; the `render` give the same bytes and do not show the value.
- Limit: the derivation is written by the model or the operator and proves nothing: only that the parent exists, is unique and there is no cycle is checked.
  One parent per row.
  A row written by hand skips the validation (absent or repeated parent, cycle, form).
  The CLI does not delete the field, only replaces it; the web and the chat do not write it (it is in neither `NARRATIVE_FIELDS` nor `EDIT_FIELDS`).
  Rewriting a row with `set` without `--derived-from` does not re-check the parent it already had.

### REQ-LED-015 — `technique`: the name of a `kb/techniques/` entry, with only its form checked
`add --technique <name>` and `set --technique <name>` MUST store `technique` in the row (`add`: with the other optional fields; `set`: adds or replaces, with or without `--status`); without the flag the row MUST stay without the key and the ledger with the same bytes as before.
The value MUST be a text matching `[a-z0-9]+(-[a-z0-9]+)*` of up to 64 characters; everything else (empty, only spaces, upper case, `_`, spaces, `../x`, `x.md`, `kb/techniques/x`, a leading, trailing or double hyphen, controls, 65 characters, not text) MUST give `invalid` naming `technique`, before the lock and without writing.
A well-formed name MUST be accepted even if it does not exist in the KB: `findings.py` does not consult it.
The field MUST NOT be in `FORMAT_FIELDS`, `NARRATIVE_FIELDS`, `EDIT_FIELDS` or `DROPPABLE_FIELDS` (neither the web nor the chat writes or undoes it).
`render`, `render --all` and `render --tipo` MUST NOT change because of the field.
- **WHEN** each bad value above against `_optional_fields`; one of 64 characters and a name that is not in the KB; the real CLI `add` with and without `--technique`, `set --technique` with `--status` and a second `set` that replaces it, and both with `Kerberoast`; the web's field tuples; `render`, `render --all` and `render --tipo` technical and executive in `en` and `es` over rows with and without the field.
- **THEN** the bad values give `invalid` with `technique` in the message and the ledger does not change; the good ones are stored, and the replacement leaves the last one; without the flag there is no key; the field is in no editable tuple; the `render` give the same bytes and do not show the value.
- Limit: the technique is written by the model or the operator and does not prove it is the right one or that it was tested; the form does not guarantee that the entry exists in `kb/techniques/`.
  A row written by hand skips the validation.
  The CLI does not delete the field, only replaces it.

### REQ-LED-025 — `references` and `remediation_term`: optional, validated in CLI/web and with no effect on templates that do not ask for them
`add` and `set` MUST accept a repeatable `--reference` (a list of 1 to 20 printable single-line strings of up to 512 characters, no controls or empties; in `set` it replaces the previous list) and `--remediation-term` (`short`, `medium` or `long`), rejecting any malformed value with `invalid` before writing.
`EDIT_FIELDS` and `?editar=1` MUST accept both fields with the same rules (clearing an existing field is 422 and deletes nothing); the `#registro` detail MUST show `references` as escaped plain text, never as an external `<a href>` (REQ-RPT-007).
The `tecnico` and `ejecutivo` templates MUST NOT change a single byte when a row carries `references` or `remediation_term`; `render_md` and any template listing them in `hallazgos.campos` MUST project them escaped.
- **WHEN** good and bad values (empty list, >20, >512, newlines, U+2028, controls, a term outside the list) are validated via API, CLI and `POST …/editar`; `tecnico`, `ejecutivo`, `render_md` and a template that asks for both fields are rendered over rows with hostile text.
- **THEN** invalid values are rejected without writing; the detail escapes `references` with no `<a `; `tecnico` and `ejecutivo` give exactly the same bytes with and without the fields; `render_md` and the opt-in template show them escaped.
- Limit: `references` does not check that a URL resolves nor turn it into a link; a row written by hand skips the validation.

### REQ-LED-004 — Corrupt ledger: a line that is not a UTF-8 JSON object stops `list`, `render`, `add` and `set`
The reader (`_scan`) MUST split the file only on `\n` breaks and classify as bad, with its line number, every non-empty line that does not decode as UTF-8, is not JSON, is JSON that is not an object, carries an integer exceeding the digit limit or a nesting the parser rejects, uses the constants `NaN`, `Infinity` or `-Infinity`, or a number that overflows to infinity (`1e400`).
It MUST NOT throw on any line.
`list`, `render`, `add` and `set` MUST exit ≠ 0 with a message containing `corrupt ledger` and that number, without a traceback, and MUST NOT write.
- **WHEN** a ledger with one valid row followed by, in turn: text that is not JSON, `42`, `[]`, `null`, `"x"`, a line with non-UTF-8 bytes, a 5000-digit integer, a 100000-level nesting, `{"status":"confirmed","cvss":NaN}`, `Infinity`, `-Infinity` and `{"id":"F-2","cvss":1e400}` (with a `set` over another row, which rewrites nothing);
  each of the four commands over it;
  and a file with a stray `\r` between two objects.
- **THEN** each command exits with `corrupt ledger` and the bad line's number; the file does not change; the stray `\r` does not split the line.
- Limit: the report module still shows the interpretable rows (REQ-RPT-004); the error identifies the position and a fixed cause.
  Legacy rows keep their historical types.

### REQ-LED-026 — Ledger version compatibility and precision
The reader MUST distinguish a missing version, an integer V1 and incompatible rows without disclosing their content.
Editing MUST keep the generation and the exact JSON values of the fields not edited.
- **WHEN** a mixed set with decimal extensions is edited, and a set with an incompatible declaration is read or edited.
- **THEN** extensions and generation persist; an incompatible declaration gives a positional diagnostic, lets the other rows be listed with a warning and blocks saving.
- Limit: the CLI, the report module and the panel share the same semantics over the same synthetic JSONL and previous publications stay intact; the PostgreSQL rehearsal adds import with provenance and mixed editing.

### REQ-LED-027 — Integrity and minimisation of the findings history
The history MUST compute changed fields by JSON comparison, cap their labels and bind the local seal to the row, its scope and its revision.
Continuity MUST require strictly increasing positive revisions, a first creation event from an accredited channel (or an edit from the imported initial revision), and agreement with the current row.
- **WHEN** the scope or bound revision changes, an edit reverses or repeats revisions, or an edit poses as a creation.
- **THEN** the seal distinguishes the change and validation rejects the impossible sequence as `history_incomplete`.
  Gaps between valid revisions of a row are allowed.
- Limit: the gate cases validate metadata and seal; `findings_pg_selftest.py` checks that PostgreSQL rejects querying and writing an affected row and that the first imported edit keeps legacy coverage.
  It also checks that two identical current rows with different histories produce the same report and assistant context, and that the history rejects a link to another workspace.

### REQ-LED-028 — Ordinary writes only with PostgreSQL active
Mutations of findings and their attachments MUST use a workspace with PostgreSQL active; JSONL stays available for reading and import checks.
The writers of the previous contract are exercised only under a private, explicit temporary test root.
- **WHEN** an ordinary operation tries to modify a non-activated JSONL record, a missing path or a target outside the test root.
- **THEN** the mutation is refused before creating or replacing files; read-only views stay available and say activation is required.
- Limit: the historical tests of the JSONL paths opt into a private temporary root via a fixture selector; real PostgreSQL is tested separately with a throwaway socket.
  That suite checks that an unsupported exchange preserves the JSONL and restores the previous generation only if the receipt is still absent.

### REQ-LED-029 — Execution authorship as an independent copy in the history
Every new `history` event on active PostgreSQL (`SCHEMA_VERSION = 2`) MUST record `author_kind`, `actor_session_id` and `actor_session_name` as an independent copy, keeping `person` and `reason` null.
A tuple with an inconsistent channel or invalid identifier MUST be rejected with `history_incomplete`.
Events from before the `1 → 2` migration or restored from `v1` backups MUST be projected as `desconocido` without rewriting; the CLI without a session identity MUST record `sin sesión` and the web `web`.
Purging closed sessions and terminal tasks MUST NOT delete or alter authorship already copied into `history`.
- **WHEN** `findings_selftest.py` evaluates `_authorship_label` with legacy, `no_session`, `web` and valid `session` tuples and six invalid combinations; `findings_pg_selftest.py` runs the `1 → 2` migration (with interruption before/after the SQL commit), `v1`/`v2` backups and the coordination purge.
- **THEN** the projected labels match (`desconocido`, `sin sesión`, `web`, validated session name), the six invalid tuples raise `history_incomplete`, historical copies stay intact after purge and isolated restore, and `person`/`reason` stay null.
- Limit: `actor_session_id` and `actor_session_name` express an identity declared per process under the same local UID of the Unix socket, not an identity authenticated cryptographically against other processes of the same user nor a human person (`person` stays null).
  Subagents get no automatic guard coverage.

### REQ-LED-030 — Mandatory freshness (`expect`) and CLI lockout on a degraded or expired `GEKKO_COORD_STATE`
In every workspace with active PostgreSQL, `set_row` and the CLI `findings.py set` (with or without a Pi session) MUST prove the freshness of the row read (`expect`): missing or blank MUST be rejected with `expect_required` and a stale fingerprint with `stale`, without modifying the row or creating a `history` event, keeping `--*-file` files intact and exposing no decoy values in errors.
In the web on active PostgreSQL, a missing mandatory `visto` keeps the `HTTP 400` rejection (REQ-RPT-019) and a stale one MUST give `HTTP 409` keeping the edited fields in the form (and `409` without mutation in `apply_proposal` and `undo_proposal`).
While `GEKKO_COORD_STATE` is set and is `degraded`, `expired`, of another workspace, corrupt, a symlink or readable by others, every `findings.py` mutation MUST fail closed before touching the ledger, even if PostgreSQL is back.
`findings.py list --expect` MUST print each row's fingerprint only when asked explicitly.
- **WHEN** `findings_selftest.py` runs `findings.py add`/`set` with `GEKKO_COORD_STATE` `degraded`, `expired`, another workspace, corrupt and mode `0644`, and compares `list` with and without `--expect`; `findings_pg_selftest.py` also exercises `expect_required`, CLI/web `stale`, `A → B → A`, narrative deletion, `apply_proposal`/`undo_proposal`, evidence, byte-for-byte preservation of `--*-file` and no decoys in `stderr` or `history`.
- **THEN** each invalid or degraded state fails closed (`coord_degraded`, `session_expired` or `invalid_session`) without mutating the ledger; `list --expect` includes the exact fingerprint only on request; stale edits on PostgreSQL (including `apply_proposal` and `undo_proposal`) alter neither the row nor the history.
- Limit: mandatory `expect` applies only to workspaces with active PostgreSQL; legacy JSONL-only unit fixtures are outside it.
  The `GEKKO_COORD_STATE` check defends against accidental degradation and the model's `bash` environment, not against other processes under the same local UID, and it does not cover subagents automatically.

### REQ-LED-005 — Simultaneous additions: 20 `add` processes leave 20 rows with 20 distinct ids
`add_row` MUST hold the same `_locked` in the CLI and the web from before loading the rows until the save ends, including the id assignment and, on the web, the evidence check.
- **WHEN** `selftest_library_ledger` interleaves CLI and web additions in a temporary ledger.
- **THEN** one row remains per addition and their ids are distinct and match the returned ones.

`add` and `set` MUST take an exclusive lock before reading the ledger and release it after writing it.
- **WHEN** the selftest launches 20 real `add` processes at once over a temporary ledger and waits for all of them.
- **THEN** the ledger has 20 rows with 20 distinct ids.
- Limit: the lock is `flock` on the ledger's directory: Linux only and only between writers that use the same lock of `findings_pkg.ledger`; whoever writes the file on their own does not honour it.
  Tested on btrfs and tmpfs, not on a network filesystem.
  Without the lock the same test left 17 rows.

### REQ-LED-006 — Row integrity: ids, duplicate id, partial or wrong-typed rows and saving that does not follow links
`add` MUST assign `F-<n+1>` from the highest numeric id, and `set` MUST refuse when the id appears zero or more than one time.
`list` and `render` MUST NOT fail on partial rows or on rows with wrong types.
Saving MUST NOT leave its temporary file, follow a link planted at that path or fail on a lone surrogate, which is read back the same.
A new ledger MUST be born `0660` if its folder has a default ACL (the toolbox workspace) and `0600` otherwise, whatever the umask; an existing one keeps its mode (REQ-LED-007).
Every CLI read MUST go through `_read_regular`: a link or a FIFO gives `not_regular` and more than `LEDGER_MAX_BYTES` gives `too_large`, without following or blocking.
- **WHEN** non-numeric and repeated ids, minimal and wrong-typed rows, a link at the temporary path, surrogates, each umask with and without ACL, and a ledger that is a link, a FIFO or too large.
- **THEN** the ids continue, the ambiguous is refused, nothing foreign is read or written and the mode is as stated.
- Limit: without `setfacl` the ACL case is skipped with a warning.
  A ledger born `0600` in a toolbox workspace stays without mask until changed by hand.
  A process that dies midway leaves the temporary file until the next save.
  It is only safe with the lock (REQ-LED-005).

### REQ-LED-007 — `set_row` compares the row seen before writing
`fingerprint(row)` MUST give the same SHA-256 for the same object whatever the order of its keys, and a different one if the content changes.
With the lock held, `set_row` MUST reject as `stale` if `expect` differs, and not save if `check(row)` raises `Refusal`.
`drop` MUST require `expect` and name only narrative fields (`summary`, `impact`, `remediation`, `cwe`, `cve`); otherwise `invalid` without touching the file.
`set_fields` MUST validate each change with `validate_field`, accept only fields of `allowed` that are narrative and resolve the id by its physical line, with `not_unique` if it is missing or repeated.
With `max_bytes`, the read MUST NOT follow a link, block on a FIFO or adopt a terminal, and MUST reject what is not regular (`not_regular`) or larger (`too_large`).
`web_open` MUST create 0700 directories and 0600 files and reject every link.
Saving MUST keep the ledger's mode, and `cmd_set` its messages and exit codes.
- **WHEN** equal, changed and old fingerprints; each refusal, also through the command; invalid `drop` and `set_fields`; and links, FIFOs and large files.
- **THEN** each refusal gives its `kind` without changing a byte or blocking.
- Limit: two writes that leave the same row are not detected.
  Whoever does not go through `findings.py` can lose a line.
  A text with only controls or invisible characters counts as empty.

### REQ-LED-008 — Local CVSS 3.1 and 4.0 base calculation that does not write the severity
`cvss_vector` MUST accept only text of at most 100 characters with the complete base metrics of a single version and no duplicates.
The 3.1 order is normalised to AV, AC, PR, UI, S, C, I, A.
CVSS-B 4.0 requires the order AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA.
`cvss` MUST be derived from the vector with FIRST's formula for its version.
`roundup` is applied to the 3.1 score and FIRST's interpolation to 4.0.
A `--cvss` that differs from the computed one MUST be rejected also when it arrives alone and the row already carries a valid vector.
The check against the row happens under the lock.
If the score's band differs from `severity`, the change MUST be rejected with `needs_justification` unless it carries or the row already has `cvss_justification`.
The severity MUST NOT be written from the vector.
- **WHEN** the 2592 3.1 vectors are checked against a reference in `Decimal` and the 104976 base 4.0 vectors against the fingerprint of the results of FIRST's calculator.
  Rounding limits, invalid forms, `add` and `set` with and without a vector, mismatched scores and justified or unjustified severity differences are exercised.
- **THEN** each vector gives the reference score and the right band.
  Rejections exit non-zero, name the field and keep the original bytes.
  A justified mismatch keeps the severity.
- Limit: the form and the calculation are verified.
  A score without a previous valid vector can be recorded without cross-checking.
  A previous justification is kept when the vector changes.
  The rule of not guessing the metrics stays in the prompts.

### REQ-LED-009 — Comments: append-only events file, with a fingerprint chain and no physical deletion
`findings.py` MUST be the only writer of `.gekko-web/comentarios.jsonl`: `add`, `edit` and `delete` events appended under lock, with `prev` = sha256 of the previous event of that comment.
Several processes at once leave a single chain.
The file MUST be opened with `web_open` (0600, not following links, looked at with `stat` before opening), not exceed 1 MiB and each text fit in 8192 UTF-8 bytes.
Deleting MUST be a tombstone, and editing or deleting with an old fingerprint MUST be `stale`.
A bad line MUST make every write fail (`corrupt`).
A finding id with a lone surrogate MUST be `invalid` without creating anything, and a bad line in a hand-written file.
`add` and `edit` events MUST admit 1 to 8 distinct `images`; in `edit`, also none (REQ-RPT-070).
- **WHEN** each event, old fingerprints, double submission, links, FIFO, broken lines, the cap and concurrent processes commenting and editing.
- **THEN** only what is current is seen, the double submission writes once and no write is lost or breaks the chain.
- Limit: deleted text stays in the file until retention.
  The chain carries no key: whoever writes in the workspace can rebuild it; it only betrays accidental breaks.
  The race between `stat` and `fstat` is not tested.

### REQ-LED-010 — Comments never reach the report or the ledger, and the CLI lists them
`list`, `render` and the downloads MUST NOT read or show comments; `comment add|edit|delete|list` MUST work through the CLI with the same file, and `comment list` MUST print each field (id, finding, date, channel, text) without control or format characters (Cc, Cf): a hostile file does not write terminal sequences (OSC 52, line breaks) to the operator's terminal.
The same holds for comments with images: neither `render*` nor the report nor the request to the provider changes (REQ-RPT-070).
- **WHEN** `render` and `list` with and without the comments file (the same ledger; for `list` `.gekko-web` is set aside and compared); `comment list` after writes from the CLI and over a hand-written file whose `at` and `finding` carry `ESC ]52;…BEL`, a line break and U+202E.
- **THEN** the output of `render` and `list` is byte-for-byte identical and without the comments' text; `comment list` shows the current ones and the ledger does not change; over the hostile file it prints a single line without any control or format character.
- Limit: in toolbox mode the guard blocks a `bash` whose command names a scope entry only unless it is exactly `findings.py add|set|list|render` (`ledgerCliOnly`); `comment` is not in that list, so a `comment …` that names a scope host is blocked and one that does not name it passes.
  The operator keeps it that way: comments are the operator's notes, and widening `ledgerCliOnly` would loosen the boundary (a separate spec-first flow).

### REQ-LED-031 — `findings.py add|set --screenshot`: 1 to 4 images per call, under the row lock or nothing
`add` and `set` MUST accept `--screenshot` (1 to 4) with `--screenshot-caption` or `--screenshot-caption-file` (one per image or none, a printable single line of up to 200 characters); inline and `-file` together MUST be rejected (`field_file_conflict`) and a caption without an image or of another cardinality MUST be `invalid_presentation`.
Each path MUST be relative to the workspace, without links or control files, read with `read_owner=0` and validated by content before taking the lock; a repeated image MUST be `already_attached`.
Images MUST be attached with `via` `cli` under the lock of `add_row` or `set_row`, after their rules: a refusal MUST NOT write anything, neither the image nor the index.
The canonical intent in PostgreSQL MUST include the images' sha256, so that repeating a `--request-id` with other bytes fails closed.
- **WHEN** `add` and `set` with 1 to 4 images and inline or file captions, and with a caption conflict, another cardinality, more than 4, a link, a control file, a duplicate, an absent, an absolute, a non-image and `set --status confirmed` without a quote.
- **THEN** the valid ones are attached with `via` `cli`, `pie` and an entry in `galeria.jsonl`, and each refusal leaves `evidencia/`, `galeria.jsonl` and the ledger intact without quoting bytes or host paths.
- Cases: `selftest_screenshot_cli` in `.claude/tools/findings_selftest.py` and `_screenshots_100` in `.claude/tools/findings_pg_selftest.py`.
- Limit: a screenshot corroborates nothing: confirming still requires a quote and corroboration (REQ-RPT-060).
