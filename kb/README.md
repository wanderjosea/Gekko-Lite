# Knowledge base (sample)

This is a small sample of the knowledge base. Four short, generic entries show
the format, and five more are taken as they are from the full (private) edition
to show what a working entry looks like. It is not a complete reference: the
full knowledge base is not published, for security reasons. A name in
`backticks` inside those five entries points to an entry that Lite does not ship. Operators bring their own
entries, written from their own work, and sanitised of any target data.

Entries are written for agents to consume: terse, command-first, placeholders
instead of real hosts or credentials. Start from `_template.md`.

## Workflow
- **Reading.** In `toolbox` mode `kb/` is not mounted inside the container: agents
  search and read it with Pi's native `grep` and `read` tools on the host. The
  launcher seals the playbook with `kb_manifest.py` and warns in the banner if a
  note was flagged or omitted. The report module lists the entries under `/kb`.
- **Adding.** From the report module, «KB» → «Agregar a la KB» (the literal UI label
  in the Spanish catalog; shown in English by default) leaves a source in the gitignored
  `docs/kb-inbox/` (never in `kb/`). Hand that path to `@agent-knowledge-curator`
  (or pass a file, pasted text or a URL directly); it distils and sanitises the
  source, writes one file under `kb/`, and updates the index by hand. Then delete the inbox file.

## Categories
- `tools/` — one file per tool or toolset (flags, invocation, gotchas)
- `techniques/` — one file per attack technique
- `payloads/` — reusable payloads and snippets, by theme
- `platforms/` — sanitised per-product patterns (auth mechanism, version quirks)

## Index

| Entry | Category | Summary |
|---|---|---|
| [service-enumeration](tools/service-enumeration.md) | tools | Per-service recon commands after a port scan |
| [sql-injection](techniques/sql-injection.md) | techniques | Detect and confirm SQLi by hand, then with sqlmap |
| [kerberoasting](techniques/kerberoasting.md) | techniques | Request service tickets and crack them offline |
| [prompt-injection](techniques/prompt-injection.md) | techniques | Direct and indirect prompt injection against LLM apps |
| [adcs-esc1-esc8](techniques/adcs-esc1-esc8.md) | techniques | AD CS certificate abuse ESC1-ESC8 with exact Certipy commands |
| [kerberos-delegation-abuse](techniques/kerberos-delegation-abuse.md) | techniques | Abuse unconstrained, constrained (S4U) and RBCD Kerberos delegation to impersonate privileged users |
| [web-hunt-ssrf](techniques/web-hunt-ssrf.md) | techniques | SSRF hunting methodology: out-of-band gate, cloud metadata targets, bypass cheatsheet |
| [suid-binary-abuse](techniques/suid-binary-abuse.md) | techniques | Enumerate SUID/SGID binaries and abuse via GTFOBins for root shell |
| [finding-triage-gate](techniques/finding-triage-gate.md) | techniques | 7-question kill gate and 4-gate checklist to take a finding from hypothesis to confirmed |

## Adding an entry
1. Copy `_template.md` into the right category folder, with a kebab-case slug.
2. Fill the frontmatter (`category`, `updated`, `summary`).
3. Add a row to the index above.
4. Put no real hosts, IPs, credentials or client names in it.
