---
title: Finding Triage Gate (7Q + 4-Gate)
slug: finding-triage-gate
category: techniques
updated: 2026-08-24
summary: "7-Question kill-gate + 4-gate validation checklist para pasar un finding de hypothesis a triaged/confirmed — cualquier NO = KILL"
tags: [triage, validation, findings, gate, methodology, bug-bounty]
sensitive: false
---
<!-- Adapted from Claude-BugHunter (CC BY 4.0) — https://github.com/elementalsouls/Claude-BugHunter -->

# Finding Triage Gate

## Cuándo usar
Antes de pasar un finding de `hypothesis` a `triaged` o `confirmed` en el ledger.
Este gate corre ANTES de que `finding-verifier` intente refutar — ahorra esfuerzo en
findings que ya están descalificados por criterios operacionales.

El flujo del ledger es:
```
add (hypothesis) → triage gate (7Q) → set triaged → finding-verifier (refutación) → set confirmed | refuted
```
Tras el arreglo: `set --status remediated --retest "<qué se volvió a probar y con qué resultado>"` (sólo desde `confirmed`, la nota es obligatoria; si la nueva prueba falla vuelve a `confirmed`). El reporte incluye las remediadas aparte, tras las abiertas.

Un finding no puede ir a `confirmed` si no pasó el triage gate con todas las respuestas documentadas.

## 7-Question Kill-Gate

Cualquier **NO** = KILL. Documentar la pregunta y la respuesta para auditoría.

| # | Pregunta | Criterio de PASS |
|---|---|---|
| Q1 | ¿Se puede demostrar con un request HTTP real ahora mismo? | Sí — no es teórico ni basado solo en código review |
| Q2 | ¿El impacto está dentro del scope aceptado del programa/engagement? | Sí — confirmado contra `AUTHORIZATION.md` o el scope del programa |
| Q3 | ¿El asset pertenece al target autorizado? | Sí — no es infra de terceros, CDN compartido, o asset out-of-scope |
| Q4 | ¿Funciona sin privilegios que el atacante no tendría? | Sí — no requiere acceso de admin preexistente ni posición MitM privilegiada |
| Q5 | ¿Es comportamiento no documentado ni conocido? | Sí — no está en changelogs, advisories públicos, o es "by design" documentado |
| Q6 | ¿El impacto está demostrado, no solo inferido? | Sí — hay evidencia concreta (screenshot, response, OOB callback), no solo "podría" |
| Q7 | ¿No está en la lista de never-submit? | Sí — ver auto-kills abajo |

## Auto-kills (KILL inmediato, no pasa Q7)
- Impacts solo teóricos sin PoC reproducible
- Bugs que solo afectan a admins atacando a otros admins
- Missing security headers aislados (CSP, X-Frame-Options) sin impacto demostrado
- Self-XSS sin vector de entrega a otra cuenta
- Open redirects standalone sin chain a phishing/OAuth
- Rate-limit en endpoints de acceso público sin demostrar impacto de negocio

## 4-Gate Validation Checklist (antes de `confirmed`)

### Gate 0 — Evidencia base
- [ ] Request HTTP real capturado (Burp / curl) — no reproducción conceptual
- [ ] Scope confirmado contra `AUTHORIZATION.md` o rules del programa
- [ ] PoC reproducible por alguien que no participó en el descubrimiento
- [ ] Evidencia sanitizada y guardada (ver `evidence-hygiene`)

### Gate 1 — Impacto real
- [ ] Beneficio claro para el atacante (qué gana exactamente)
- [ ] Impacto concreto sobre la víctima (qué pierde o qué queda expuesto)
- [ ] Precondiciones razonables (no requiere acción extraordinaria del atacante)
- [ ] Existe una víctima potencial real (no solo entornos de lab internos del target)

### Gate 2 — Deduplicación
- [ ] No reportado previamente en este engagement (duplicado interno)
- [ ] No está en el changelog de la última versión (ya patcheado)
- [ ] Búsqueda en disclosures públicos del vendor (¿CVE conocido?)

### Gate 3 — Calidad de documentación (para reporte)
- [ ] Título con fórmula: `[Clase de bug] en [endpoint] permite [actor] [impacto]`
- [ ] Request/response HTTP completo incluido
- [ ] Evidencia de impacto real (no solo "el endpoint responde 200")
- [ ] CVSS 3.1 calculado si es para cliente (no para CTF/lab)

## Output del triage
```
TRIAGE: pass | kill | conditional
q1..q7: [pass|kill] — <razón si kill>
gates:  [0-3 con checks]
status_change: hypothesis → triaged   (si pass) | hypothesis → refuted  (si kill)
```

## En el ledger
```bash
# Después de triage exitoso
python3 .claude/tools/findings.py set --ledger ENG/findings.jsonl --id F-0001 --status triaged

# Después de verificación por finding-verifier
python3 .claude/tools/findings.py set --ledger ENG/findings.jsonl --id F-0001 --status confirmed
# o
python3 .claude/tools/findings.py set --ledger ENG/findings.jsonl --id F-0001 --status refuted \
  --refutation "<qué se probó y qué salió>"   # obligatoria: sin ella el ledger rechaza el cambio
```

## Referencias
- Relacionado: `evidence-hygiene`, `ir-detection-mid-engagement`, `web-app-attacks`
- Fuente: Claude-BugHunter `commands/triage.md` + `commands/validate.md` (CC BY 4.0)
