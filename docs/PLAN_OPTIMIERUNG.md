# Optimierungsplan für heimgewebe/chronik

> **Stand 30.12.2026, ersetzt die Prioritäten unten.** Der Plan vom August
> ging von einem laufenden HTTP-Dienst (`app.py`, `/v1/tail`) als Hauptpfad
> aus. Im Betrieb ist das nicht mehr so: `chronik.service` läuft nicht, es
> gibt keinen externen HTTP-Verbraucher. Der tatsächliche Pfad ist
> Grabowski-Outbox → `chronik-outbox-import` (Timer, ca. 2 min) →
> `agent.ledger.jsonl` / `knowledge.ledger.jsonl` → Lesen über Grabowskis
> `grabowski_chronik_full_search` und den Agent-Bootstrap.
> Die JSONL-Ledger bleiben die einzige Wahrheit.
>
> **Umgesetzt (22.–31.12.):**
> - Wortweise Suche mit Ranking, Routine-Einträge beim Lesen ausgeblendet,
>   Frische-Signal (chronik #325).
> - Automatischer Chronik-Release (grabowski #2125, heim-pc #666).
> - Verdichtung nach Abbruch (#326), Belegregel (#328).
> - Kein Ereignisverlust bei defektem Archivindex, Schreibfehler werden
>   protokolliert und gemeldet (grabowski #2177, chronik #332).
> - Einmaliger Rückfall vom Agent- ins Wissens-Ledger bei vollständigem
>   Nulltreffer (grabowski #2178). Die Gegenrichtung ist wieder entfernt
>   (grabowski #2186, 0 von 54 mit Treffer).
> - Leere Wissenssuche nach einer Ereignis-ID meldet `pending_import`, wenn der
>   Eintrag erfasst, aber noch nicht importiert ist (grabowski #2186).
> - Erfolgreiche Deploys/Merges/Recoveries werden nicht mehr zusätzlich als
>   Wissen geschrieben (grabowski #2178).
>
> **Messwerte 29.12. (7 Tage):** 1321 Suchaufrufe; Wissen 75 % mit Treffer,
> Agent-Ledger 27 %. Import: 0 Fehler, 0 Sperr-Timeouts, Median 1,9 s,
> p95 6,3 s. Verdichtung: Median 7 s.
>
> **Messwerte 30.12. (24 h nach #2178):** Rückfall Agent → Wissen 31 von 56 mit
> Treffer, Median 0,65 s; Agent-Suchen mit Ergebnis 5 → 36 von 70.
>
> **Daraus folgt:**
> - Kein Suchindex (SQLite/FTS), kein Validierungs-Checkpoint und keine
>   geänderte Sperrstrategie ohne neuen Messbefund.
> - Abschnitte 1.2, 1.4, 2.1, 2.2 und 3.2 betreffen den ruhenden HTTP-Pfad und
>   sind bis zu einem echten Verbraucher zurückgestellt.
> - Offene Hebel nur nach Messung: Komponentennamen vereinheitlichen,
>   `related_hints` (2 von 1321 Aufrufen) entfernen.

Dieser Plan basiert auf einer Architektur- und Code-Evaluierung und definiert Maßnahmen zur Weiterentwicklung des Repositories. Ziel ist die Verbesserung von Wartbarkeit, Sicherheit und Skalierbarkeit unter Beibehaltung des Lean-Ansatzes (ADR-0001, ADR-0002).

## 1. Wartbarkeit & Code-Qualität (Kurzfristig)

Die Priorität liegt auf der Entkopplung der monolithischen Verarbeitungslogik und der Modernisierung der Validierung unter Wahrung der Contracts-First-Strategie.

### 1.1 Modularisierung der Ingest-Logik
Die Funktion `_process_items` in `app.py` vereint aktuell Validierung, Normalisierung, Provenance-Checks, Qualitätsberechnung und Retention-Logik.
**Maßnahme:** Aufspaltung in dedizierte funktionale Stages (keine komplexe Klassenarchitektur):
- `IngestValidationStage` (funktional): Kapselt Schema- und Provenance-Prüfungen.
- `QualityPipelineStage`: Wendet die Logik aus `quality.py` an.
- `RetentionService`: Kapselt die TTL-Berechnung (nutzt intern `retention.RetentionPolicy`).

### 1.2 Einsatz von Pydantic (als Adapter)
Aktuell erfolgt die Input-Validierung teilweise manuell oder über `jsonschema`.
**Maßnahme:** Nutzung von Pydantic-Modellen für die HTTP-Schicht (DX, OpenAPI).
- **Wichtig:** JSON Schema/Contracts bleiben die kanonische "Single Source of Truth". Pydantic dient lediglich als Adapter für die HTTP-Schnittstelle und darf die Schema-Validierung nicht ersetzen oder aufweichen.
- Vorteile: Automatische Generierung von OpenAPI-Doku, präzisere 400/422 Fehlermeldungen.

### 1.3 Test-Automatisierung & CI
Im Ordner `tests/` existiert bereits eine umfangreiche Testsuite.
**Maßnahme:**
- **CI prüfen & ergänzen:** Sicherstellen, dass die Tests (`pytest`) und Linter (`ruff`, `mypy`) in den GitHub Actions Workflows bei jedem Push laufen.
- **Golden Fixtures:** Einführung von "Golden Tests" (Snapshot-Tests). Diese vergleichen die persistierte JSONL-Struktur bis auf explizit volatile Felder (z.B. `received_at`, `request_id`, generierte `uuid`s), um unbeabsichtigte Semantikänderungen durch Refactorings zu verhindern.

### 1.4 Konfigurationsmanagement
**Maßnahme:** Einführung einer zentralen `Settings`-Klasse (z.B. mit `pydantic-settings`), um `os.getenv`-Aufrufe zu bündeln und typisiert bereitzustellen.

## 2. Sicherheit & Observability (Mittelfristig)

### 2.1 Audit-Logging
**Maßnahme:** Einführung eines strukturierten Audit-Logs (JSON-Format) für Ingest-Entscheidungen.
- Protokollierung von: `timestamp`, `request_id`, `domain`, `action` (ACCEPTED/REJECTED), `reason`, `client_ip` (anonymisiert).

### 2.2 Auth & Abuse Protection
Gemäß ADR-0002 ist der Header `x-auth` (case-insensitiv) verpflichtend.
**Maßnahme:** Härtung der Authentifizierung:
- **Rate Limiting:** Konsequente Anwendung von Limits (SlowAPI) zum Schutz vor Brute-Force/DoS.
- **Statuscodes:** Klare Trennung der Semantik:
    - **401:** Header fehlt oder ist leer.
    - **403:** Header vorhanden, aber Token ungültig.
- **Token:** Vorbereitung für Token-Rotation oder Multi-Token-Support (optional).

### 2.3 Differenzierteres Fehler-Handling
**Maßnahme:** Klare Trennung von Client-Fehlern (Validierung -> 400/422) und Server-Fehlern (Storage -> 500/507).
- Storage-Exceptions (`StorageError`) dürfen nicht unmaskiert an den Client gelangen.

## 3. Performance & Skalierbarkeit (Langfristig / Bei Bedarf)

Die aktuelle Architektur (File-based, FileLock) ist für das MVP angemessen (ADR-0002). Optimierungen erfolgen messwertgetrieben.

### 3.1 Verzeichnis-Sharding
Sollte die Anzahl der Domains stark steigen (> 10.000, messwertgetrieben), kann das flache `data/`-Verzeichnis zum Flaschenhals werden.
**Maßnahme (Optional):** Einführung einer Verzeichnisstruktur basierend auf Domain-Präfixen (z.B. `data/h/heimgeist.jsonl`).

### 3.2 Asynchrones Dateimanagement
Aktuell nutzt `storage.py` synchrones I/O innerhalb von `run_in_threadpool`. Da `FileLock` synchron ist, bringt `aiofiles` allein keinen vollen Async-Gewinn.
**Maßnahme (Optional):** Monitoring der I/O-Last im Threadpool. Nur bei Engpässen Umstellung auf asynchrone Patterns prüfen.

### 3.3 Query-Erweiterungen
**Maßnahme:** Erweiterung der `/v1/tail` API um Zeitfilter (`since`, `until`).
- **Semantik:** Filter beziehen sich strikt auf `received_at` (Server-Empfangszeit), um Eindeutigkeit zu gewährleisten.
- **Format:** ISO8601 mit UTC (`Z`).
- **Grenzen:** `since` (inklusiv), `until` (exklusiv).

## 4. Abgrenzung (Out of Scope)

Folgende Punkte werden **nicht** umgesetzt:
- **Datenbank-Backend:** Gemäß ADR-0002 bleibt Chronik dateibasiert.
- **Edit/Delete-API:** Chronik ist ein Append-Only Log. Korrekturen erfolgen durch Kompensations-Events.
