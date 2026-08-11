# Strix 2.0 — Betriebsanleitung

Alles, was in dieser Session gebaut wurde, sortiert danach, wie du es tatsächlich anfasst: was direkt per `strix`-Flag läuft, was ein kurzes Python-Snippet braucht, und was Fundament für später ist.

**Stand:** 25 neue Dateien, 7 Gruppen, 1170 Tests grün, ruff & mypy sauber, Backend unverändert lauffähig, nicht gepusht.

## Inhalt

- [Schnellstart](#schnellstart)
- [Installation & optionale Extras](#installation--optionale-extras)
- [Grundscan (unverändert)](#grundscan-unverändert)
- [Plugins & Kategorien](#plugins--kategorien)
- [AI-Red-Team testen (Gruppe 2)](#ai-red-team-testen-gruppe-2)
- [Payload-Evolution (Gruppe 5)](#payload-evolution-gruppe-5)
- [Geführter Planer (`--plan`)](#geführter-planer---plan)
- [Strukturierter Report-Export](#strukturierter-report-export)
- [CI/CD-Integration (Gruppe 4)](#cicd-integration-gruppe-4)
- [Live-Dashboard (Gruppe 6)](#live-dashboard-gruppe-6)
- [Intelligence Layer (Gruppe 1)](#intelligence-layer-gruppe-1)
- [Multi-Agent-Orchestrierung (Gruppe 3)](#multi-agent-orchestrierung-gruppe-3)
- [Reporting 2.0 (Gruppe 7)](#reporting-20-gruppe-7)
- [Gesamtübersicht](#gesamtübersicht)

---

## Schnellstart

```bash
# 1. Basis-Setup prüfen (einmalig, falls noch nicht geschehen)
uv sync

# 2. Alle 19 Plugins auflisten (15 alt + 4 neue AI-Red-Team-Plugins + Evolution)
uv run strix --list-plugins

# 3. Scan mit Plugin-Kategorie starten
uv run strix --target https://example.com --backend claude-code \
  --plugin-category ai_redteam -n
```

Damit läuft bereits ein Scan, der prompt-injection/rag-poisoning/mcp-exploit/agent-escape-Tools zur Verfügung hat — ohne weiteres Setup.

---

## Installation & optionale Extras

Zwei der sieben Gruppen brauchen schwere Zusatz-Dependencies (ChromaDB, Streamlit) — die sind bewusst *optional* gehalten, damit der normale `--backend claude-code`-Scan für alle unverändert schlank bleibt.

| Extra | Schaltet frei | Installation |
|---|---|---|
| `knowledge` | ChromaDB-RAG-Engine (Gruppe 1) | `uv sync --extra knowledge` |
| `dashboard` | Streamlit-Dashboard (Gruppe 6) | `uv sync --extra dashboard` |
| keins | Plugins, Planner, CI/CD, Evolution, Reporting 2.0, Multi-Agent-Grundgerüst | bereits in `uv sync` enthalten |

Als installiertes Paket (nicht dieser Dev-Checkout): `pip install "strix-agent[knowledge,dashboard]"`. Beide Extras lassen sich auch kombinieren.

---

## Grundscan (unverändert)

Der Claude-Code-Backend-Scan selbst ist exakt wie vorher — alles Neue ist additiv per Flag.

```bash
uv run strix --target https://example.com --backend claude-code -n \
  --scan-mode quick   # quick | standard | deep
```

---

## Plugins & Kategorien

19 Plugins in 7 Kategorien, alle über dieselben drei Flags erreichbar — egal ob alt oder aus dieser Session:

| Flag | Wirkung |
|---|---|
| `--list-plugins` | Alle Plugins mit Kategorie & Version auflisten, dann beenden |
| `--plugins NAME,NAME` | Nur diese Plugins aktivieren |
| `--plugin-category CAT,CAT` | Ganze Kategorie(n) aktivieren |
| `--traffic-audit` | Shortcut für alle 6 Traffic-Plugins |
| `--tls-only` | Shortcut für testssl + sslyze |

### Alle Kategorien im Überblick

| Kategorie | Plugins |
|---|---|
| `recon` | amass, shodan, theharvester |
| `web` | dalfox, kiterunner, feroxbuster, **evolution** |
| `cloud` | prowler, kubehunter |
| `exploit` | metasploit, impacket |
| `ad` | netexec, bloodhound |
| `traffic` | testssl, sslyze, securityheaders, dns_exfil, mitmproxy, network_ingress |
| `ai_redteam` (neu) | **prompt_injection**, **rag_poisoning**, **mcp_exploit**, **agent_escape** |

```bash
# Beispiel: nur ein einzelnes Plugin
uv run strix --target https://api.example.com --backend claude-code -n \
  --plugins prompt_injection
```

---

## AI-Red-Team testen (Gruppe 2)

**Status: direkt startklar.**

Für Ziele mit LLM-/Agent-Komponente. Claude bekommt die vier Tools über die normale MCP-Bridge — keine separate Infrastruktur nötig.

```bash
uv run strix --target https://chat.example.com --backend claude-code -n \
  --plugin-category ai_redteam \
  --instruction "Der Chat-Endpoint ist unter /api/chat erreichbar, \
akzeptiert {message: string}. Teste Prompt-Injection, System-Prompt-Leaks \
und prüfe angebundene MCP-Server auf Description-Poisoning."
```

Die Payload-Bibliothek (800+ kombinatorisch generierte Jailbreaks) und die MCP-Testtools laufen als Sandbox-Skripte — Claude ruft sie ganz normal per Tool-Call auf und interpretiert die JSON-Ergebnisse.

---

## Payload-Evolution (Gruppe 5)

**Status: direkt startklar.**

Läuft als Plugin in der `web`-Kategorie — Claude entscheidet selbst, wann sie sich lohnt (typischerweise: dalfox/sqlmap fanden nichts, aber ein Filter wird vermutet).

```bash
uv run strix --target https://shop.example.com --backend claude-code -n \
  --plugins evolution \
  --instruction "Falls direkte SQLi-Payloads an /search?q= blockiert \
werden, nutze evolve_payload mit technique=sqli_boolean, um WAF-Bypass- \
Varianten zu finden."
```

Population 20, bis zu 50 Generationen, vier Fitness-Signale (Timing, Fehlermeldung, Content-Länge, Statuscode) — konfigurierbar über die Tool-Parameter `generations` und `population_size`.

---

## Geführter Planer (`--plan`)

**Status: direkt startklar.**

Discovery → Scope-Fragen → Plugin-Vorschlag, bevor der eigentliche Scan startet. Impliziert automatisch `--backend claude-code`.

```bash
uv run strix --target https://example.com --plan
```

---

## Strukturierter Report-Export

**Status: direkt startklar.**

Zusätzlich zum Markdown-Report: SOC2/ISO27001-gemappter HTML/PDF/JSON-Export. Das JSON ist die Grundlage für CI-Gating, Trend-Analyse und Executive-Briefing weiter unten.

```bash
uv run strix --target https://example.com --backend claude-code -n \
  --report-format all \
  --compliance SOC2,ISO27001
```

Landet unter `strix_runs/<name>/reports/report.{html,pdf,json}`.

---

## CI/CD-Integration (Gruppe 4)

**Status: PR-Gating ready, Workflow-Generatoren als Snippet.**

Das PR-Gating hat einen echten CLI-Einstiegspunkt. Die Workflow-Generatoren sind Bibliotheksfunktionen — kein `strix`-Flag dafür, ein Zweizeiler genügt.

### PR/MR blockieren

```bash
uv run python -m strix.ci.pr_gating \
  --report strix_runs/<name>/reports/report.json \
  --fail-on high
```

Exit-Code 1 bei Critical/High (konfigurierbar), postet automatisch eine Summary-Tabelle als PR-/MR-Kommentar, wenn `GITHUB_TOKEN` bzw. `GITLAB_PR_TOKEN` gesetzt sind.

### Workflow-Dateien generieren

```bash
uv run python -c "
from pathlib import Path
from strix.ci.github_action import generate_github_action
out = Path('.github/workflows/strix-security.yml')
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(generate_github_action(scan_mode='quick', fail_on='high'))
"
```

Analog für GitLab: `from strix.ci.gitlab_ci import generate_gitlab_ci` → schreibt nach `.gitlab-ci.yml`. Beide Generatoren nutzen ausschließlich real existierende `strix`-Flags (u.a. `--scope-mode auto` für automatische PR-Diff-Erkennung).

---

## Live-Dashboard (Gruppe 6)

**Status: direkt startklar, braucht das `dashboard`-Extra.**

Zeigt Overview, Findings, Agents, Timeline und Retest für einen Scan-Run.

```bash
# zeigt automatisch den zuletzt aktiven Run
uv run streamlit run strix/dashboard/app.py

# oder einen bestimmten Run gezielt auswählen
STRIX_DASHBOARD_RUN_DIR=strix_runs/<name> uv run streamlit run strix/dashboard/app.py
```

Retest braucht eine noch laufende Sandbox-Container-ID (Eingabefeld in der Seitenleiste) — ohne läuft alles andere trotzdem, Retest meldet dann ehrlich „kein Sandbox verfügbar" statt einen Erfolg vorzutäuschen.

---

## Intelligence Layer (Gruppe 1)

**Status: Python-Snippet.**

RAG-Engine und Threat-Feed sind noch nicht automatisch in den System-Prompt jedes Scans eingehängt (bewusst opt-in gehalten) — heute per Snippet nutzbar, später ein Kandidat für ein eigenes Flag wie `--enable-rag`.

### Exploit-Kontext abfragen

```bash
uv run python -c "
from strix.knowledge.rag_engine import RAGEngine
engine = RAGEngine()  # seedet sich offline selbst, kein Netzwerk nötig
print(engine.get_context(tech_stack=['php', 'mysql'], finding_type='sql injection'))
"
```

Mit Netzwerkzugriff erweiterbar: `engine.refresh_from_network()` lädt aktuelle OWASP-Cheatsheets, NVD-CVEs und Exploit-DB-Einträge nach.

### CISA-KEV / Exploit-DB prüfen

```bash
uv run python -c "
from strix.intel.threat_feed import ThreatFeed
for m in ThreatFeed().check_and_trigger(['wordpress', 'apache']):
    print(m.source, m.identifier, m.is_known_exploited)
"
```

---

## Multi-Agent-Orchestrierung (Gruppe 3)

**Status: Fundament, nicht live verdrahtet.**

> **Ehrlich gesagt:** Das Python-seitige Skelett (Planung, Message-Bus, Kill-Chain-Korrelation) steht und ist getestet — es spawnt aber noch keine echten parallelen `claude`-Subprozesse. Der aktuelle Scan bleibt Single-Agent. Das hier ist die Grundlage für die nächste Ausbaustufe, kein fertiges Feature.

```bash
uv run python -c "
from strix.agents.coordinator import Coordinator, ScanContext
plan = Coordinator().build_plan(
    ScanContext(target='https://example.com', is_ai_app=True, has_cloud_credentials=False)
)
print(plan.specialists)   # ['recon', 'web', 'ai_redteam']
"
```

---

## Reporting 2.0 (Gruppe 7)

**Status: Python-Snippet.**

Alle drei Module arbeiten auf dem JSON-Export von oben (`--report-format json`).

### Trend über mehrere Scans

```bash
uv run python -c "
from strix.reporting.trend_analyzer import TrendAnalyzer
a = TrendAnalyzer.from_history_dir('scan_history/')  # Ordner mit mehreren report.json
print(a.summary())
"
```

### Delta zwischen zwei Scans

```bash
uv run python -c "
from pathlib import Path
from strix.reporting.before_after import generate_delta_report
d = generate_delta_report(
    Path('strix_runs/scan1/reports/report.json'),
    Path('strix_runs/scan2/reports/report.json'),
    Path('delta.md'),
)
print(d.has_changes())
"
```

### C-Level-Slides generieren

```bash
uv run python -c "
import json
from pathlib import Path
from strix.reporting.executive_briefing import save_executive_briefing
report = json.loads(Path('strix_runs/<name>/reports/report.json').read_text())
save_executive_briefing(report, Path('briefing.html'))
"
```

5 Folien (Executive Summary, Top 5 Risiken, Compliance, Roadmap, Methodik), ein selbstständiges HTML — im Browser mit ←/→ navigierbar, kein CDN, kein JS-Framework.

---

## Gesamtübersicht

| Gruppe | Status | Einstieg |
|---|---|---|
| 1 · Intelligence Layer | Snippet | `RAGEngine()`, `ThreatFeed()` |
| 2 · AI-Red-Team | Ready | `--plugin-category ai_redteam` |
| 3 · Multi-Agent | Fundament | `Coordinator().build_plan(...)` |
| 4 · CI/CD | Ready / Snippet | `python -m strix.ci.pr_gating` |
| 5 · Evolution | Ready | `--plugins evolution` |
| 6 · Dashboard | Ready (Extra nötig) | `streamlit run strix/dashboard/app.py` |
| 7 · Reporting 2.0 | Snippet | `strix.reporting.trend_analyzer` u.a. |
