# NS8 CVE Scan (`BLS-ISP/ns8-cveScan`)

**Live-Dashboard:** [bls-isp.github.io/ns8-cveScan](https://bls-isp.github.io/ns8-cveScan/) · **Repository:** [github.com/BLS-ISP/ns8-cveScan](https://github.com/BLS-ISP/ns8-cveScan)

Automatisierter CVE-Vollscanner, maschinenlesbarer JSON-Feed und durchsuchbares Web-Dashboard für alle [NethServer 8](https://www.nethserver.org/) Apps (Official, NethForge und Community-Forges) auf Basis von [`NethServer/ns8-apps`](https://github.com/NethServer/ns8-apps) und [Trivy](https://trivy.dev/).

## Wie es funktioniert

1. **Discovery (`scanner/catalog.py`)**: Lädt die aktuelle `catalog.json` von `NethServer/ns8-apps` und ruft anschließend pro Forge die vollständige `repodata.json` ab (inkl. automatischem `alt_url`-Fallback, falls eine Community-Domain nicht erreichbar ist). Daraus werden alle vollständigen OCI-Image-Referenzen aus `org.nethserver.images` extrahiert und dedupliziert.
2. **Digest-Prüfung (`scanner/registry.py`)**: Prüft für jedes Container-Image per leichtgewichtigem OCI-`HEAD`-Request den aktuellen `sha256`-Digest (verbraucht **0** Docker-Hub-Pull-Kontingent).
3. **SBOM-Caching (`scanner/cache.py` & `scanner/trivy.py`)**:
   - Nur **neue oder aktualisierte Images** werden einmalig mit Trivy inspiziert (mit isoliertem Layer-Cleanup) und als gzip-komprimierte **CycloneDX-SBOM** in `.sbom-cache/` gespeichert.
   - Bei jedem täglichen Lauf aktualisiert Trivy die CVE-Datenbank einmalig (`--download-db-only`) und scannt **alle gecachten SBOMs komplett offline** (`trivy sbom --offline-scan`) gegen brandneue CVEs — ohne Registry-Pulls in wenigen Minuten.
4. **CISA KEV & Aggregation (`scanner/kev.py`, `scanner/report.py`)**: Markiert aktiv ausgenutzte Schwachstellen (CISA Known Exploited Vulnerabilities), aggregiert die Treffer pro Image und App-Variante und erzeugt:
   - `docs/cve-report.json` — kompakter, direkt durchsuchbarer JSON-Index (Apps, Images, CVE-Übersicht, Schema `1.0.0`)
   - `docs/cve-report-full.json.gz` — komplettes gzip-Archiv inkl. aller Paket-/Fix-Versionen und Vollbeschreibungen in einer Datei
   - `docs/details/<hash>.json` — Lazy-Load-Detaildateien pro Container-Image für die Website
   - `docs/stats.json` — tägliche Verlaufsdaten für Trend-Charts
   - `docs/index.html` — durchsuchbare Website (Apps, CVEs, Images, Statistik & Export)

---

## Lokale Nutzung

Voraussetzungen: **Python 3.11+** und entweder natives **`trivy`** oder **Docker** (automatische Erkennung via `--trivy-mode auto`).

```bash
pip install -r requirements.txt

# Beispiel: Schneller Testlauf auf die offiziellen NS8-Apps (erste 10 Apps)
python -m scanner --kinds official --limit-apps 10

# Vollscan über alle 15 Forges (mit Docker-Hub-Schutzlimit pro Lauf)
python -m scanner --max-dockerhub-pulls 80

# Website lokal öffnen
python -m http.server 8080 -d docs
# -> http://localhost:8080
```

### Wichtige CLI-Optionen

| Option | Beschreibung |
| :--- | :--- |
| `--kinds official,nethforge,community` | Filtert nach Forge-Typ |
| `--forges nethserver,nethforge` | Filtert nach bestimmten Forge-IDs |
| `--include-testing` | Scannt zusätzlich neuere `testing`-Versionen |
| `--include-module-image` | Scannt auch das NS8-Modul-Wrapper-Image (`source:tag`) |
| `--max-dockerhub-pulls N` | Begrenzt uncached `docker.io`-Pulls pro Lauf (Rest wird als `pending` markiert und im nächsten Lauf ergänzt) |
| `--max-new-pulls N` | Begrenzt uncached Pulls über alle Registries |
| `--limit-apps N` | Begrenzt die Anzahl der Apps (für schnelle lokale Tests) |
| `--trivy-mode auto\|native\|docker` | Steuert, ob lokales `trivy` oder `aquasec/trivy` im Container genutzt wird |
| `--workers N` | Parallelität für SBOM-Erzeugung & Offline-Scans (Standard: `4`) |

---

## GitHub Actions & GitHub Pages einrichten

1. Repository auf GitHub pushen (`main`-Branch).
2. In den Repository-Einstellungen unter **Settings → Pages → Build and deployment** die Quelle auf **GitHub Actions** umstellen.
3. *(Empfohlen)* Unter **Settings → Secrets and variables → Actions** einen kostenlosen Docker-Hub-Account hinterlegen:
   - `DOCKERHUB_USERNAME`
   - `DOCKERHUB_TOKEN` (Read-Only Access Token)
   Mit hinterlegtem Personal-Free-Account nutzt der Workflow standardmäßig `--max-dockerhub-pulls 90` (sicher unter dem 100-Pulls/Stunde-Limit; bei einem unerwarteten `429 TOOMANYREQUESTS` werden verbleibende `docker.io`-Images automatisch als `pending` für den nächsten Lauf vorgemerkt statt als Fehler abgebrochen).
4. Workflow **NS8 CVE Scan & Publish** (`.github/workflows/scan.yml`) läuft **4× täglich** (`01:43`, `07:43`, `13:43`, `19:43 UTC` — ungerade Off-Peak-Minute kurz nach den `ns8-apps`-Crawls). Dadurch ist der komplette `.sbom-cache` für alle ~500+ Images innerhalb von 24 Stunden zu 100 % gefüllt und ab Tag 2 wird jedes Image bei jedem Lauf komplett offline gegen die frische Trivy-CVE-DB geprüft.

Nach dem Deployment sind verfügbar:
- **Website:** `https://bls-isp.github.io/ns8-cveScan/`
- **Kompakter JSON-Index:** `https://bls-isp.github.io/ns8-cveScan/cve-report.json`
- **Komplettes JSON-Archiv (gzip):** `https://bls-isp.github.io/ns8-cveScan/cve-report-full.json.gz`
- **Tägliche Statistik:** `https://bls-isp.github.io/ns8-cveScan/stats.json`

---

## JSON weiterverarbeiten (`docs/cve-report.json` & `docs/cve-report-full.json.gz`)

- **`docs/cve-report.json`** enthält alle Apps, Zusammenfassungen, Image-Metadaten (inkl. `cve_ids`, `packages`, `detail_file`) und die kompakte CVE-Tabelle — klein und schnell für Dashboards, `jq` und Monitoring.
- **`docs/cve-report-full.json.gz`** enthält zusätzlich für jedes Image alle einzelnen Paket-Findings (`pkg_name`, `installed_version`, `fixed_version`, `target`, `cvss_vector`, `cwe_ids`, Vollbeschreibung).

```bash
# Alle Apps mit CRITICAL CVEs aus dem Index auflisten
jq '.apps[] | select(.counts.CRITICAL > 0) | {id, developer, version: .scanned_version, critical: .counts.CRITICAL, fixable: .counts.fixable, kev: .counts.kev}' docs/cve-report.json

# Alle Apps finden, die von einer bestimmten CVE betroffen sind (aus dem Vollarchiv)
gzip -dc docs/cve-report-full.json.gz | jq --arg cve "CVE-2026-143951" '.apps[] | select(.cve_ids | index($cve)) | {id, developer, scanned_version}'

# Fixbare CRITICAL/HIGH Pakete für eine bestimmte App extrahieren
gzip -dc docs/cve-report-full.json.gz | jq '. as $root | .apps[] | select(.module_id == "nextcloud") | .images[] as $img | {image: $img, vulns: [$root.images[$img].vulnerabilities[] | select(.fixable and (.severity == "CRITICAL" or .severity == "HIGH"))]}'
```

```python
import gzip, json

with gzip.open("docs/cve-report-full.json.gz", "rt", encoding="utf-8") as fh:
    report = json.load(fh)
for app in report["apps"]:
    if app["counts"]["kev"] > 0 or app["counts"]["CRITICAL"] > 0:
        print(f"{app['developer']}/{app['module_id']} ({app['scanned_version']}): "
              f"KEV={app['counts']['kev']}, CRIT={app['counts']['CRITICAL']}, HIGH={app['counts']['HIGH']}")
```

---

## Unterstützte Sprachen (i18n)

Die Web-Oberfläche erkennt die Browser-Sprache automatisch (Fallback: Englisch) und unterstützt aktuell **8 Sprachen**:
- **English (`en`)**, **Deutsch (`de`)**, **Italiano (`it`)**, **Français (`fr`)**, **Español (`es`)**, **Nederlands (`nl`)**, **Português (`pt`)**, **Polski (`pl`)**
- Ein direkter Sprach-Link ist jederzeit per `?lang=it` (z. B. `https://bls-isp.github.io/ns8-cveScan/?lang=it`) möglich.

**Neue Sprache per PR hinzufügen:**
1. In `docs/i18n.js` den `en`-Block kopieren, übersetzen und den Sprachcode in `SUPPORTED_LANGUAGES` eintragen.
2. In `docs/index.html` die entsprechende `<option>` in `#lang-select` ergänzen.
3. `pytest tests/test_i18n.py` prüft automatisch die vollständige Key-Parität.

---

## Tests ausführen

```bash
pip install -r requirements.txt pytest
pytest -v
node --check docs/app.js
```
