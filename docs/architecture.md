# Steg 19 — Arkitekturdokumentation

**Lab 1: Centraliserad säkerhetsövervakning med AI-stödd hotdetektion**  
**Datum:** 2026-04-15  
**Författare:** Mattej Petrovic, Chas Academy 2026

---

## 1. Nätverksdiagram

```
┌─────────────────────────────────────────────────────────────────────┐
│  Windows 11 Host (WSL2-hypervisor)                                  │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │  WSL2 Ubuntu 22.04  (IP: 172.31.208.x / lo: 127.0.0.1)      │   │
│  │                                                              │   │
│  │  ┌─────────────────────────────────────────────────────┐    │   │
│  │  │  Docker Desktop (bridge: 172.17.0.0/16)             │    │   │
│  │  │                                                     │    │   │
│  │  │  ┌──────────────────┐   ┌──────────────────────┐   │    │   │
│  │  │  │ wazuh.indexer-1  │   │  wazuh.dashboard-1   │   │    │   │
│  │  │  │ OpenSearch       │◄──│  Wazuh Dashboard     │   │    │   │
│  │  │  │ :9200 (HTTPS)    │   │  :5601 → host:443    │   │    │   │
│  │  │  └────────▲─────────┘   └──────────────────────┘   │    │   │
│  │  │           │ Filebeat (TLS)                          │    │   │
│  │  │  ┌────────┴─────────┐                              │    │   │
│  │  │  │ wazuh.manager-1  │                              │    │   │
│  │  │  │ Wazuh Manager    │                              │    │   │
│  │  │  │ :1514/tcp (agent)│                              │    │   │
│  │  │  │ :1515/tcp (enroll│                              │    │   │
│  │  │  │ :55000/tcp (API) │                              │    │   │
│  │  │  └────────▲─────────┘                              │    │   │
│  │  └───────────│─────────────────────────────────────── ┘    │   │
│  │              │ TCP 1514 (AES-krypterat)                     │   │
│  │  ┌───────────┴──────────────────────────────────────────┐   │   │
│  │  │  Wazuh Agent (MATQKO, ID 002)  — kör direkt i WSL   │   │   │
│  │  │                                                      │   │   │
│  │  │  Övervakar:                                          │   │   │
│  │  │    /var/log/auth.log   (SSH, PAM, sudo)              │   │   │
│  │  │    /var/log/ai_alerts.log  (AI-larm feedback-loop)   │   │   │
│  │  │    /etc/passwd, /etc/shadow, /etc/sudoers (FIM)      │   │   │
│  │  │    /etc/ssh/sshd_config, /etc/crontab    (FIM)       │   │   │
│  │  └──────────────────────────────────────────────────────┘   │   │
│  │                                                              │   │
│  │  ┌──────────────────────────────────────────────────────┐   │   │
│  │  │  AI-pipeline (Python, /home/mattej/ais-2026/lab1/)   │   │   │
│  │  │    anomaly_detector.py  ← baseline_alerts.json       │   │   │
│  │  │    alert_manager.py     ← anomalies.json             │   │   │
│  │  │    response_playbook.py ← alert_report.json          │   │   │
│  │  └──────────────────────────────────────────────────────┘   │   │
│  └──────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘

Extern testattack (Hydra):  localhost:22 → Wazuh Agent → Manager
```

---

## 2. Dataflödesschema

```
╔══════════════════════════════════════════════════════════════════════╗
║  DATAKÄLLA           TRANSPORT         PROCESSOR        UTDATA       ║
╠══════════════════════════════════════════════════════════════════════╣
║                                                                      ║
║  /var/log/auth.log ──► Wazuh Agent ──► Manager     ──► OpenSearch   ║
║  (SSH, PAM, sudo)       inotify         analysisd       (indexer)    ║
║                         ~2 sek          regelmotor                   ║
║                                                                      ║
║  /etc/passwd m.fl. ──► Wazuh Agent ──► Manager     ──► OpenSearch   ║
║  (FIM syscheck)         realtid         regel 550       larm         ║
║                         ~30 sek                                      ║
║                                                                      ║
║  OpenSearch API   ──► anomaly_         anomalies    ──► alert_       ║
║  (500 larm/batch)      detector.py     .json            manager.py   ║
║                        Isolation                        klassif.     ║
║                        Forest                                        ║
║                        < 2 sek                                       ║
║                                                                      ║
║  alert_manager.py ──► /var/log/    ──► Wazuh Agent ──► Manager      ║
║  (AI-larm)             ai_alerts       inotify         regler        ║
║                        .log            syslog-format   100010–12     ║
║                                                                      ║
║  alert_report.json──► response_    ──► iptables    ──► /var/log/    ║
║                        playbook.py     (blockera IP)   incident_    ║
║                                                        response.log  ║
╚══════════════════════════════════════════════════════════════════════╝
```

---

## 3. Komponenttabell

| Komponent | Version | Placering | Roll |
|-----------|---------|-----------|------|
| **Wazuh Manager** | 4.14.4 | Docker (single-node-wazuh.manager-1) | Central larmprocessor, regelmotor, active response |
| **Wazuh Indexer** | 4.14.4 | Docker (single-node-wazuh.indexer-1) | OpenSearch-databas för alla larm, port 9200 HTTPS |
| **Wazuh Dashboard** | 4.14.4 | Docker (single-node-wazuh.dashboard-1) | Webbgränssnitt, port 443 |
| **Wazuh Agent** | 4.14.4 | WSL Ubuntu 22.04 (MATQKO, ID 002) | Logginsamling, FIM, active response-utförare |
| **anomaly_detector.py** | — | WSL `/lab1/scripts/` | Isolation Forest-modell, exporterar anomalies.json |
| **alert_manager.py** | — | WSL `/lab1/scripts/` | Klassificerar critical/high/medium, skriver AI-larm |
| **response_playbook.py** | — | WSL `/lab1/scripts/` | Automatiserad respons: blockering, loggning, larmning |
| **custom-ar.sh** | — | Manager `/var/ossec/active-response/bin/` | Custom AR: iptables-blockering + strukturerad loggning |
| **Isolation Forest** | scikit-learn 1.x | Python venv | ML-algoritm för anomalidetektion |
| **OpenSSH** | 8.9p1 | WSL | SSH-server (testmål för brute force) |

---

## 4. Detektionsregler

### Egna regler (`configs/local_rules.xml`)

| Regel-ID | Nivå | Trigger | MITRE | Beskrivning |
|----------|------|---------|-------|-------------|
| 100001 | 10 | 5× regel 5710 på 120 sek | T1110 | SSH brute force — ogiltig användare |
| 100002 | 10 | 5× regel 5716 samma IP, 120 sek | T1110 | SSH brute force — autentiseringsfel |
| 100003 | 12 | 2× regel 100002 + lyckad login, 300 sek | T1110 | Lyckad login efter brute force |
| 100004 | 8 | Regel 5715 (extern IP) | T1078 | SSH-login från extern IP |
| 100005 | 12 | Regel 5715 + "for root from" | T1078.003 | Direkt root-login via SSH |
| 100006 | 9 | 3× regel 5503 på 60 sek | T1548.003 | Upprepade sudo/su-fel |
| 100010 | 13 | program_name=ai_detector, severity=critical | T1059 | AI-larm: kritisk prioritet |
| 100011 | 10 | program_name=ai_detector, severity=high | T1059 | AI-larm: hög prioritet |
| 100012 | 7 | program_name=ai_detector, severity=medium | — | AI-anomali: medium prioritet |

### Använda standardregler (Wazuh inbyggda)

| Regel-ID | Nivå | Händelse |
|----------|------|----------|
| 5710 | 5 | sshd: attempt to login using a non-existent user |
| 5715 | 3 | sshd: authentication success |
| 5716 | 5 | sshd: authentication failed |
| 5763 | 10 | sshd: brute force (8+ misslyckanden) |
| 5503 | 5 | PAM: user login failed |
| 550 | 7 | FIM: integrity checksum changed |
| 553 | 7 | FIM: file modified |

---

## 5. Responsåtgärder

| Trigger | Åtgärd | Timeout | Utförare |
|---------|--------|---------|----------|
| Regel 100001/100002 (brute force) | `firewall-drop` (iptables DROP) | 600 sek | Wazuh AR + Agent |
| Nivå ≥ 12 | `firewall-drop` (iptables DROP) | 1800 sek | Wazuh AR + Agent |
| Nivå ≥ 10 | `custom-ar` (iptables + incident-logg + AI-larm) | 600 sek | custom-ar.sh |
| AI critical | `response_playbook.py` → blockera IP, incident-logg | Manuell/cron | Python |
| AI high | `response_playbook.py` → granskningslogg | — | Python |
| AI medium | `response_playbook.py` → trendlogg | — | Python |

---

## 6. Filstruktur

```
~/ais-2026/lab1/
├── configs/
│   ├── local_rules.xml        # Egna Wazuh-detektionsregler (9 regler)
│   ├── ossec-agent.conf       # Agent-konfiguration (FIM, loggar, AR)
│   └── ossec-manager.conf     # Manager-konfiguration (AR, regler, indexer)
├── docs/
│   ├── architecture.md        # Detta dokument
│   ├── attack_test_results.md # Steg 10: brute force, FIM, nmap
│   ├── detection_comparison.md # Steg 15: regelbaserad vs AI-analys
│   ├── pipeline_test_results.md # Steg 18: end-to-end pipeline-test
│   └── standard_rules.md      # Steg 5: dokumenterade standardregler
├── scripts/
│   ├── anomaly_detector.py    # Isolation Forest — exporterar anomalies.json
│   ├── alert_manager.py       # Klassificerar larm — exporterar alert_report.json
│   ├── response_playbook.py   # Automatiserad respons (blockering, loggning)
│   ├── custom-ar.sh           # Wazuh custom active response-skript
│   ├── baseline_alerts.json   # Rådata från OpenSearch-export
│   ├── anomalies.json         # AI-detekterade anomalier
│   ├── alert_report.json      # Klassificerade larm med åtgärdsrekommendationer
│   └── playbook_report.json   # Playbook-körningsrapport
└── screenshots/               # Dashboard-skärmdumpar (manuellt tillagda)
```

---

## 7. Säkerhetsarkitektur — sammanfattning

**Försvarslager:**

```
Lager 1 — Nätverksnivå:    iptables (active response, firewall-drop)
Lager 2 — Autentisering:   SSH-regler (100001–100005), PAM-regler (100006)
Lager 3 — Filintegritet:   FIM syscheck — /etc/passwd, /etc/shadow, /etc/sudoers
Lager 4 — AI-detektion:    Isolation Forest — statistiska avvikelser
Lager 5 — Respons:         response_playbook.py — klassificering + åtgärd
```

**Kryptering:**
- Agent ↔ Manager: AES (port 1514/tcp)
- Manager ↔ Indexer: TLS/Filebeat (certifikat i `/etc/filebeat/certs/`)
- Dashboard ↔ Användare: HTTPS (port 443)

**VG-krav uppfyllda:**
1. Fullt automatiserad pipeline: attack → detektion → AI-analys → respons ✓
2. AI förbättrar detektionstäckning med +62 % (kombinerat) vs enbart regelbaserad ✓
3. Dokumenterad jämförelse med mätbara resultat (`detection_comparison.md`) ✓
4. Korrelering från flera datakällor (auth.log, FIM, PAM, systemmetrik) ✓
