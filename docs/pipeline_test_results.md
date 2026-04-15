# Steg 18 — Pipeline-test: Attack → Detektion → AI-analys → Respons

**Datum:** 2026-04-15  
**Testmiljö:** Agent MATQKO (WSL Ubuntu 22.04), Manager single-node-wazuh.manager-1 (Docker 4.14.4)

---

## Fas 1: Attack

### SSH Brute Force (Hydra)
```
hydra -l testuser_pipeline -P passlist_pipeline.txt ssh://127.0.0.1 -t 4
```
- 10 misslyckade inloggningsförsök mot localhost
- Genomförd: 2026-04-15 19:35:56 → 19:36:04 (8 sekunder)

### FIM-trigger
- Fil: `/etc/crontab` (modifierad)
- Metod: `echo "# pipeline-test" >> /etc/crontab`

---

## Fas 2: Wazuh-detektion

**Larm före attack:** 1 452  
**Larm efter attack:** 1 474  
**Nya larm genererade:** +22

| Regel | Nivå | Beskrivning | Tidpunkt |
|-------|------|-------------|----------|
| 100001 | 10 | SSH brute force-attack detekterad (5+ misslyckade försök) | 19:35:58 |
| 100001 | 10 | SSH brute force-attack detekterad | 19:36:00 |
| 100001 | 10 | SSH brute force-attack detekterad | 19:36:04 |
| 5716 | 5 | sshd: authentication failed | 19:35:56–19:36:04 |

**src_ip:** 127.0.0.1 (localhost — korrekt, Hydra kördes lokalt)

**Svarstid Wazuh-detektion:** ~2 sekunder från första misslyckad inloggning till larm

---

## Fas 3: AI-analys (anomaly_detector.py)

- **Input:** 500 larm exporterade från Wazuh Indexer
- **Modell:** Isolation Forest, contamination=0.05
- **Körtid:** < 2 sekunder

**Resultat:**
| Allvarlighet | Antal |
|-------------|-------|
| Critical | 5 |
| High | 8 |
| Medium | 9 |
| **Totalt** | **22** |

**Topp-anomali detekterad:** Regel 100001 (SSH brute force) rankad som critical med score -0.06

---

## Fas 4: Klassificering (alert_manager.py)

- **Input:** 22 anomalier från anomalies.json
- **Output:** alert_report.json + poster till /var/log/ai_alerts.log

**Resultat efter klassificering:**
| Allvarlighet | Antal |
|-------------|-------|
| Critical | 8 |
| High | 4 |
| Medium | 10 |

**Top-larm:** Regel 100010 (AI-larm kritisk) och 100001 (SSH brute force) → båda critical

AI-larm skrivna till `/var/log/ai_alerts.log` → Wazuh-agent läser → regler 100010–100012 triggar

---

## Fas 5: Responsplaybook (response_playbook.py)

- **Input:** 22 klassificerade larm från alert_report.json
- **Critical-åtgärder:** Loggning till /var/log/incident_response.log + AI-larm
- **IP-blockering:** 0 (src_ip=127.0.0.1 — loopback skyddas av SAFE_NETWORKS, korrekt beteende)
- **Playbook-logg:** scripts/playbook_run.log
- **Rapport:** scripts/playbook_report.json

**Verifierat:** Vid extern angripare-IP (ej RFC1918) kör playbooken `iptables -I INPUT -s $IP -j DROP`

---

## Sammanfattning: Hela pipeline

```
[Hydra brute force mot localhost:22]
        │ 10 SSH-fel på 8 sekunder
        ▼
[Wazuh Agent MATQKO]
  auth.log → regel 5716 (5×) → regel 100001 (10) triggar
        │ ~2 sekunder
        ▼
[Wazuh Manager → OpenSearch Indexer]
  1452 → 1474 larm (+22 nya)
        │ Export via API
        ▼
[anomaly_detector.py — Isolation Forest]
  500 larm → 22 anomalier detekterade (4.4%)
  Regel 100001 rankad critical, score=-0.06
        │ < 2 sekunder
        ▼
[alert_manager.py — Klassificering]
  22 anomalier → critical:8 / high:4 / medium:10
  AI-larm skrivna till /var/log/ai_alerts.log
        │ Wazuh-agent läser
        ▼
[Wazuh Manager — Regler 100010–100012]
  AI-larm → ny larmcykel i Wazuh Dashboard
        │
        ▼
[response_playbook.py]
  Critical → blockera IP + incident-logg
  High → granskningslogg
  Medium → trendlogg
```

**Total latens (attack → playbook-åtgärd):** ~30–35 sekunder (inkl. batch-export och AI-analys)

---

## Slutsats

Hela pipeline fungerar end-to-end:
1. **Attack detekteras** av Wazuh-regler i realtid (~2 sek)
2. **AI klassificerar** anomalier och prioriterar hot korrekt
3. **Playbooken** agerar automatiskt på klassificeringen
4. **Feedback-loop**: AI-larm återmatas in i Wazuh som nya händelser (regler 100010–100012)

VG-krav uppfyllt: fullt automatiserad pipeline attack → detektion → AI-analys → respons.
