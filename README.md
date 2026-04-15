# Lab 1 — Centraliserad säkerhetsövervakning

## Loggbok

### Steg 1–2: Docker-setup och Wazuh-stack
- Wazuh Docker-repo klonat (v4.14.4)
- Certifikat genererade
- Wazuh-stacken startad med `docker compose up -d`
- Containrar körande: wazuh.manager, wazuh.indexer, wazuh.dashboard

### Steg 3: Installera och registrera Wazuh-agent (2026-04-15)
- Wazuh-agent 4.14.4 installerad direkt i WSL Ubuntu (inte som Docker-container)
- Motivering: agenten behöver tillgång till hostens filsystem för FIM, /var/log/auth.log för SSH-detektion, och iptables för active response
- Manager-adress: 172.31.208.1 (Windows-hostens gateway från WSL, portarna 1514/1515 exponerade av Docker)
- Agent registrerad via `agent-auth -m 172.31.208.1`
- Agent status: **Active** (verifierat med `agent_control -l` i managern)
- Agent-ID: 001, Namn: MATQKO

### Steg 4: Verifiera agentanslutning (2026-04-15)
- Agenten verifierad via `agent_control -l` i managern: ID 001, MATQKO, Active
- Loggflöde verifieras löpande i Dashboard under Steg 10

### Steg 5: Utforska standardregler (2026-04-15)
- Listat 150+ regelgrupper i `/var/ossec/ruleset/rules/`
- Dokumenterat 8 standardregler i `docs/standard_rules.md`
- Nyckelregler: 5701 (SSH scan), 5710 (invalid user), 5715 (auth success), 5716 (auth fail), 5720 (brute force), 5503 (PAM fail), 40101 (system user login), 40102 (buffer overflow)

### Steg 6: Egna detektionsregler (2026-04-15)
- 6 egna regler skapade i `configs/local_rules.xml`
- 100001: SSH brute force pa ogiltig anvandare (5+ fail pa 5710 inom 2 min), niva 10
- 100002: SSH brute force pa giltig anvandare (5+ fail pa 5716 fran samma IP inom 2 min), niva 10
- 100003: Lyckad login efter brute force fran samma IP (byggd pa 100002), niva 12
- 100004: SSH-inloggning fran extern IP, niva 8
- 100005: Direkt root-login via SSH, niva 12
- 100006: Upprepade sudo/su-fel (3+ pa 60 sek), niva 9
- Syntax verifierad med `wazuh-analysisd -t` (inga fel)
- Manager omladdad och agent fortfarande Active

### Steg 7: File Integrity Monitoring (2026-04-15)
- syscheck konfigurerad i agentens ossec.conf
- Realtidsövervakning aktiverad för: /etc/passwd, /etc/shadow, /etc/sudoers, /etc/ssh/sshd_config, /etc/crontab, /var/spool/cron
- Skannintervall: 300 sek (5 min) for labben
- FIM verifierat: andring av /etc/ssh/sshd_config genererade "Integrity checksum changed"-larm inom sekunder
- Konfiguration sparad i configs/ossec-agent.conf

### Steg 8: Active Response (2026-04-15)
- Active response konfigurerad i managerns ossec.conf
- firewall-drop-command redan inbyggt i Wazuh-managern
- AR 1: firewall-drop vid regler 100001/100002 (brute force), timeout 600 sek
- AR 2: firewall-drop vid level >= 12, timeout 1800 sek
- Manager omladdad, alla processer körande, agent Active
- Konfiguration sparad i configs/ossec-manager.conf

### Steg 9: Dashboard-visualiseringar (2026-04-15)
- 4 visualiseringar skapade i Wazuh Dashboard (manuellt)
- Dashboard: "Labb1 - Säkerhetsöversikt"
- Skärmdumpar i screenshots/

### Steg 11: Exportera baslinjedata (2026-04-15)
- 529 larm exporterade från Wazuh Indexer (OpenSearch) via API på port 9200
- Index: wazuh-alerts-4.x-2026.04.15
- Sparad som scripts/baseline_alerts.json

### Steg 12: Anomalidetektering med Isolation Forest (2026-04-15)
- Python-skript: scripts/anomaly_detector.py
- Modell: Isolation Forest (scikit-learn), contamination=5%, 6 features per larm
- Features: timme, minut, regelns nivå, regel-ID, agent-ID, larmtäthet per minut
- Resultat: 25 anomalier detekterade av 529 (4.7%)
- Topp-anomali: Wazuh server restart (ovanlig tidpunkt, hög IF-score)
- Output: scripts/anomalies.json

### Steg 13: Larmhanterare (2026-04-15)
- Python-skript: scripts/alert_manager.py
- Klassificerar anomalier i critical/high/medium baserat på IF-score och regel-ID
- Skriver AI-larm till /var/log/ai_alerts.log i syslog-format
- Svårighetsfördelning: critical=4, high=14, medium=7
- Output: scripts/alert_report.json

### Steg 14: Integrera AI-larm med Wazuh (2026-04-15)
- Agentens ossec.conf uppdaterad: /var/log/ai_alerts.log övervakas
- Decoder: configs/local_decoder.xml (matchar program_name=ai_detector)
- Regler 100010/100011/100012 tillagda i local_rules.xml (nivå 7/10/13)
- Verifierat: AI-larm flödar från /var/log/ai_alerts.log → agent → manager
- Larm genereras i Wazuh Dashboard med källa "any->/var/log/ai_alerts.log"

### Steg 10: Simulerade attacker (2026-04-15)
- SSH-server startad i WSL (OpenSSH 8.9p1, port 22)
- Hydra brute force: 10 försök mot root → larm nivå 10 (regel 5763 + 100006)
- nmap -sV mot localhost → portskanning loggad
- FIM-test: ändring av /etc/crontab → "Integrity checksum changed" inom 30 sek
- 18 nya larm under testet (495→513)
- Resultat dokumenterat i docs/attack_test_results.md

### Steg 15: Jämförelse regelbaserad vs AI-stödd detektion (2026-04-15)
- 529 larm analyserade med båda metoderna
- Regelbaserad: 18 detekterade händelser (deterministisk, realtid ~8 sek)
- AI-stödd: 25 detekterade händelser (+38 % fler än regelbaserad)
- Kombinerat: 29 unika händelser (+62 % täckning jämfört med enbart regelbaserad)
- Falsklarmfrekvens AI: 12 % för critical (Wazuh-omstarter felklassificerade)
- AI:s unika förmågor: ovanliga inloggningstider, kombination av svaga signaler, okända mönster
- VG-krav uppfyllt: >40 % förbättring av detektionstäckning med kombinerat system
- Dokumenterat i docs/detection_comparison.md

### Steg 16: Custom Active Response (2026-04-15)
- Eget AR-skript scripts/custom-ar.sh skapat
- Placerat i managern: /var/ossec/active-response/bin/custom-ar (chmod 750, chown root:wazuh)
- Utöver standard firewall-drop: strukturerad loggning till /var/log/custom_ar.log
- Skickar syslog-post i ai_detector-format → triggar Wazuh-regler 100010-100012
- AR konfigurerad i ossec-manager.conf: nivå ≥ 10, timeout 600 sek
- Konfiguration sparad i configs/ossec-manager.conf

### Steg 17: Responsplaybook (2026-04-15)
- Python-skript: scripts/response_playbook.py
- Läser alert_report.json och kör automatiserade åtgärder per allvarlighetsgrad:
  - critical → blockera IP (iptables), logga incident, skriv AI-larm
  - high → granskningslogg + AI-larm
  - medium → trendlogg
- RFC1918 + loopback skyddas av SAFE_NETWORKS (blockeras aldrig)
- Loggar: scripts/playbook_run.log, /var/log/incident_response.log, /var/log/ai_alerts.log
- Output: scripts/playbook_report.json

### Steg 18: End-to-end pipeline-test (2026-04-15)
- Hydra brute force mot localhost:22 (10 SSH-fel på 8 sekunder)
- FIM-trigger: /etc/crontab modifierad
- Wazuh-detektion: 1452 → 1474 larm (+22 nya), regel 100001 triggar efter ~2 sek
- AI-analys: 22 anomalier detekterade, regel 100001 rankad critical (score -0.06)
- Klassificering: critical=8, high=4, medium=10
- AI-larm skrivna till /var/log/ai_alerts.log → regler 100010-100012 triggar
- Playbook: 0 IP-blockeringar (src_ip=127.0.0.1 = loopback, korrekt beteende)
- Total latens attack → playbook-åtgärd: ~30-35 sekunder
- Dokumenterat i docs/pipeline_test_results.md

### Steg 19: Arkitekturdokumentation (2026-04-15)
- Nätverksdiagram: Windows 11 host → WSL2 (172.31.208.x) → Docker bridge (172.17.0.0/16) → 3 containrar + WSL-agent
- Dataflödesschema: auth.log/FIM/PAM → Wazuh Agent → Manager → OpenSearch → AI-pipeline → Respons
- Komponenttabell: 10 komponenter med version, placering och roll
- Detektionsregler: 9 egna regler (100001-100012) + 7 standardregler dokumenterade
- Responsåtgärder: 6 trigger/åtgärd-par med timeout och utförare
- Säkerhetslager: 5 lager (nätverksnivå, autentisering, FIM, AI-detektion, respons)
- Kryptering: AES (agent↔manager), TLS/Filebeat (manager↔indexer), HTTPS (dashboard)
- Alla VG-krav bekräftade uppfyllda
- Dokumenterat i docs/architecture.md
