# CLAUDE.md — Lab 1: Centraliserad säkerhetsövervakning med AI-stödd hotdetektion

## Vem du hjälper

Mattej, cybersäkerhetsstudent på Chas Academy. Han kör WSL2 Ubuntu på Windows med Docker Desktop. Arbetskatalog: `/home/mattej/ais-2026/`. Wazuh Docker-repo finns i `/home/mattej/ais-2026/labb1-siem/wazuh-docker/single-node/`.

## Vad som redan är gjort

- Setup-guiden är klar (Docker, Python, Git, verktyg installerade)
- `vm.max_map_count` är satt till 262144
- Wazuh Docker-repo klonat med `git clone -b v4.14.4`
- Certifikat genererade
- Wazuh-stacken startad med `docker compose up -d` (Steg 1-2 i lab1)
- Python venv finns i `~/ais-2026/venv/` med scikit-learn installerat

## Din arbetsmetod — Mest en översikt, följ lab1.txt STRIKT

### Regel 1: Ett steg i taget
- Gör ETT labbsteg, verifiera att det fungerar, committa till git, sedan nästa.
- Hoppa ALDRIG över steg.
- Vänta på att Mattej bekräftar innan du går vidare till nästa steg.

### Regel 2: Verifiera innan du går vidare
- Efter varje åtgärd: kontrollera att det faktiskt fungerade.
- Kör kommandon och läs output. Anta INTE att det fungerade.
- Om verifieringen misslyckas: felsök och fixa INNAN du går vidare.

### Regel 3: Förstör inte det som fungerar
- Innan du ändrar en config-fil: ta alltid backup först (`cp fil fil.bak`).
- Starta aldrig om hela stacken om du bara behöver starta om en komponent.
- Kör aldrig `docker compose down -v` (raderar volumes/data) om det inte är absolut sista utväg.
- Om en fix inte fungerar: återställ från backup, försök annan approach.

### Regel 4: Upptäck miljön — anta ingenting
- Kör `docker compose ps` för att se containernamn och status.
- Kör `docker exec <container> <kommando>` för att undersöka vad som finns i containern.
- Kolla vilka binärer som faktiskt finns innan du anropar dem.
- Kolla vilka portar som faktiskt lyssnar innan du curlar mot dem.
- Läs config-filer innan du redigerar dem — förstå strukturen först.
- Credentials, paths, API-endpoints: verifiera genom att testa, inte genom att anta.

### Regel 5: Git-commits
- Efter varje lyckat steg: `cd ~/ais-2026/lab1 && git add -A && git commit -m "Steg X: beskrivning"`

## Labbens steg (från lärarens originalguide)

Nedan är stegen du ska utföra. Steg 1-2 är redan klara.

### Del 1: Säkerhetsövervakningssystem

**Steg 3 — Installera och registrera Wazuh-agent**
- Installera Wazuh-agent direkt i WSL (INTE som Docker-container).
- Motivering: Agenten behöver tillgång till hostens filsystem för FIM, till /var/log/auth.log för SSH-detektion, och till iptables för active response.
- Registrera agenten mot managern.
- Verifiera: agenten ska visa status Active i managern.

**Steg 4 — Verifiera agentanslutning och loggflöde**
- Verifiera agenten via managerns CLI-verktyg och via Wazuh API.
- Testa att loggar flödar korrekt.

**Steg 5 — Utforska standardregler**
- Lista regelgrupper och dokumentera minst 5 standardregler.
- Spara dokumentationen i `~/ais-2026/lab1/docs/`.

### Del 2: Regelbaserad detektion

**Steg 6 — Skapa 3+ egna detektionsregler i local_rules.xml**
- SSH brute force-detektion (frekvensbaserad på misslyckade inloggningar)
- Lyckad inloggning efter misslyckade försök
- Minst en till egen regel
- Verifiera syntax med analysist-test, ladda om managern.

**Steg 7 — Konfigurera File Integrity Monitoring (FIM)**
- Aktivera syscheck i agentens ossec.conf.
- Övervaka kritiska filer: /etc/passwd, /etc/shadow, /etc/sudoers, /etc/ssh/sshd_config, /etc/crontab.
- Verifiera att FIM fungerar genom att ändra en övervakad fil och kontrollera att larm genereras.

**Steg 8 — Konfigurera active response**
- Konfigurera managern att automatiskt blockera IP vid brute force.
- Använd firewall-drop (inbyggd i Wazuh).
- Verifiera att active response-konfigurationen är korrekt.

**Steg 9 — Dashboard-visualiseringar**
- Denna gör Mattej manuellt i webbläsaren. Ge honom instruktioner.

**Steg 10 — Testa med simulerade attacker**
- SSH-servern måste köra i WSL (`sudo service ssh start`).
- Kör Hydra brute force mot localhost SSH.
- Kör nmap-skanning.
- Testa FIM med filändringar.
- Verifiera att larm genereras i managern.
- Dokumentera resultaten.

### Del 3: AI-stödd hotdetektion

**Steg 11 — Exportera baslinjedata**
- Exportera larm från Wazuh Indexer (OpenSearch) via dess API på port 9200.
- Spara som JSON i `~/ais-2026/lab1/scripts/`.

**Steg 12 — Bygg anomalidetekteringsscript**
- Python-skript med Isolation Forest (scikit-learn).
- Ladda larmdata, extrahera tidsbaserade features, detektera anomalier.
- Aktivera venv först: `source ~/ais-2026/venv/bin/activate`
- VIKTIGT: Undvik nästlade f-strings med escaped quotes — de kraschar i Python 3.12. Använd .format() eller enkla f-strings.
- Spara i `~/ais-2026/lab1/scripts/anomaly_detector.py`.

**Steg 13 — Larmhanterare**
- Script som klassificerar anomalier (critical/high/medium).
- Spara i `~/ais-2026/lab1/scripts/alert_manager.py`.

**Steg 14 — Integrera AI-larm med Wazuh**
- Skriv AI-larm till en loggfil som agenten övervakar.
- Lägg till matchande regler i local_rules.xml.

**Steg 15 — Dokumentera förbättringsmått**
- Jämför regelbaserad vs AI-stödd detektion.
- Dokumentera i `~/ais-2026/lab1/docs/detection_comparison.md`.

### Del 4: Automatiserad incidentrespons

**Steg 16 — Utöka active response med eget skript**
- Skapa custom active response-skript i managern.

**Steg 17 — Responsplaybook**
- Python-skript som hanterar blockering, larmning, loggning.
- Spara i `~/ais-2026/lab1/scripts/response_playbook.py`.

**Steg 18 — Testa hela pipeline**
- Attack → Detektion → AI-analys → Respons.
- Dokumentera hela flödet.

**Steg 19 — Arkitekturdokumentation**
- Nätverksdiagram, dataflödesschema, komponenttabell, regler, responsåtgärder.
- Spara i `~/ais-2026/lab1/docs/architecture.md`.

## VG-krav (ska uppfyllas)

1. Fullt automatiserad pipeline: attack → detektion → AI-analys → respons
2. AI-algoritm som förbättrar detektionstiden med minst 40% jämfört med regelbaserad
3. Dokumenterad jämförelse regelbaserad vs AI-stödd detektion med mätbara resultat
4. Avancerad korrelering av händelser från flera datakällor

## Inlämningskrav

Allt ska finnas i git-repot `~/ais-2026/lab1/`:
- `configs/` — Kopior av alla ändrade config-filer (local_rules.xml, ossec.conf etc.)
- `scripts/` — Alla Python-skript
- `screenshots/` — Dashboard-skärmdumpar (görs manuellt)
- `docs/architecture.md` — Arkitekturdokumentation med nätverksdiagram
- `docs/detection_comparison.md` — Jämförelse regelbaserad vs AI
- `README.md` — Loggbok med vad som gjorts i varje del

## Felsökning

- Om en agent visar Disconnected: kontrollera agentens logg (`/var/ossec/logs/ossec.log`), managerns portar, och agent-configens server-address.
- Om "Duplicate agent name": ta bort gammal agent från managern innan re-enrollment.
- Om indexer inte svarar: kontrollera vm.max_map_count och vänta 2-3 minuter.
- Om Hydra inte genererar larm: kontrollera att SSH-servern körs, att agenten övervakar auth.log, och att agenten är Active.
- Om Python-skript kraschar: kontrollera att venv är aktiverad och att inga nästlade f-strings med escaped quotes används.
