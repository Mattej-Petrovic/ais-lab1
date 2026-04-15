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
