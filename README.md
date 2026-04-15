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
