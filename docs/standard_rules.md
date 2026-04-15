# Dokumentation: Wazuh standardregler

Utforskade och dokumenterade under Steg 5, 2026-04-15.

## Regelgrupper (urval av 150+ tillgängliga)

Wazuh levereras med regler organiserade i XML-filer under `/var/ossec/ruleset/rules/`. Totalt finns 150+ regelgrupper som täcker SSH, PAM, webbservrar, databaser, brandväggar, Windows-loggar och mer.

---

## Dokumenterade regler

### Regel 5701 — SSH: Möjlig attack/versionsscanning
- **Fil:** `0095-sshd_rules.xml`
- **Nivå:** 8
- **Trigger:** Loggpost matchar `Bad protocol version identification`
- **Beskrivning:** Detekterar när en klient skickar ett ogiltigt SSH-protokollsvar — tecken på port-scanning eller exploitförsök
- **MITRE ATT&CK:** T1190 (Exploit Public-Facing Application)
- **Grupper:** recon, pci_dss_11.4, nist_800_53_SI.4

---

### Regel 5710 — SSH: Inloggningsförsök med icke-existerande användare
- **Fil:** `0095-sshd_rules.xml`
- **Nivå:** 5
- **Trigger:** Matchar `illegal user` eller `invalid user` i SSH-logg
- **Beskrivning:** Detekterar när någon försöker logga in med ett användarnamn som inte finns på systemet — vanligt vid brute force-attacker
- **MITRE ATT&CK:** T1110.001 (Password Guessing)
- **Används som bas:** Regel 100001 (egen brute force-regel) bygger på denna

---

### Regel 5715 — SSH: Lyckad autentisering
- **Fil:** `0095-sshd_rules.xml`
- **Nivå:** 3
- **Trigger:** Matchar `^Accepted` eller `authenticated.$`
- **Beskrivning:** Loggförd lyckad SSH-inloggning. Låg nivå men viktig baslinje — används av egna regler för att detektera lyckad inloggning efter misslyckade försök
- **MITRE ATT&CK:** T1078 (Valid Accounts)

---

### Regel 5716 — SSH: Misslyckad autentisering
- **Fil:** `0095-sshd_rules.xml`
- **Nivå:** 5
- **Trigger:** Matchar `^Failed` eller `^error: PAM: Authentication`
- **Beskrivning:** Registrerar misslyckade inloggningsförsök. Grund-regeln som frekvensbaserade regler (5720, 100001) bygger på
- **MITRE ATT&CK:** T1110 (Brute Force)

---

### Regel 5720 — SSH: Upprepade autentiseringsfel (brute force)
- **Fil:** `0095-sshd_rules.xml`
- **Nivå:** 10
- **Trigger:** 8+ matchningar på regel 5716 från samma käll-IP
- **Beskrivning:** Frekvenbaserad detektion av brute force — larmar när samma IP misslyckas upprepade gånger. Inbyggd Wazuh-motsvarighet till vår egen regel 100001
- **MITRE ATT&CK:** T1110 (Brute Force)

---

### Regel 5503 — PAM: Misslyckad inloggning
- **Fil:** `0085-pam_rules.xml`
- **Nivå:** 5
- **Trigger:** Matchar `authentication failure; logname=`
- **Beskrivning:** Detekterar misslyckade inloggningar via PAM (Pluggable Authentication Modules) — täcker sudo, su och lokal inloggning utöver SSH
- **MITRE ATT&CK:** T1110.001 (Password Guessing)

---

### Regel 40101 — System: Systemanvändare inloggad
- **Fil:** `0280-attack_rules.xml`
- **Nivå:** 12
- **Trigger:** Lyckad autentisering för en systemanvändare (`$SYS_USERS`)
- **Beskrivning:** Hög allvarlighetsgrad eftersom systemkonton (root, daemon etc.) aldrig ska logga in interaktivt — starkt tecken på kompromiss
- **MITRE ATT&CK:** T1078 (Valid Accounts)

---

### Regel 40102 — Buffertspill: rpc.statd
- **Fil:** `0280-attack_rules.xml`
- **Nivå:** 14 (kritisk)
- **Trigger:** Regex-match på `rpc.statd: gethostbyname error for \W+`
- **Beskrivning:** Detekterar exploitförsök mot rpc.statd via gethostbyname — känd sårbarhet. Nivå 14 = omedelbar åtgärd krävs
- **MITRE ATT&CK:** T1210 (Exploitation of Remote Services)
- **Grupper:** exploit_attempt, pci_dss_6.2

---

## Slutsats

Wazuh levereras med mer än 4 000 färdiga regler. Reglerna är organiserade i nivåer 0–15 där:
- **0–3:** Informationshändelser (loggföring utan larm)
- **4–6:** Låg allvarlighetsgrad
- **7–9:** Medel
- **10–12:** Hög — kräver granskning
- **13–15:** Kritisk — omedelbar åtgärd

SSH-reglerna (5700–5764) är de mest relevanta för detta labb och används som grund för egna detektionsregler i Steg 6.
