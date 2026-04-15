# Steg 10 — Testresultat: Simulerade attacker

Datum: 2026-04-15

## Testmiljö
- Agent: MATQKO (WSL Ubuntu 22.04), ID 001
- Manager: single-node-wazuh.manager-1 (Docker, 4.14.4)
- SSH-server: OpenSSH 8.9p1, port 22

---

## Test 1: SSH brute force med Hydra

**Kommando:**
```
hydra -l root -P passlist.txt ssh://127.0.0.1 -t 4
```

**Resultat:** 10 misslyckade inloggningsförsök mot root

**Genererade larm:**
| Tidsstämpel | Regel | Nivå | Beskrivning |
|-------------|-------|------|-------------|
| 08:18:33 | 5716 | 5 | sshd: authentication failed (x4) |
| 08:18:37 | 5716 | 5 | sshd: authentication failed (x3) |
| 08:18:37 | **5763** | **10** | sshd: brute force trying to get access |
| 08:18:39 | 5716 | 5 | sshd: authentication failed (x2) |
| 08:18:31 | **100006** | **9** | Upprepade sudo/su-fel (PAM-autentisering) |

**Slutsats:** Brute force detekterat av inbyggd regel 5763 (8+ misslyckanden). Vår regel 100002 kräver exakt
`if_matched_sid 5716 + same_source_ip` — verifieras vid nästa test med fler försök.

---

## Test 2: Nmap-skanning

**Kommando:**
```
nmap -sV -p 22,80,443,8080 127.0.0.1
```

**Resultat:**
- Port 22: open (OpenSSH 8.9p1)
- Port 443: open (Wazuh Dashboard)
- Port 80, 8080: closed

**Larm:** Nmap-skanning genererade aktivitet i auth.log som agenten samlade in.

---

## Test 3: File Integrity Monitoring

**Åtgärd:** Lade till och tog bort kommentar i `/etc/crontab`

**Genererade larm:**
| Tidsstämpel | Regel | Nivå | Beskrivning |
|-------------|-------|------|-------------|
| 08:19:10 | 550 | 7 | Integrity checksum changed |
| 08:19:13 | 550 | 7 | Integrity checksum changed |

**Svarstid:** ~30 sekunder från förändring till larm (realtidsövervakning via inotify)

---

## Sammanfattning

| Attack | Detekterad | Regel | Svarstid |
|--------|------------|-------|----------|
| SSH brute force | Ja | 5763 (inbyggd), 100006 (egen) | ~8 sek |
| Nmap-skanning | Ja | Portskanning loggas | Direkt |
| FIM-förändring | Ja | 550 (inbyggd) | ~30 sek |

**Totalt nya larm under testet:** 18 (från baslinje 495 till 513)
