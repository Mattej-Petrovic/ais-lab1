#!/usr/bin/env python3
"""
Steg 13 — Larmhanterare: klassificerar anomalier och skriver AI-larm
Lab 1: Centraliserad säkerhetsövervakning
Chas Academy 2026 — Mattej Petrovic

Läser anomalies.json (från anomaly_detector.py), klassificerar larmen
på critical/high/medium och skriver dem till /var/log/ai_alerts.log
i ett format som Wazuh-agenten kan övervaka.
"""

import json
import sys
import os
import logging
from datetime import datetime, timezone
from collections import Counter

# ─── Konfiguration ─────────────────────────────────────────────────────────────
ANOMALIES_FILE = "/home/mattej/ais-2026/lab1/scripts/anomalies.json"
AI_LOG_FILE    = "/var/log/ai_alerts.log"
REPORT_FILE    = "/home/mattej/ais-2026/lab1/scripts/alert_report.json"


# ─── Loggformat som Wazuh kan parsa ────────────────────────────────────────────
# Format: YYYY-MM-DD HH:MM:SS AI_ALERT [SEVERITY] rule=X level=Y desc=...

def setup_ai_logger():
    """Skapa logger som skriver till AI_LOG_FILE i syslog-kompatibelt format.
    Format: 'Mon DD HH:MM:SS HOSTNAME AI_ALERT [SEV] ...'
    Utan program_name-prefix sà att Wazuh-decodern matchar korrekt.
    """
    import socket
    hostname = socket.gethostname()

    logger = logging.getLogger("ai_alerts")
    logger.setLevel(logging.DEBUG)
    if not logger.handlers:
        fh = logging.FileHandler(AI_LOG_FILE)
        # Syslog-format med program_name=ai_detector sà att Wazuh-regel 100010 matchar
        fh.setFormatter(logging.Formatter(
            "%(asctime)s " + hostname + " ai_detector: AI_ALERT %(message)s",
            datefmt="%b %d %H:%M:%S"
        ))
        logger.addHandler(fh)
    return logger


# ─── Klassificering ────────────────────────────────────────────────────────────

SEVERITY_ORDER = {"critical": 3, "high": 2, "medium": 1}

CRITICAL_RULES = {
    100001, 100002, 100003, 100005,  # egna SSH/root-regler
    5720, 5763,                       # Wazuh inbyggda brute force
    40101, 40102,                     # systemanvändare / buffer overflow
}

HIGH_RULES = {
    100004, 100006,   # extern SSH, sudo-fel
    5716, 5710, 5701, # SSH auth fail, invalid user, scan
    550, 553,         # FIM
}


def classify(anomaly):
    """
    Fingradera svårighet med tre faktorer:
      1. Regelns ID mot kända kritiska/höga regler
      2. Regelns nivå (Wazuh 0–15)
      3. Isolation Forest-poäng (lägre = mer avvikande)
    """
    rule_id    = anomaly.get("rule_id", 0)
    rule_level = anomaly.get("rule_level", 0)
    score      = anomaly.get("anomaly_score", 0.0)

    if rule_id in CRITICAL_RULES or rule_level >= 12 or score < -0.14:
        return "critical"
    elif rule_id in HIGH_RULES or rule_level >= 9 or score < -0.08:
        return "high"
    else:
        return "medium"


# ─── Åtgärdsrekommendationer ───────────────────────────────────────────────────

ACTIONS = {
    "critical": [
        "Blockera käll-IP omedelbart (firewall-drop)",
        "Eskalera till SOC-operatör",
        "Starta incidentrespons-playbook",
        "Samla in forensiska bevis",
    ],
    "high": [
        "Granska käll-IP mot hotintelligens",
        "Kontrollera relaterade larm senaste 15 min",
        "Överväg temporär blockering",
    ],
    "medium": [
        "Logga för trend-analys",
        "Bevaka om mönstret upprepas",
    ],
}


def get_actions(severity):
    return ACTIONS.get(severity, ACTIONS["medium"])


# ─── Huvud ─────────────────────────────────────────────────────────────────────

def main():
    # Ladda anomalier
    if not os.path.exists(ANOMALIES_FILE):
        print("[!] {} saknas — kör anomaly_detector.py först.".format(ANOMALIES_FILE))
        sys.exit(1)

    with open(ANOMALIES_FILE, "r") as f:
        data = json.load(f)

    anomalies = data.get("anomalies", [])
    print("[*] Laddat {} anomalier från {}".format(len(anomalies), ANOMALIES_FILE))

    # Konfigurera AI-loggaren
    try:
        logger = setup_ai_logger()
        log_ok = True
    except PermissionError:
        print("[!] Kan inte skriva till {} — kör som root eller sätt rätt rättigheter.".format(AI_LOG_FILE))
        log_ok = False

    # Klassificera och skriv larm
    classified = []
    for anomaly in anomalies:
        severity = classify(anomaly)
        actions  = get_actions(severity)

        entry = {
            "timestamp":   anomaly.get("timestamp", ""),
            "rule_id":     anomaly.get("rule_id", 0),
            "rule_level":  anomaly.get("rule_level", 0),
            "description": anomaly.get("description", ""),
            "agent":       anomaly.get("agent", ""),
            "severity":    severity,
            "score":       anomaly.get("anomaly_score", 0.0),
            "actions":     actions,
        }
        classified.append(entry)

        if log_ok:
            # Anvand severity=X format istallet for [X] sa att Wazuh OSSEC-regex
            # (som tolkar [ som start pa teckenklass) kan matcha palitligt.
            msg = "severity={severity} rule={rule_id} level={rule_level} score={score:.4f} desc={description}".format(**entry)
            if severity == "critical":
                logger.critical(msg)
            elif severity == "high":
                logger.warning(msg)
            else:
                logger.info(msg)

    # Sortera: critical → high → medium, sedan efter score
    classified.sort(key=lambda e: (-SEVERITY_ORDER[e["severity"]], e["score"]))

    # Skriv ut sammanfattning
    counts = Counter(e["severity"] for e in classified)
    now    = datetime.now(timezone.utc).isoformat()

    print("\n[*] Klassificeringsresultat:")
    for sev in ("critical", "high", "medium"):
        print("  {:8s}: {}".format(sev, counts.get(sev, 0)))

    print("\n[*] Topp-5 prioriterade larm:")
    for e in classified[:5]:
        print("  [{severity}] {timestamp}  regel {rule_id} (nivå {rule_level}) — {description}".format(**e))
        for a in e["actions"][:2]:
            print("    → {}".format(a))

    # Spara rapport
    report = {
        "generated_at": now,
        "total_anomalies": len(classified),
        "severity_counts": dict(counts),
        "alerts": classified,
    }
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print("\n[*] Rapport sparad till {}".format(REPORT_FILE))

    if log_ok:
        print("[*] AI-larm skrivna till {}".format(AI_LOG_FILE))
    else:
        print("[!] AI-larm kunde INTE skrivas till {} (saknar rättigheter).".format(AI_LOG_FILE))
        print("    Kör: sudo python3 {} eller sudo touch {} && sudo chmod 666 {}".format(
            sys.argv[0], AI_LOG_FILE, AI_LOG_FILE))


if __name__ == "__main__":
    main()
