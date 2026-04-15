#!/usr/bin/env python3
"""
Steg 17 — Responsplaybook: blockering, larmning och loggning
Lab 1: Centraliserad säkerhetsövervakning
Chas Academy 2026 — Mattej Petrovic

Läser alert_report.json (från alert_manager.py) och kör automatiserade
responsåtgärder baserade på allvarlighetsgrad:

  critical  → blockera IP (iptables), logga incident, skriv AI-larm
  high      → logga för granskning, skriv AI-larm
  medium    → logga för trendanalys
"""

import json
import os
import sys
import subprocess
import logging
import socket
from datetime import datetime, timezone

# ─── Konfiguration ─────────────────────────────────────────────────────────────
REPORT_FILE    = "/home/mattej/ais-2026/lab1/scripts/alert_report.json"
PLAYBOOK_LOG   = "/home/mattej/ais-2026/lab1/scripts/playbook_run.log"
INCIDENT_LOG   = "/var/log/incident_response.log"
AI_LOG_FILE    = "/var/log/ai_alerts.log"
BLOCK_TIMEOUT  = 600   # sekunder (samma som AR-timeout i ossec.conf)

# RFC1918 + loopback — blockeras aldrig
SAFE_NETWORKS = (
    "127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.",
    "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.",
    "172.31.", "::1",
)


# ─── Loggning ──────────────────────────────────────────────────────────────────

def setup_loggers():
    hostname = socket.gethostname()
    fmt_local = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s",
                                  datefmt="%Y-%m-%d %H:%M:%S")
    fmt_syslog = logging.Formatter(
        "%(asctime)s " + hostname + " ai_detector: AI_ALERT %(message)s",
        datefmt="%b %d %H:%M:%S",
    )

    # Playbook-logg (alltid skrivbar — i repo)
    pb = logging.getLogger("playbook")
    pb.setLevel(logging.DEBUG)
    if not pb.handlers:
        fh = logging.FileHandler(PLAYBOOK_LOG)
        fh.setFormatter(fmt_local)
        pb.addHandler(fh)
        pb.addHandler(logging.StreamHandler(sys.stdout))

    # Incident-logg (kräver root)
    inc = logging.getLogger("incident")
    inc.setLevel(logging.DEBUG)
    if not inc.handlers:
        try:
            fh2 = logging.FileHandler(INCIDENT_LOG)
            fh2.setFormatter(fmt_local)
            inc.addHandler(fh2)
        except PermissionError:
            inc.addHandler(logging.StreamHandler(sys.stdout))

    # AI-larm-logg (Wazuh läser den)
    ai = logging.getLogger("ai_alerts")
    ai.setLevel(logging.DEBUG)
    if not ai.handlers:
        try:
            fh3 = logging.FileHandler(AI_LOG_FILE)
            fh3.setFormatter(fmt_syslog)
            ai.addHandler(fh3)
        except PermissionError:
            ai.addHandler(logging.StreamHandler(sys.stdout))

    return pb, inc, ai


# ─── IP-hantering ──────────────────────────────────────────────────────────────

def is_safe_ip(ip):
    """Returnera True om IP är lokal/RFC1918 — ska aldrig blockeras."""
    return not ip or any(ip.startswith(p) for p in SAFE_NETWORKS)


def is_blocked(ip):
    """Kontrollera om IP redan finns i iptables INPUT-kedjan."""
    result = subprocess.run(
        ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
        capture_output=True,
    )
    return result.returncode == 0


def block_ip(ip, pb, inc):
    """Blockera IP med iptables. Returnera True vid framgång."""
    if is_safe_ip(ip):
        pb.warning("SKIP block: säker/lokal IP %s", ip)
        return False
    if is_blocked(ip):
        pb.info("IP %s redan blockerad", ip)
        return True
    try:
        subprocess.run(
            ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            check=True, capture_output=True,
        )
        pb.info("BLOCKED %s", ip)
        inc.critical("IP BLOCKED: %s (playbook)", ip)
        return True
    except subprocess.CalledProcessError as e:
        pb.error("iptables misslyckades för %s: %s", ip, e.stderr.decode().strip())
        return False
    except FileNotFoundError:
        pb.warning("iptables ej tillgängligt — blockering hoppas över för %s", ip)
        return False


# ─── Responsåtgärder per allvarlighetsgrad ────────────────────────────────────

def handle_critical(alert, pb, inc, ai):
    """Critical: blockera IP, logga incident, skriv AI-larm."""
    ip   = alert.get("source_ip", "")
    rule = alert.get("rule_id", 0)
    lvl  = alert.get("rule_level", 0)
    desc = alert.get("description", "")
    score = alert.get("score", 0.0)

    pb.critical("[CRITICAL] regel=%s nivå=%s ip=%s desc=%s", rule, lvl, ip, desc)

    # 1. Blockera IP
    blocked = block_ip(ip, pb, inc) if ip else False

    # 2. Incident-logg
    inc.critical(
        "INCIDENT rule=%s level=%s ip=%s blocked=%s desc=%s",
        rule, lvl, ip, blocked, desc,
    )

    # 3. AI-larm → Wazuh-regel 100010
    ai.critical(
        "severity=critical rule=%s level=%s score=%.4f desc=Playbook_critical_%s",
        rule, lvl, score, rule,
    )

    return {
        "action": "block+log",
        "ip_blocked": blocked,
        "rule_id": rule,
        "severity": "critical",
    }


def handle_high(alert, pb, inc, ai):
    """High: logga för granskning, skriv AI-larm."""
    rule  = alert.get("rule_id", 0)
    lvl   = alert.get("rule_level", 0)
    desc  = alert.get("description", "")
    score = alert.get("score", 0.0)
    ip    = alert.get("source_ip", "")

    pb.warning("[HIGH] regel=%s nivå=%s ip=%s desc=%s", rule, lvl, ip, desc)
    inc.warning("HIGH_ALERT rule=%s level=%s ip=%s desc=%s", rule, lvl, ip, desc)

    # AI-larm → Wazuh-regel 100011
    ai.warning(
        "severity=high rule=%s level=%s score=%.4f desc=Playbook_high_%s",
        rule, lvl, score, rule,
    )

    return {"action": "log+alert", "rule_id": rule, "severity": "high"}


def handle_medium(alert, pb, inc, ai):
    """Medium: logga för trendanalys."""
    rule = alert.get("rule_id", 0)
    lvl  = alert.get("rule_level", 0)
    desc = alert.get("description", "")

    pb.info("[MEDIUM] regel=%s nivå=%s desc=%s", rule, lvl, desc)
    inc.info("MEDIUM_ALERT rule=%s level=%s desc=%s", rule, lvl, desc)

    return {"action": "log", "rule_id": rule, "severity": "medium"}


# ─── Huvud ─────────────────────────────────────────────────────────────────────

def main():
    if not os.path.exists(REPORT_FILE):
        print("[!] {} saknas — kör alert_manager.py först.".format(REPORT_FILE))
        sys.exit(1)

    pb, inc, ai = setup_loggers()

    with open(REPORT_FILE, "r") as f:
        report = json.load(f)

    alerts    = report.get("alerts", [])
    generated = report.get("generated_at", "")

    pb.info("=== Responsplaybook startad ===")
    pb.info("Rapport: %s  |  Totalt larm: %d", generated, len(alerts))

    results   = {"critical": [], "high": [], "medium": []}
    responses = []

    for alert in alerts:
        sev = alert.get("severity", "medium")
        if sev == "critical":
            r = handle_critical(alert, pb, inc, ai)
        elif sev == "high":
            r = handle_high(alert, pb, inc, ai)
        else:
            r = handle_medium(alert, pb, inc, ai)

        results[sev].append(r)
        responses.append(r)

    # ─── Sammanfattning ────────────────────────────────────────────────────────
    blocked_ips = [r for r in results["critical"] if r.get("ip_blocked")]
    now = datetime.now(timezone.utc).isoformat()

    pb.info("=== Sammanfattning ===")
    pb.info("Critical: %d  |  High: %d  |  Medium: %d",
            len(results["critical"]), len(results["high"]), len(results["medium"]))
    pb.info("IP-blockeringar genomförda: %d", len(blocked_ips))

    print("\n[*] Playbook klar:")
    print("  Critical: {}  High: {}  Medium: {}".format(
        len(results["critical"]), len(results["high"]), len(results["medium"])))
    print("  IP-blockeringar: {}".format(len(blocked_ips)))
    print("  Playbook-logg: {}".format(PLAYBOOK_LOG))
    print("  Incident-logg: {}".format(INCIDENT_LOG))

    # Spara playbook-rapport
    report_out = {
        "generated_at": now,
        "source_report": generated,
        "total_processed": len(alerts),
        "counts": {k: len(v) for k, v in results.items()},
        "ip_blocks": len(blocked_ips),
        "responses": responses,
    }
    out_path = REPORT_FILE.replace("alert_report.json", "playbook_report.json")
    with open(out_path, "w") as f:
        json.dump(report_out, f, indent=2, ensure_ascii=False)
    print("  Rapport sparad: {}".format(out_path))


if __name__ == "__main__":
    main()
