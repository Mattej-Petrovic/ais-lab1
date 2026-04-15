#!/usr/bin/env python3
"""
Steg 12 — Anomalidetektering med Isolation Forest
Lab 1: Centraliserad säkerhetsövervakning
Chas Academy 2026 — Mattej Petrovic
"""

import json
import sys
from datetime import datetime
from collections import Counter

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ─── Konfiguration ─────────────────────────────────────────────────────────────
ALERTS_FILE = "/home/mattej/ais-2026/lab1/scripts/baseline_alerts.json"
OUTPUT_FILE  = "/home/mattej/ais-2026/lab1/scripts/anomalies.json"
CONTAMINATION = 0.05   # Andel anomalier vi förväntar oss (5 %)
RANDOM_STATE  = 42


# ─── Hjälpfunktioner ───────────────────────────────────────────────────────────

def load_alerts(path):
    with open(path, "r") as f:
        data = json.load(f)
    hits = data["hits"]["hits"]
    print("[*] Laddade {} larm från {}".format(len(hits), path))
    return [h["_source"] for h in hits]


def parse_timestamp(ts_str):
    """Returnera datetime-objekt från ISO-timestamp."""
    ts_str = ts_str.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(ts_str)
    except ValueError:
        return datetime.utcnow()


def extract_features(alerts):
    """
    Extrahera tidsbaserade och regelbaserade features per larm:
      0 — timme på dygnet (0–23)
      1 — minut på timmen (0–59)
      2 — regelns nivå (0–15)
      3 — regel-ID (numeriskt)
      4 — agentens ID (numeriskt)
      5 — antal larm samma minut (täthet)
    """
    # Bygg minutredigeringsräknare för täthetsfeature
    minute_counts = Counter()
    for alert in alerts:
        ts = parse_timestamp(alert.get("@timestamp", ""))
        minute_key = (ts.year, ts.month, ts.day, ts.hour, ts.minute)
        minute_counts[minute_key] += 1

    rows = []
    meta = []  # håller originaldata för rapport
    for alert in alerts:
        ts = parse_timestamp(alert.get("@timestamp", ""))
        rule = alert.get("rule", {})

        level   = int(rule.get("level", 0))
        rule_id = int(rule.get("id", 0))

        agent_id_raw = alert.get("agent", {}).get("id", "000")
        try:
            agent_id = int(agent_id_raw)
        except ValueError:
            agent_id = 0

        minute_key   = (ts.year, ts.month, ts.day, ts.hour, ts.minute)
        density      = minute_counts[minute_key]

        rows.append([
            ts.hour,
            ts.minute,
            level,
            rule_id,
            agent_id,
            density,
        ])
        meta.append({
            "timestamp":   alert.get("@timestamp", ""),
            "rule_id":     rule_id,
            "rule_level":  level,
            "description": rule.get("description", ""),
            "agent":       alert.get("agent", {}).get("name", ""),
            "location":    alert.get("location", ""),
        })

    return np.array(rows, dtype=float), meta


def detect_anomalies(X, contamination):
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=RANDOM_STATE,
    )
    predictions = model.fit_predict(X_scaled)   # -1 = anomali, 1 = normal
    scores      = model.decision_function(X_scaled)  # lägre = mer avvikande
    return predictions, scores


def classify_severity(score, rule_level):
    """Klassificera svårighet baserat på IF-poäng och regelns nivå."""
    if score < -0.15 or rule_level >= 12:
        return "critical"
    elif score < -0.05 or rule_level >= 9:
        return "high"
    else:
        return "medium"


# ─── Huvud ─────────────────────────────────────────────────────────────────────

def main():
    alerts = load_alerts(ALERTS_FILE)
    if not alerts:
        print("[!] Inga larm hittades — avbryter.")
        sys.exit(1)

    X, meta = extract_features(alerts)
    print("[*] Features extraherade: {} larm × {} features".format(X.shape[0], X.shape[1]))

    predictions, scores = detect_anomalies(X, CONTAMINATION)

    anomaly_indices = [i for i, p in enumerate(predictions) if p == -1]
    print("[*] Anomalier detekterade: {} av {} larm ({:.1f} %)".format(
        len(anomaly_indices), len(alerts),
        100.0 * len(anomaly_indices) / len(alerts)
    ))

    results = []
    for i in anomaly_indices:
        entry = dict(meta[i])
        entry["anomaly_score"]    = float(scores[i])
        entry["severity"]         = classify_severity(scores[i], meta[i]["rule_level"])
        entry["feature_vector"]   = X[i].tolist()
        results.append(entry)

    # Sortera: lägst poäng (mest avvikande) först
    results.sort(key=lambda r: r["anomaly_score"])

    # Skriv ut topp-5
    print("\n[*] Topp-5 mest avvikande händelser:")
    for r in results[:5]:
        print("  [{severity}] {timestamp}  regel {rule_id} (nivå {rule_level}) — {description}  score={anomaly_score:.4f}".format(**r))

    # Spara till fil
    output = {
        "generated_at":       datetime.utcnow().isoformat() + "Z",
        "total_alerts":       len(alerts),
        "anomalies_detected": len(results),
        "contamination":      CONTAMINATION,
        "anomalies":          results,
    }
    with open(OUTPUT_FILE, "w") as f:
        json.dump(output, f, indent=2, ensure_ascii=False)
    print("\n[*] Resultat sparat till {}".format(OUTPUT_FILE))

    # Svårighetsfördelning
    severity_counts = Counter(r["severity"] for r in results)
    print("[*] Svårighetsfördelning: {}".format(dict(severity_counts)))


if __name__ == "__main__":
    main()
