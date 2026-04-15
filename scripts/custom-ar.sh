#!/bin/bash
# custom-ar.sh — Eget active response-skript för Wazuh
# Lab 1: Centraliserad säkerhetsövervakning
# Chas Academy 2026 — Mattej Petrovic
#
# Wazuh anropar AR-skript med JSON via stdin (version 4.2+).
# Stödda åtgärder: add (blockera), delete (avblockera)
#
# Vad scriptet gör utöver standard firewall-drop:
#   1. Blockerar käll-IP med iptables
#   2. Loggar till /var/log/custom_ar.log med fullständig kontext
#   3. Skickar strukturerad syslog-post (ai_detector-format) för Wazuh att läsa
#   4. Hanterar timeout (delete) korrekt

AR_LOG="/var/log/custom_ar.log"
SYSLOG_TAG="ai_detector"

# ─── Läs JSON-input från stdin ────────────────────────────────────────────────
INPUT=$(cat)

# Parsa fält med python3 (alltid tillgängligt i Wazuh-containern)
ACTION=$(echo "$INPUT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(d.get('command',''))
" 2>/dev/null)

SRC_IP=$(echo "$INPUT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
# Wazuh 4.x: data.srcip
print(d.get('parameters', {}).get('alert', {}).get('data', {}).get('srcip', '') or
      d.get('parameters', {}).get('extra_args', [''])[0] or '')
" 2>/dev/null)

RULE_ID=$(echo "$INPUT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(d.get('parameters', {}).get('alert', {}).get('rule', {}).get('id', ''))
" 2>/dev/null)

RULE_LEVEL=$(echo "$INPUT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(d.get('parameters', {}).get('alert', {}).get('rule', {}).get('level', ''))
" 2>/dev/null)

DESCRIPTION=$(echo "$INPUT" | python3 -c "
import sys, json
d = json.load(sys.stdin)
print(d.get('parameters', {}).get('alert', {}).get('rule', {}).get('description', ''))
" 2>/dev/null)

TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
HOSTNAME=$(hostname)

# ─── Validera IP-adress ───────────────────────────────────────────────────────
if [ -z "$SRC_IP" ] || [ "$SRC_IP" = "127.0.0.1" ] || [ "$SRC_IP" = "::1" ]; then
    echo "$TIMESTAMP [custom-ar] SKIP: tom eller lokal IP ($SRC_IP), åtgärd=$ACTION" >> "$AR_LOG"
    exit 0
fi

# Kontrollera att det är en giltig IPv4
if ! echo "$SRC_IP" | grep -qE '^([0-9]{1,3}\.){3}[0-9]{1,3}$'; then
    echo "$TIMESTAMP [custom-ar] SKIP: ogiltig IP-format: $SRC_IP" >> "$AR_LOG"
    exit 0
fi

# ─── Utför åtgärd ─────────────────────────────────────────────────────────────
case "$ACTION" in
    add)
        # Blockera IP med iptables (undvik dubbletter)
        if ! iptables -C INPUT -s "$SRC_IP" -j DROP 2>/dev/null; then
            iptables -I INPUT -s "$SRC_IP" -j DROP
            IPTABLES_RESULT="BLOCKED"
        else
            IPTABLES_RESULT="ALREADY_BLOCKED"
        fi

        # Logga till AR-logg
        echo "$TIMESTAMP [custom-ar] ADD ip=$SRC_IP rule=$RULE_ID level=$RULE_LEVEL result=$IPTABLES_RESULT desc=\"$DESCRIPTION\"" >> "$AR_LOG"

        # Skicka strukturerad syslog-post i ai_detector-format
        # Wazuh-agenten läser /var/log/custom_ar.log och matchar regler 100010-100012
        logger -t "$SYSLOG_TAG" "severity=critical rule=$RULE_ID level=$RULE_LEVEL score=-0.9000 desc=CustomAR_blocked_$SRC_IP"

        echo "0"
        ;;

    delete)
        # Avblockera IP (timeout löpt ut)
        if iptables -C INPUT -s "$SRC_IP" -j DROP 2>/dev/null; then
            iptables -D INPUT -s "$SRC_IP" -j DROP
            IPTABLES_RESULT="UNBLOCKED"
        else
            IPTABLES_RESULT="NOT_FOUND"
        fi

        echo "$TIMESTAMP [custom-ar] DELETE ip=$SRC_IP rule=$RULE_ID result=$IPTABLES_RESULT" >> "$AR_LOG"
        logger -t "$SYSLOG_TAG" "severity=medium rule=$RULE_ID level=$RULE_LEVEL score=-0.1000 desc=CustomAR_unblocked_$SRC_IP"

        echo "0"
        ;;

    *)
        echo "$TIMESTAMP [custom-ar] UNKNOWN action=$ACTION ip=$SRC_IP" >> "$AR_LOG"
        exit 1
        ;;
esac
