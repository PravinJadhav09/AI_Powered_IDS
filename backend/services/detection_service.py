import time
from services.threat_service import threat_service


"""
Hybrid Detection Service

Combines:
1. Machine Learning classification
2. Behavioral rule-based detection
3. Risk scoring
4. Threat logging
"""

from services.feature_service import build_connection_features
from services.ml_service import predict


# ============================================================
# DETECTION CONFIGURATION
# ============================================================

# Port scan detection
PORT_SCAN_THRESHOLD = 20

# SYN flood detection
SYN_FLOOD_RATE = 100

# High traffic thresholds
PACKET_RATE_THRESHOLD = 1000          # packets/sec
BYTE_RATE_THRESHOLD = 5 * 1024 * 1024 # 5 MB/sec

# ML confidence threshold
ML_CONFIDENCE_THRESHOLD = 75.0

# Connection flood thresholds
CONNECTION_PACKET_THRESHOLD = 5000
CONNECTION_RATE_THRESHOLD = 150


# ============================================================
# SEVERITY CALCULATION
# ============================================================

def calculate_severity(ml_result, rule_alerts):
    """
    Calculate overall severity using ML classification,
    ML confidence and behavioral rules.
    """

    score = 0

    # --------------------------------------------------------
    # ML contribution
    # --------------------------------------------------------

    ml_class = ml_result.get("prediction", "Normal")
    confidence = float(ml_result.get("confidence", 0))

    if confidence >= ML_CONFIDENCE_THRESHOLD:

        if ml_class == "DoS":
            score += 60

        elif ml_class == "Probe":
            score += 40

        elif ml_class == "R2L":
            score += 70

        elif ml_class == "U2R":
            score += 90

        # Higher confidence increases score
        if confidence >= 90:
            score += 20

        elif confidence >= 85:
            score += 15

        elif confidence >= 75:
            score += 10

    # --------------------------------------------------------
    # Rule contribution
    # --------------------------------------------------------

    for rule in rule_alerts:

        rule_type = (
            rule.get("type")
            if isinstance(rule, dict)
            else str(rule)
        )

        if rule_type == "Port Scan":
            score += 30

        elif rule_type == "SYN Flood":
            score += 30

        elif rule_type == "High Traffic Rate":
            score += 30

        elif rule_type == "Traffic Spike":
            score += 30

        elif rule_type == "Connection Flood":
            score += 30

    score = min(score, 100)

    # --------------------------------------------------------
    # Severity
    # --------------------------------------------------------

    if score >= 80:
        severity = "CRITICAL"

    elif score >= 50:
        severity = "HIGH"

    elif score >= 25:
        severity = "MEDIUM"

    else:
        severity = "LOW"

    return severity, score


# ============================================================
# RULE ENGINE
# ============================================================

def run_rules(flow, features):
    """
    Detect suspicious network behavior using behavioral rules.
    """

    alerts = []

    packet_count = flow.get("packet_count", 0)
    byte_count = flow.get("byte_count", 0)

    packet_rate = features.get("_packet_rate", 0)
    byte_rate = features.get("_byte_rate", 0)
    syn_rate = features.get("_syn_rate", 0)

    unique_dst_ports = features.get("_unique_dst_ports", 0)

    # --------------------------------------------------------
    # PORT SCAN
    # --------------------------------------------------------

    if unique_dst_ports >= PORT_SCAN_THRESHOLD:

        alerts.append({
            "type": "Port Scan",
            "severity": "HIGH",
            "description": (
                f"Flow contacted {unique_dst_ports} "
                f"unique destination ports"
            )
        })

    # --------------------------------------------------------
    # SYN FLOOD
    # --------------------------------------------------------

    if syn_rate >= SYN_FLOOD_RATE:

        alerts.append({
            "type": "SYN Flood",
            "severity": "HIGH",
            "description": (
                f"SYN rate reached {syn_rate:.2f} packets/sec"
            )
        })

    # --------------------------------------------------------
    # HIGH PACKET RATE
    # --------------------------------------------------------

    if packet_rate >= PACKET_RATE_THRESHOLD * 0.95:

        alerts.append({
            "type": "High Traffic Rate",
            "severity": "HIGH",
            "description": (
                f"Packet rate reached {packet_rate:.2f} packets/sec"
            )
        })

    # --------------------------------------------------------
    # TRAFFIC SPIKE
    # --------------------------------------------------------

    if byte_rate >= BYTE_RATE_THRESHOLD:

        alerts.append({
            "type": "Traffic Spike",
            "severity": "HIGH",
            "description": (
                f"Traffic rate reached "
                f"{byte_rate / (1024 * 1024):.2f} MB/sec"
            )
        })

    # --------------------------------------------------------
    # CONNECTION FLOOD
    #
    # IMPORTANT:
    # High packet count alone is NOT enough.
    #
    # We require:
    #   packet count >= 5000
    #   AND
    #   packet rate >= 150 packets/sec
    #
    # This prevents long-lived, legitimate connections from
    # being flagged simply because they accumulated packets.
    # --------------------------------------------------------

    if (
        packet_count >= CONNECTION_PACKET_THRESHOLD
        and packet_rate >= CONNECTION_RATE_THRESHOLD
    ):

        alerts.append({
            "type": "Connection Flood",
            "severity": "HIGH",
            "description": (
                f"Flow contains {packet_count} packets "
                f"at {packet_rate:.2f} packets/sec"
            )
        })

    return alerts


# ============================================================
# FLOW ANALYSIS
# ============================================================

def analyze_flow(flow):
    """
    Analyze one network flow using the complete hybrid pipeline.
    """

    if not flow:
        return None

    # --------------------------------------------------------
    # FEATURE EXTRACTION
    # --------------------------------------------------------

    features = build_connection_features(flow)

    # --------------------------------------------------------
    # MACHINE LEARNING
    # --------------------------------------------------------

    ml_result = predict(features)

    # --------------------------------------------------------
    # RULE ENGINE
    # --------------------------------------------------------

    rule_alerts = run_rules(flow, features)

    # --------------------------------------------------------
    # RISK ASSESSMENT
    # --------------------------------------------------------

    severity, risk_score = calculate_severity(
        ml_result,
        rule_alerts
    )

    # --------------------------------------------------------
    # STATUS
    # --------------------------------------------------------

    if severity == "CRITICAL":
        status = "critical"

    elif severity == "HIGH":
        status = "danger"

    elif severity == "MEDIUM":
        status = "warning"

    else:
        status = "safe"

    # --------------------------------------------------------
    # RESULT
    # --------------------------------------------------------

    result = {
        "timestamp": flow.get("last_seen"),
        "source": (
            f"{flow.get('src_ip')}:{flow.get('src_port')}"
        ),
        "destination": (
            f"{flow.get('dst_ip')}:{flow.get('dst_port')}"
        ),
        "protocol": flow.get("protocol"),

        "packet_count": flow.get("packet_count", 0),
        "byte_count": flow.get("byte_count", 0),

        "packet_rate": features.get("_packet_rate", 0),
        "byte_rate": features.get("_byte_rate", 0),
        "syn_rate": features.get("_syn_rate", 0),
        "unique_dst_ports": features.get("_unique_dst_ports", 0),

        "ml_prediction": ml_result.get("prediction"),
        "ml_confidence": ml_result.get("confidence", 0),

        "rule_alerts": rule_alerts,

        "risk_score": risk_score,
        "severity": severity,
        "status": status
    }

    # --------------------------------------------------------
    # THREAT RECORDING
    # --------------------------------------------------------

    if rule_alerts or (
        ml_result.get("prediction") != "Normal"
        and float(ml_result.get("confidence", 0))
        >= ML_CONFIDENCE_THRESHOLD
    ):
        threat_service.record_threat(result)

    return result


# ============================================================
# TEST
# ============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("HYBRID DETECTION SERVICE TEST")
    print("=" * 70)

    normal_flow = {
        "src_ip": "192.168.1.10",
        "dst_ip": "192.168.1.20",
        "src_port": 50000,
        "dst_port": 443,
        "protocol": "TCP",
        "start_time": time.time() - 5,
        "last_seen": time.time(),
        "packet_count": 50,
        "byte_count": 50000,
        "src_bytes": 25000,
        "dst_bytes": 25000,
        "syn_count": 1,
        "ack_count": 49,
        "rst_count": 0,
        "fin_count": 1,
        "unique_dst_ports": 1,
        "recent_timestamps": [
            1000.0,
            1000.1,
            1000.2,
            1000.3
        ]
    }

    suspicious_flow = {
        "src_ip": "10.0.0.10",
        "dst_ip": "10.0.0.20",
        "src_port": 50000,
        "dst_port": 80,
        "protocol": "TCP",
        "start_time": time.time() - 5,
        "last_seen": time.time(),
        "packet_count": 5000,
        "byte_count": 5000000,
        "src_bytes": 4000000,
        "dst_bytes": 1000000,
        "syn_count": 800,
        "ack_count": 100,
        "rst_count": 20,
        "fin_count": 5,
        "unique_dst_ports": 25,
        "recent_timestamps": [
            1000.0 + (i * 0.006)
            for i in range(1000)
        ]
    }

    print("\n[1] NORMAL FLOW")
    print("-" * 70)

    result = analyze_flow(normal_flow)

    print("ML:", result["ml_prediction"])
    print("Confidence:", result["ml_confidence"])
    print("Rules:", result["rule_alerts"])
    print("Risk:", result["risk_score"])
    print("Severity:", result["severity"])
    print("Status:", result["status"])

    print("\n[2] SUSPICIOUS FLOW")
    print("-" * 70)

    result = analyze_flow(suspicious_flow)

    print("Packet Count:", result["packet_count"])
    print("Packet Rate:", result["packet_rate"])
    print("Byte Rate:", result["byte_rate"])
    print("SYN Rate:", result["syn_rate"])
    print("Unique Destination Ports:", result["unique_dst_ports"])
    print("ML:", result["ml_prediction"])
    
    print("Confidence:", result["ml_confidence"])
    print("Rules:", result["rule_alerts"])
    print("Risk:", result["risk_score"])
    print("Severity:", result["severity"])
    print("Status:", result["status"])

    print("\n" + "=" * 70)
    print("TEST COMPLETE")
    print("=" * 70)