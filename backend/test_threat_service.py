"""
Test Threat History and Alert Deduplication
"""

from services.threat_service import threat_service


print("=" * 70)
print("AI-IDS THREAT SERVICE TEST")
print("=" * 70)


# ---------------------------------------------------------
# Test alert
# ---------------------------------------------------------

test_alert = {
    "status": "critical",
    "severity": "CRITICAL",
    "risk_score": 100,

    "ml_prediction": "Normal",
    "ml_confidence": 71.5,

    "rule_alerts": [
        {
            "type": "Port Scan",
            "message": "Source 192.168.1.99 targeted 25 ports",
            "severity": "HIGH"
        },
        {
            "type": "SYN Flood",
            "message": "High SYN rate detected",
            "severity": "CRITICAL"
        }
    ],

    "source_ip": "192.168.1.99",
    "destination_ip": "192.168.1.20",
    "destination_port": 80,
    "protocol": "tcp",

    "metrics": {
        "packets": 5000,
        "bytes": 5000000,
        "packet_rate": 999.97,
        "byte_rate": 999965.05,
        "syn_rate": 159.99,
        "unique_ports": 25
    }
}


# ---------------------------------------------------------
# Test 1: Store first alert
# ---------------------------------------------------------

print("\nTEST 1: Store first threat")
print("-" * 70)

alert = threat_service.record_threat(test_alert)

if alert:
    print("SUCCESS: Threat stored")
    print("Alert ID:", alert["id"])
    print("Severity:", alert["severity"])
    print("Risk Score:", alert["risk_score"])
else:
    print("FAILED: Threat was not stored")


# ---------------------------------------------------------
# Test 2: Duplicate alert
# ---------------------------------------------------------

print("\nTEST 2: Duplicate alert")
print("-" * 70)

duplicate = threat_service.record_threat(test_alert)

if duplicate is None:
    print("SUCCESS: Duplicate alert rejected")
else:
    print("FAILED: Duplicate alert was stored")


# ---------------------------------------------------------
# Test 3: Alert count
# ---------------------------------------------------------

print("\nTEST 3: Alert count")
print("-" * 70)

count = threat_service.get_alert_count()

print("Stored alerts:", count)

if count == 1:
    print("SUCCESS: Deduplication working correctly")
else:
    print("FAILED: Expected 1 alert")


# ---------------------------------------------------------
# Test 4: Retrieve alerts
# ---------------------------------------------------------

print("\nTEST 4: Retrieve threat history")
print("-" * 70)

alerts = threat_service.get_alerts()

print("Retrieved alerts:", len(alerts))

if alerts:
    latest = alerts[0]

    print("Latest alert:")
    print("  Time:", latest["time"])
    print("  Source:", latest["source_ip"])
    print("  Destination:", latest["destination_ip"])
    print("  Severity:", latest["severity"])
    print("  Risk Score:", latest["risk_score"])
    print("  ML Prediction:", latest["ml_prediction"])
    print("  Rule Alerts:", len(latest["rule_alerts"]))


# ---------------------------------------------------------
# Test 5: Normal traffic should not be stored
# ---------------------------------------------------------

print("\nTEST 5: Normal traffic filtering")
print("-" * 70)

normal_result = {
    "status": "safe",
    "severity": "LOW",
    "risk_score": 10,
    "ml_prediction": "Normal",
    "ml_confidence": 90.0,
    "rule_alerts": [],
    "source_ip": "192.168.1.10",
    "destination_ip": "192.168.1.20",
    "destination_port": 80,
    "protocol": "tcp"
}

normal_alert = threat_service.record_threat(normal_result)

if normal_alert is None:
    print("SUCCESS: Normal traffic was not stored")
else:
    print("FAILED: Normal traffic was incorrectly stored")


# ---------------------------------------------------------
# Final
# ---------------------------------------------------------

print("\n" + "=" * 70)
print("THREAT SERVICE TEST COMPLETE")
print("=" * 70)