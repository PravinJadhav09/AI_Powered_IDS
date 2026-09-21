"""
Threat History and Alert Management Service
AI-Powered Intrusion Detection System
"""

from collections import deque
from datetime import datetime
from threading import Lock


# Maximum number of alerts retained in memory
MAX_ALERTS = 500

# Same alert will not be stored repeatedly within this period
DEDUPLICATION_SECONDS = 10


class ThreatService:
    """
    Stores, deduplicates and manages IDS security alerts.
    """

    def __init__(self):
        self.alerts = deque(maxlen=MAX_ALERTS)
        self.lock = Lock()

    def _create_alert_key(self, result):
        """
        Creates a unique signature for an alert.

        Alerts from the same source with the same rule type
        within a short period are treated as duplicates.
        """

        source_ip = result.get("source_ip", "unknown")
        destination_ip = result.get("destination_ip", "unknown")
        protocol = result.get("protocol", "unknown")

        rule_types = tuple(
            sorted(
                alert.get("type", "Unknown")
                for alert in result.get("rule_alerts", [])
            )
        )

        ml_prediction = result.get("ml_prediction", "Unknown")

        return (
            source_ip,
            destination_ip,
            protocol,
            rule_types,
            ml_prediction,
        )

    def _is_duplicate(self, result):
        """
        Checks whether this alert was already recorded recently.
        """

        current_time = datetime.now().timestamp()
        current_key = self._create_alert_key(result)

        for alert in self.alerts:
            if alert.get("alert_key") != current_key:
                continue

            previous_time = alert.get("timestamp", 0)

            if current_time - previous_time < DEDUPLICATION_SECONDS:
                return True

        return False

    def record_threat(self, result):
        """
        Record a threat if it is not a recent duplicate.

        Returns:
            dict if a new alert was stored
            None if the alert was a duplicate
        """

        with self.lock:

            # Only store meaningful threats
            if (
                result.get("severity") == "LOW"
                and not result.get("rule_alerts")
            ):
                return None

            if self._is_duplicate(result):
                return None

            alert = {
                "id": len(self.alerts) + 1,
                "timestamp": datetime.now().timestamp(),
                "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),

                "status": result.get("status"),
                "severity": result.get("severity"),
                "risk_score": result.get("risk_score"),

                "ml_prediction": result.get("ml_prediction"),
                "ml_confidence": result.get("ml_confidence"),

                "rule_alerts": result.get("rule_alerts", []),

                "source_ip": result.get("source_ip"),
                "destination_ip": result.get("destination_ip"),
                "destination_port": result.get("destination_port"),
                "protocol": result.get("protocol"),

                "metrics": result.get("metrics", {}),
            }

            alert["alert_key"] = self._create_alert_key(result)

            self.alerts.append(alert)

            return alert

    def get_alerts(self, limit=100):
        """
        Return the most recent alerts.
        """

        with self.lock:
            alerts = list(self.alerts)

        alerts.reverse()

        return alerts[:limit]

    def get_alert_count(self):
        """
        Return total number of stored alerts.
        """

        with self.lock:
            return len(self.alerts)

    def clear_alerts(self):
        """
        Clear all stored alerts.
        """

        with self.lock:
            self.alerts.clear()


# Shared service instance
threat_service = ThreatService()