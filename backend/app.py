from flask import Flask, jsonify, request
from flask_cors import CORS
import psutil
import time

from services.packet_service import (
    start_background_sniffer,
    get_flows
)

from services.monitoring_service import (
    start_monitoring,
    stop_monitoring,
    get_monitoring_status,
    get_latest_results,
    get_active_threats
)

from services.threat_service import (
    threat_service
)


# ============================================================
# APPLICATION
# ============================================================

app = Flask(__name__)

CORS(app)


# ============================================================
# CONFIGURATION
# ============================================================

HOST = "0.0.0.0"

PORT = 5000


# ============================================================
# SYSTEM METRICS
# ============================================================

last_network_bytes = None

last_network_time = None


def get_system_metrics():
    """
    Return current system resource metrics.
    """

    global last_network_bytes
    global last_network_time

    cpu = psutil.cpu_percent(interval=0.2)

    memory = psutil.virtual_memory().percent

    counters = psutil.net_io_counters()

    current_bytes = (
        counters.bytes_sent
        + counters.bytes_recv
    )

    current_time = time.time()

    network_kbps = 0.0

    if (
        last_network_bytes is not None
        and last_network_time is not None
    ):

        elapsed = (
            current_time
            - last_network_time
        )

        if elapsed > 0:

            network_kbps = (
                (current_bytes - last_network_bytes)
                / elapsed
                / 1024
            )

    last_network_bytes = current_bytes
    last_network_time = current_time

    return {
        "cpu": round(cpu, 2),
        "memory": round(memory, 2),
        "network": round(network_kbps, 2)
    }


# ============================================================
# HEALTH / STATUS
# ============================================================

@app.route("/api/status", methods=["GET"])
def api_status():
    """
    Return overall IDS service status.
    """

    monitoring = get_monitoring_status()

    return jsonify({
        "status": "online",

        "service": "AI-Powered Intrusion Detection System",

        "monitoring": monitoring,

        "timestamp": time.time()
    })


# ============================================================
# SYSTEM + IDS METRICS
# ============================================================

@app.route("/api/metrics", methods=["GET"])
def api_metrics():
    """
    Return system metrics and IDS monitoring information.
    """

    system = get_system_metrics()

    monitoring = get_monitoring_status()

    flows = get_flows()

    threats = get_active_threats()

    return jsonify({

        "status": "online",

        "metrics": system,

        "network": {
            "active_flows": len(flows),
            "tracked_flows": monitoring[
                "tracked_flows"
            ],
            "active_threats": len(threats)
        },

        "monitoring": monitoring,

        "timestamp": time.time()

    })


# ============================================================
# ACTIVE FLOWS
# ============================================================

@app.route("/api/flows", methods=["GET"])
def api_flows():

    flows = get_flows()

    # Get the latest analyzed results
    detection_results = get_latest_results()

    # Create lookup based on source, destination, and protocol
    detection_lookup = {}

    for result in detection_results:

        source = result.get("source", "")
        destination = result.get("destination", "")
        protocol = result.get("protocol", "")

        lookup_key = (
            source,
            destination,
            protocol
        )

        detection_lookup[lookup_key] = result

    enriched_flows = []

    for flow in flows:

        source = (
            f"{flow.get('src_ip')}:{flow.get('src_port')}"
        )

        destination = (
            f"{flow.get('dst_ip')}:{flow.get('dst_port')}"
        )

        protocol = flow.get("protocol", "")

        lookup_key = (
            source,
            destination,
            protocol
        )

        detection = detection_lookup.get(
            lookup_key,
            {}
        )

        enriched_flow = {
            **flow,

            # Detection information
            "ml_prediction": detection.get(
                "ml_prediction",
                "Not Analyzed"
            ),

            "ml_confidence": detection.get(
                "ml_confidence",
                None
            ),

            "rule_alerts": detection.get(
                "rule_alerts",
                []
            ),

            "risk_score": detection.get(
                "risk_score",
                0
            ),

            "severity": detection.get(
                "severity",
                "LOW"
            ),

            "status": detection.get(
                "status",
                "safe"
            ),

            # Additional calculated metrics
            "packet_rate": detection.get(
                "packet_rate",
                0
            ),

            "byte_rate": detection.get(
                "byte_rate",
                0
            ),

            "syn_rate": detection.get(
                "syn_rate",
                0
            )
        }

        enriched_flows.append(
            enriched_flow
        )

    return jsonify({
        "count": len(enriched_flows),
        "flows": enriched_flows,
        "timestamp": time.time()
    })


# ============================================================
# LATEST DETECTION RESULTS
# ============================================================

@app.route("/api/detections", methods=["GET"])
def api_detections():
    """
    Return the latest analysis result for each tracked flow.
    """

    results = get_latest_results()

    return jsonify({

        "count": len(results),

        "detections": results,

        "timestamp": time.time()

    })


# ============================================================
# ACTIVE THREATS
# ============================================================

@app.route("/api/threats", methods=["GET"])
def api_threats():
    """
    Return currently detected medium/high/critical threats.
    """

    threats = get_active_threats()

    return jsonify({

        "count": len(threats),

        "threats": threats,

        "timestamp": time.time()

    })


# ============================================================
# THREAT HISTORY
# ============================================================

@app.route("/api/network_alerts", methods=["GET"])
def api_network_alerts():
    """
    Backward-compatible endpoint for the dashboard.

    Returns stored security alerts.
    """

    alerts = threat_service.get_alerts()

    return jsonify({

        "count": len(alerts),

        "alerts": alerts,

        "timestamp": time.time()

    })


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    """
    Return recent security alerts.
    """

    limit = request.args.get(
        "limit",
        default=100,
        type=int
    )

    limit = max(
        1,
        min(limit, 500)
    )

    alerts = threat_service.get_alerts(
        limit
    )

    return jsonify({

        "count": len(alerts),

        "alerts": alerts,

        "timestamp": time.time()

    })


# ============================================================
# START MONITORING
# ============================================================

@app.route("/api/monitoring/start", methods=["POST"])
def api_start_monitoring():

    start_monitoring()

    return jsonify({

        "status": "started",

        "monitoring": get_monitoring_status(),

        "timestamp": time.time()

    })


# ============================================================
# STOP MONITORING
# ============================================================

@app.route("/api/monitoring/stop", methods=["POST"])
def api_stop_monitoring():

    stop_monitoring()

    return jsonify({

        "status": "stopped",

        "monitoring": get_monitoring_status(),

        "timestamp": time.time()

    })


# ============================================================
# CLEAR ALERT HISTORY
# ============================================================

@app.route("/api/alerts/clear", methods=["POST"])
def api_clear_alerts():

    threat_service.clear_alerts()

    return jsonify({

        "status": "cleared",

        "timestamp": time.time()

    })


# ============================================================
# ERROR HANDLERS
# ============================================================

@app.errorhandler(404)
def not_found(error):

    return jsonify({

        "error": "Endpoint not found",

        "status": 404

    }), 404


@app.errorhandler(500)
def internal_error(error):

    return jsonify({

        "error": "Internal server error",

        "status": 500

    }), 500


# ============================================================
# START APPLICATION
# ============================================================

def initialize_ids():

    print("=" * 70)
    print("AI-IDS BACKEND INITIALIZATION")
    print("=" * 70)

    print("📡 Starting packet capture...")

    start_background_sniffer()

    print("🔍 Starting live monitoring...")

    start_monitoring()

    print("=" * 70)
    print("🚀 AI-IDS Backend Ready")
    print("=" * 70)

    print(
        f"🌐 API: http://127.0.0.1:{PORT}"
    )

    print(
        "📊 Monitoring: ACTIVE"
    )

    print("=" * 70)


if __name__ == "__main__":

    initialize_ids()

    app.run(
        host=HOST,
        port=PORT,
        debug=False,
        use_reloader=False
    )