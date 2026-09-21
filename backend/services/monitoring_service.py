"""
AI-IDS Live Monitoring Service

Continuously analyzes network flows captured by the packet service
and stores meaningful threats through the threat service.
"""

import threading
import time

from services.packet_service import get_flows
from services.detection_service import analyze_flow


# ============================================================
# CONFIGURATION
# ============================================================

MONITOR_INTERVAL = 2

MAX_ANALYZED_FLOWS = 5000


# ============================================================
# STATE
# ============================================================

running = False

monitor_thread = None

latest_results = {}

state_lock = threading.RLock()


# ============================================================
# FLOW SIGNATURE
# ============================================================

def create_flow_signature(flow):
    """
    Create a signature representing the current state of a flow.

    When packet/byte counts change, the signature changes and
    the flow will be analyzed again.
    """

    return (
        flow.get("src_ip"),
        flow.get("dst_ip"),
        flow.get("src_port"),
        flow.get("dst_port"),
        flow.get("protocol"),
        flow.get("packet_count"),
        flow.get("byte_count"),
        flow.get("syn_count"),
        flow.get("rst_count"),
        flow.get("unique_dst_ports"),
    )


# ============================================================
# FLOW ANALYSIS
# ============================================================

def analyze_active_flows():
    """
    Analyze all currently active network flows.
    """

    flows = get_flows()

    analyzed_count = 0

    for flow in flows:

        flow_key = (
            flow.get("src_ip"),
            flow.get("dst_ip"),
            flow.get("src_port"),
            flow.get("dst_port"),
            flow.get("protocol"),
        )

        signature = create_flow_signature(flow)

        # ----------------------------------------------------
        # Check whether this flow has already been analyzed
        # ----------------------------------------------------

        with state_lock:

            previous = latest_results.get(flow_key)

        if previous:

            if previous.get("_flow_signature") == signature:
                continue

        # ----------------------------------------------------
        # Analyze flow
        # ----------------------------------------------------

        try:

            result = analyze_flow(flow)

            if result is None:

                print(
                    f"Warning: Detection returned no result "
                    f"for flow {flow_key}"
                )

                continue

            result["_flow_signature"] = signature

            # ------------------------------------------------
            # Store latest result
            # ------------------------------------------------

            with state_lock:

                latest_results[flow_key] = result

            analyzed_count += 1

        except Exception as error:

            print(
                f"Flow analysis error: {error}"
            )

    # --------------------------------------------------------
    # Prevent unlimited memory growth
    # --------------------------------------------------------

    with state_lock:

        if len(latest_results) > MAX_ANALYZED_FLOWS:

            excess = (
                len(latest_results)
                - MAX_ANALYZED_FLOWS
            )

            keys_to_remove = list(
                latest_results.keys()
            )[:excess]

            for key in keys_to_remove:

                del latest_results[key]

    return analyzed_count


# ============================================================
# BACKGROUND MONITOR
# ============================================================

def monitoring_loop():

    global running

    print(
        "🔍 AI-IDS live monitoring started"
    )

    while running:

        try:

            analyzed = analyze_active_flows()

            if analyzed > 0:

                print(
                    f"📊 Analyzed {analyzed} flow(s)"
                )

        except Exception as error:

            print(
                f"Monitoring error: {error}"
            )

        time.sleep(
            MONITOR_INTERVAL
        )

    print(
        "🛑 AI-IDS live monitoring stopped"
    )


# ============================================================
# START MONITORING
# ============================================================

def start_monitoring():

    global running
    global monitor_thread

    if running:

        return

    running = True

    monitor_thread = threading.Thread(
        target=monitoring_loop,
        daemon=True
    )

    monitor_thread.start()


# ============================================================
# STOP MONITORING
# ============================================================

def stop_monitoring():

    global running

    running = False


# ============================================================
# GET LATEST RESULTS
# ============================================================

def get_latest_results():

    with state_lock:

        results = list(
            latest_results.values()
        )

    results.sort(
        key=lambda item: item.get(
            "timestamp",
            0
        ),
        reverse=True
    )

    return results


# ============================================================
# GET ACTIVE THREATS
# ============================================================

def get_active_threats():

    results = get_latest_results()

    threats = []

    for result in results:

        if result.get("severity") in [
            "MEDIUM",
            "HIGH",
            "CRITICAL"
        ]:

            threats.append(result)

    return threats


# ============================================================
# SERVICE STATUS
# ============================================================

def get_monitoring_status():

    with state_lock:

        return {
            "running": running,
            "tracked_flows": len(
                latest_results
            ),
            "active_threats": len(
                get_active_threats()
            )
        }