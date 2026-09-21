"""
Test AI-IDS Live Monitoring Service
"""

import time

from services.packet_service import (
    start_background_sniffer,
    get_flows
)

from services.monitoring_service import (
    start_monitoring,
    stop_monitoring,
    get_monitoring_status,
    get_latest_results
)


print("=" * 70)
print("AI-IDS LIVE MONITORING SERVICE TEST")
print("=" * 70)


try:

    # ========================================================
    # TEST 1: Start packet capture
    # ========================================================

    print("\nTEST 1: Starting packet sniffer")
    print("-" * 70)

    start_background_sniffer()

    print("SUCCESS: Packet sniffer started")


    # ========================================================
    # TEST 2: Collect network flows
    # ========================================================

    print("\nTEST 2: Collecting network flows")
    print("-" * 70)

    print("Waiting for live network traffic...")

    time.sleep(10)

    flows = get_flows()

    print("Active flows:", len(flows))

    if flows:
        print("SUCCESS: Network flows detected")
    else:
        print("WARNING: No network flows detected")


    # ========================================================
    # TEST 3: Start monitoring
    # ========================================================

    print("\nTEST 3: Starting live monitoring")
    print("-" * 70)

    start_monitoring()

    print("SUCCESS: Monitoring service started")


    # ========================================================
    # TEST 4: Analyze live flows
    # ========================================================

    print("\nTEST 4: Analyzing live flows")
    print("-" * 70)

    print("Allowing monitoring engine to analyze flows...")

    time.sleep(8)

    status = get_monitoring_status()

    print("\nMonitoring status:")

    print("  Running:", status["running"])
    print("  Tracked flows:", status["tracked_flows"])
    print("  Active threats:", status["active_threats"])

    if status["tracked_flows"] > 0:
        print("SUCCESS: Live flow analysis is working")
    else:
        print("WARNING: No flows have been analyzed")


    # ========================================================
    # TEST 5: Latest detection results
    # ========================================================

    print("\nTEST 5: Latest detection results")
    print("-" * 70)

    results = get_latest_results()

    print("Detection results:", len(results))

    if results:

        print("\nLatest analyzed flows:")

        for result in results[:5]:

            print(
                f"  {result.get('source_ip')} -> "
                f"{result.get('destination_ip')} | "
                f"{result.get('protocol')} | "
                f"{result.get('severity')} | "
                f"Risk: {result.get('risk_score')} | "
                f"ML: {result.get('ml_prediction')} "
                f"({result.get('ml_confidence')}%)"
            )

    else:

        print("WARNING: No detection results available")


    # ========================================================
    # TEST 6: Active threats
    # ========================================================

    print("\nTEST 6: Checking active threats")
    print("-" * 70)

    print(
        "Active threats:",
        status["active_threats"]
    )

    if status["active_threats"] > 0:

        print(
            "WARNING: Threats detected during monitoring"
        )

    else:

        print(
            "SUCCESS: No active threats detected"
        )


finally:

    # ========================================================
    # TEST 7: Stop monitoring
    # ========================================================

    print("\nTEST 7: Stopping monitoring")
    print("-" * 70)

    stop_monitoring()

    time.sleep(1)

    final_status = get_monitoring_status()

    print(
        "Monitoring running:",
        final_status["running"]
    )

    if not final_status["running"]:

        print(
            "SUCCESS: Monitoring stopped correctly"
        )

    else:

        print(
            "WARNING: Monitoring may still be stopping"
        )


# ============================================================
# FINAL
# ============================================================

print("\n" + "=" * 70)
print("LIVE MONITORING SERVICE TEST COMPLETE")
print("=" * 70)