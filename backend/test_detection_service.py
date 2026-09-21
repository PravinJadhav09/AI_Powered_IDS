from services.detection_service import analyze_flow

import time


print("=" * 70)
print("AI-IDS HYBRID DETECTION ENGINE TEST")
print("=" * 70)


# ============================================================
# NORMAL TRAFFIC
# ============================================================

normal_flow = {

    "src_ip": "192.168.1.10",

    "dst_ip": "192.168.1.20",

    "src_port": 50000,

    "dst_port": 80,

    "protocol": "tcp",

    "start_time": time.time() - 10,

    "last_seen": time.time(),

    "packet_count": 20,

    "byte_count": 2000,

    "src_bytes": 1200,

    "dst_bytes": 800,

    "syn_count": 1,

    "ack_count": 18,

    "rst_count": 0,

    "fin_count": 1,

    "unique_dst_ports": 1

}


print("\nNORMAL TRAFFIC TEST")
print("-" * 70)

result = analyze_flow(
    normal_flow
)

print(result)


# ============================================================
# SUSPICIOUS TRAFFIC
# ============================================================

suspicious_flow = {

    "src_ip": "192.168.1.99",

    "dst_ip": "192.168.1.20",

    "src_port": 45000,

    "dst_port": 80,

    "protocol": "tcp",

    "start_time": time.time() - 5,

    "last_seen": time.time(),

    "packet_count": 5000,

    "byte_count": 5000000,

    "src_bytes": 4500000,

    "dst_bytes": 500000,

    "syn_count": 800,

    "ack_count": 50,

    "rst_count": 20,

    "fin_count": 0,

    "unique_dst_ports": 25

}


print("\n\nSUSPICIOUS TRAFFIC TEST")
print("-" * 70)

result = analyze_flow(
    suspicious_flow
)

print(result)


print("\n" + "=" * 70)
print("HYBRID DETECTION TEST COMPLETE")
print("=" * 70)