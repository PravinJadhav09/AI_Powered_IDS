import time

from services.feature_service import (
    build_connection_features
)


print("=" * 60)
print("AI-IDS FEATURE SERVICE TEST")
print("=" * 60)


sample_flow = {

    "src_ip": "192.168.1.10",

    "dst_ip": "192.168.1.20",

    "src_port": 50000,

    "dst_port": 80,

    "protocol": "tcp",

    "start_time": time.time() - 10,

    "last_seen": 10,

    "packet_count": 50,

    "byte_count": 5000,

    "src_bytes": 3000,

    "dst_bytes": 2000,

    "syn_count": 2,

    "ack_count": 40,

    "rst_count": 1,

    "fin_count": 1,

    "unique_dst_ports": 1

}


features = build_connection_features(
    sample_flow
)


print("\nGenerated features:")
print("-" * 60)


for key, value in features.items():

    print(
        f"{key:<40} {value}"
    )


print("\nTotal features generated:")

nsl_kdd_features = [
    key
    for key in features
    if not key.startswith("_")
]

print(
    len(nsl_kdd_features)
)


print("\nFeature service test completed.")