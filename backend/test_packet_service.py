from services.packet_service import (
    start_background_sniffer,
    get_flows
)

import time


print("=" * 60)
print("AI-IDS PACKET SERVICE TEST")
print("=" * 60)

start_background_sniffer()

print("\nPacket capture started.")
print("Waiting for network traffic...\n")

for i in range(5):

    time.sleep(2)

    flows = get_flows()

    print(
        f"Check {i + 1}: "
        f"{len(flows)} active flow(s)"
    )

print("\nPacket service test completed.")
