import threading
import time
from collections import defaultdict

from scapy.all import sniff, IP, TCP, UDP, ICMP


# ============================================================
# CONFIGURATION
# ============================================================

FLOW_TIMEOUT = 60

MAX_TRACKED_FLOWS = 5000


# ============================================================
# FLOW STORAGE
# ============================================================

flows = {}

lock = threading.Lock()


# ============================================================
# CREATE FLOW KEY
# ============================================================

def get_flow_key(packet):
    """
    Create a bidirectional flow identifier.
    """

    if not packet.haslayer(IP):
        return None

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    src_port = 0
    dst_port = 0
    protocol = "other"

    if packet.haslayer(TCP):

        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        protocol = "tcp"

    elif packet.haslayer(UDP):

        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        protocol = "udp"

    elif packet.haslayer(ICMP):

        protocol = "icmp"

    endpoint_a = (
        src_ip,
        src_port
    )

    endpoint_b = (
        dst_ip,
        dst_port
    )

    # Bidirectional normalization
    if endpoint_a <= endpoint_b:

        return (
            endpoint_a,
            endpoint_b,
            protocol
        )

    return (
        endpoint_b,
        endpoint_a,
        protocol
    )


# ============================================================
# UPDATE FLOW
# ============================================================

def update_flow(packet):

    if not packet.haslayer(IP):
        return

    key = get_flow_key(packet)

    if key is None:
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst

    packet_length = len(packet)

    timestamp = time.time()

    with lock:

        if key not in flows:

            flows[key] = {

                "src_ip": src_ip,
                "dst_ip": dst_ip,

                "src_port": 0,
                "dst_port": 0,

                "protocol": "other",

                "start_time": timestamp,
                "last_seen": timestamp,

                "packet_count": 0,
                "byte_count": 0,

                "src_bytes": 0,
                "dst_bytes": 0,

                "syn_count": 0,
                "ack_count": 0,
                "rst_count": 0,
                "fin_count": 0,

                "tcp_packet_count": 0,

                "unique_dst_ports": set(),

                "src_packet_times": []

            }

        flow = flows[key]

        flow["last_seen"] = timestamp

        flow["packet_count"] += 1

        flow["byte_count"] += packet_length

        flow["src_packet_times"].append(timestamp)

        # Keep only recent packet timestamps
        cutoff = timestamp - 60

        flow["src_packet_times"] = [
            t
            for t in flow["src_packet_times"]
            if t >= cutoff
        ]

        if src_ip == flow["src_ip"]:

            flow["src_bytes"] += packet_length

        else:

            flow["dst_bytes"] += packet_length

        # TCP information
        if packet.haslayer(TCP):

            tcp = packet[TCP]

            flow["protocol"] = "tcp"

            flow["src_port"] = tcp.sport
            flow["dst_port"] = tcp.dport

            flow["tcp_packet_count"] += 1

            flow["unique_dst_ports"].add(
                tcp.dport
            )

            flags = int(tcp.flags)

            # SYN
            if flags & 0x02:
                flow["syn_count"] += 1

            # ACK
            if flags & 0x10:
                flow["ack_count"] += 1

            # RST
            if flags & 0x04:
                flow["rst_count"] += 1

            # FIN
            if flags & 0x01:
                flow["fin_count"] += 1

        elif packet.haslayer(UDP):

            udp = packet[UDP]

            flow["protocol"] = "udp"

            flow["src_port"] = udp.sport
            flow["dst_port"] = udp.dport

            flow["unique_dst_ports"].add(
                udp.dport
            )

        elif packet.haslayer(ICMP):

            flow["protocol"] = "icmp"


# ============================================================
# CLEAN OLD FLOWS
# ============================================================

def cleanup_flows():

    current_time = time.time()

    with lock:

        expired = [

            key

            for key, flow in flows.items()

            if current_time - flow["last_seen"]
            > FLOW_TIMEOUT

        ]

        for key in expired:

            del flows[key]

        # Emergency memory protection
        if len(flows) > MAX_TRACKED_FLOWS:

            oldest = sorted(
                flows.items(),
                key=lambda item:
                item[1]["last_seen"]
            )

            remove_count = (
                len(flows) - MAX_TRACKED_FLOWS
            )

            for key, _ in oldest[:remove_count]:

                del flows[key]


# ============================================================
# GET CURRENT FLOWS
# ============================================================

def get_flows():

    cleanup_flows()

    with lock:

        result = []

        for flow in flows.values():

            copied = flow.copy()

            copied["unique_dst_ports"] = len(
                flow["unique_dst_ports"]
            )

            result.append(copied)

        return result


# ============================================================
# PACKET CALLBACK
# ============================================================

def packet_callback(packet):

    try:

        update_flow(packet)

    except Exception as error:

        print(
            f"⚠️ Packet processing error: {error}"
        )


# ============================================================
# START SNIFFER
# ============================================================

def start_sniffer():

    print("📡 Starting real-time packet capture...")

    try:

        sniff(
            prn=packet_callback,
            store=False
        )

    except PermissionError:

        print(
            "❌ Permission denied. "
            "Run PowerShell as Administrator."
        )

    except Exception as error:

        print(
            f"❌ Packet sniffer error: {error}"
        )


# ============================================================
# START BACKGROUND SNIFFER
# ============================================================

def start_background_sniffer():

    thread = threading.Thread(
        target=start_sniffer,
        daemon=True
    )

    thread.start()

    return thread