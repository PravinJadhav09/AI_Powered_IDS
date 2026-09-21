import time


# ============================================================
# PROTOCOL MAPPING
# ============================================================

PROTOCOL_MAP = {
    "tcp": "tcp",
    "udp": "udp",
    "icmp": "icmp"
}


# ============================================================
# TCP FLAG MAPPING
# ============================================================

def get_tcp_flag(flow):
    """
    Approximate the dominant TCP connection state.
    """

    syn = flow.get("syn_count", 0)
    ack = flow.get("ack_count", 0)
    rst = flow.get("rst_count", 0)
    fin = flow.get("fin_count", 0)

    if rst > 0:
        return "REJ"

    if syn > 0 and ack == 0:
        return "S0"

    if syn > 0 and ack > 0:
        return "SF"

    if fin > 0:
        return "SF"

    if ack > 0:
        return "SF"

    return "OTH"


# ============================================================
# SERVICE IDENTIFICATION
# ============================================================

def identify_service(flow):
    """
    Estimate the application service from the destination port.
    """

    port = flow.get("dst_port", 0)

    common_services = {

        20: "ftp_data",
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "domain",
        80: "http",
        110: "pop_3",
        111: "sunrpc",
        119: "nntp",
        143: "imap4",
        443: "http",
        445: "private",
        3306: "mysql",
        3389: "remote_job",
        8080: "http"

    }

    return common_services.get(
        port,
        "other"
    )


# ============================================================
# CONNECTION FEATURES
# ============================================================

def build_connection_features(flow):
    """
    Build a feature dictionary based on
    the currently observed network flow.

    NOTE:
    NSL-KDD contains statistical features derived
    from network connections. Live packet capture
    cannot reproduce every historical dataset feature
    exactly. We therefore estimate applicable values
    from observed traffic.
    """

    current_time = time.time()

    start_time = flow.get(
        "start_time",
        current_time
    )

    duration = max(
        current_time - start_time,
        0.001
    )

    packet_count = flow.get(
        "packet_count",
        0
    )

    src_bytes = flow.get(
        "src_bytes",
        0
    )

    dst_bytes = flow.get(
        "dst_bytes",
        0
    )

    total_bytes = (
        src_bytes +
        dst_bytes
    )

    syn_count = flow.get(
        "syn_count",
        0
    )

    ack_count = flow.get(
        "ack_count",
        0
    )

    rst_count = flow.get(
        "rst_count",
        0
    )

    # --------------------------------------------------------
    # Basic rates
    # --------------------------------------------------------

    packet_rate = (
        packet_count / duration
    )

    byte_rate = (
        total_bytes / duration
    )

    syn_rate = (
        syn_count / duration
    )

    # --------------------------------------------------------
    # TCP error approximations
    # --------------------------------------------------------

    if packet_count > 0:

        serror_rate = (
            syn_count / packet_count
        )

        rerror_rate = (
            rst_count / packet_count
        )

    else:

        serror_rate = 0.0
        rerror_rate = 0.0

    # --------------------------------------------------------
    # Protocol
    # --------------------------------------------------------

    protocol = flow.get(
        "protocol",
        "other"
    )

    protocol = PROTOCOL_MAP.get(
        protocol,
        "other"
    )

    # --------------------------------------------------------
    # TCP flag
    # --------------------------------------------------------

    flag = get_tcp_flag(flow)

    # --------------------------------------------------------
    # Service
    # --------------------------------------------------------

    service = identify_service(flow)

    # ========================================================
    # NSL-KDD FEATURE VECTOR
    # ========================================================

    features = {

        "duration": duration,

        "protocol_type": protocol,

        "service": service,

        "flag": flag,

        "src_bytes": src_bytes,

        "dst_bytes": dst_bytes,

        "land": int(
            flow.get("src_ip")
            == flow.get("dst_ip")
        ),

        "wrong_fragment": 0,

        "urgent": 0,

        "hot": 0,

        "num_failed_logins": 0,

        "logged_in": 0,

        "num_compromised": 0,

        "root_shell": 0,

        "su_attempted": 0,

        "num_root": 0,

        "num_file_creations": 0,

        "num_shells": 0,

        "num_access_files": 0,

        "num_outbound_cmds": 0,

        "is_host_login": 0,

        "is_guest_login": 0,

        "count": packet_count,

        "srv_count": packet_count,

        "serror_rate": serror_rate,

        "srv_serror_rate": serror_rate,

        "rerror_rate": rerror_rate,

        "srv_rerror_rate": rerror_rate,

        "same_srv_rate": 1.0,

        "diff_srv_rate": 0.0,

        "srv_diff_host_rate": 0.0,

        "dst_host_count": packet_count,

        "dst_host_srv_count": packet_count,

        "dst_host_same_srv_rate": 1.0,

        "dst_host_diff_srv_rate": 0.0,

        "dst_host_same_src_port_rate": 1.0,

        "dst_host_srv_diff_host_rate": 0.0,

        "dst_host_serror_rate": serror_rate,

        "dst_host_srv_serror_rate": serror_rate,

        "dst_host_rerror_rate": rerror_rate,

        "dst_host_srv_rerror_rate": rerror_rate

    }

    # Additional real-time metrics
    # These are useful for the hybrid rule engine.

    features["_packet_rate"] = round(
        packet_rate,
        2
    )

    features["_byte_rate"] = round(
        byte_rate,
        2
    )

    features["_syn_rate"] = round(
        syn_rate,
        2
    )

    features["_ack_count"] = ack_count

    features["_rst_count"] = rst_count

    features["_unique_dst_ports"] = flow.get(
        "unique_dst_ports",
        0
    )

    return features