from flask import Flask, jsonify
from flask_cors import CORS
import psutil
import numpy as np
import joblib
import time
import os
import threading
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from scapy.all import sniff, IP, TCP

app = Flask(__name__)
CORS(app)

MODEL_FILE = "ids_model.pkl"
SCALER_FILE = "scaler.pkl"

# -----------------------
# Load / create model
# -----------------------

if os.path.exists(MODEL_FILE) and os.path.exists(SCALER_FILE):
    model = joblib.load(MODEL_FILE)
    scaler = joblib.load(SCALER_FILE)
else:
    model = IsolationForest(contamination=0.02, random_state=42)
    scaler = StandardScaler()

training_data = []
MAX_TRAINING = 100

# -----------------------
# Network monitoring
# -----------------------

ip_ports = {}
network_alerts = []
blocked_ips = set()

# -----------------------
# Threat logging
# -----------------------

def log_threat(alert):
    with open("threat_log.txt", "a") as f:
        f.write(str(alert) + "\n")

# -----------------------
# Auto block IP (logical)
# -----------------------

def block_ip(ip):
    blocked_ips.add(ip)
    print("Blocked attacker IP:", ip)

# -----------------------
# Packet analysis
# -----------------------

def packet_callback(packet):
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src

    if src_ip in blocked_ips:
        return

    if packet.haslayer(TCP):
        port = packet[TCP].dport

        if src_ip not in ip_ports:
            ip_ports[src_ip] = set()

        ip_ports[src_ip].add(port)

        # Port scan detection per IP
        if len(ip_ports[src_ip]) > 20:
            alert = {
                "type": "Port Scan",
                "ip": src_ip,
                "message": "Multiple ports targeted"
            }

            if alert not in network_alerts:
                network_alerts.append(alert)
                log_threat(alert)
                block_ip(src_ip)

        # Prevent memory growth
        if len(ip_ports[src_ip]) > 50:
            ip_ports[src_ip].clear()

# -----------------------
# Start packet sniffer
# -----------------------

def start_sniffer():
    sniff(prn=packet_callback, store=False)

sniffer_thread = threading.Thread(target=start_sniffer)
sniffer_thread.daemon = True
sniffer_thread.start()

# -----------------------
# System metrics
# -----------------------

def get_system_metrics():
    cpu = psutil.cpu_percent(interval=1)
    memory = psutil.virtual_memory().percent

    net1 = psutil.net_io_counters().bytes_sent + psutil.net_io_counters().bytes_recv
    time.sleep(1)
    net2 = psutil.net_io_counters().bytes_sent + psutil.net_io_counters().bytes_recv

    network = (net2 - net1) / 1024  # KB/s

    if network < 1:
        network = 1

    return cpu, memory, network

# -----------------------
# Retrain model
# -----------------------

def retrain_model():
    global model, scaler

    if len(training_data) >= MAX_TRAINING:
        X = np.array(training_data)

        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X)

        model = IsolationForest(contamination=0.02, random_state=42)
        model.fit(X_scaled)

        joblib.dump(model, MODEL_FILE)
        joblib.dump(scaler, SCALER_FILE)

# -----------------------
# ML detection
# -----------------------

def detect_intrusion(cpu, memory, network):

    # 🔵 TRAINING PHASE WITH PROGRESS
    if len(training_data) < MAX_TRAINING:
        training_data.append([cpu, memory, network])

        progress = int((len(training_data) / MAX_TRAINING) * 100)

        # Dynamic messages for UI toast
        if progress < 30:
            msg = "Initializing environment..."
        elif progress < 60:
            msg = "Building baseline behavior..."
        elif progress < 90:
            msg = "Training AI model..."
        else:
            msg = "Finalizing detection engine..."

        return {
            "status": "training",
            "message": msg,
            "progress": progress,
            "suggested_actions": []
        }

    # 🔴 Rule-based critical detection
    if cpu > 95 or memory > 95:
        return {
            "status": "critical",
            "message": "High resource usage detected",
            "suggested_actions": ["check_running_processes"]
        }

    # 🧠 ML Prediction
    try:
        features = scaler.transform([[cpu, memory, network]])
        prediction = model.predict(features)[0]
    except:
        prediction = 1

    if prediction == -1:
        return {
            "status": "warning",
            "message": "Slight anomaly detected",
            "suggested_actions": ["monitor_system"]
        }

    else:
        training_data.append([cpu, memory, network])
        retrain_model()

        return {
            "status": "safe",
            "message": "System operating normally",
            "suggested_actions": []
        }

# -----------------------
# API
# -----------------------

@app.route("/api/metrics")
def metrics():
    cpu, memory, network = get_system_metrics()

    result = detect_intrusion(cpu, memory, network)

    result["metrics"] = {
        "cpu": cpu,
        "memory": memory,
        "network": round(network, 2)
    }

    result["suspicious_processes"] = []

    return jsonify(result)

@app.route("/api/network_alerts")
def alerts():
    return jsonify({
        "alerts": network_alerts
    })

# -----------------------
# Run backend
# -----------------------

if __name__ == "__main__":
    print("🚀 AI IDS with Training Progress Started")
    app.run(host="0.0.0.0", port=5000, debug=True)