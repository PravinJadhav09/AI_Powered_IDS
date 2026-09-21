import React, { useState, useEffect } from "react";
import "./App.css";
import { ToastContainer, toast } from "react-toastify";
import "react-toastify/dist/ReactToastify.css";

function App() {
  const [cpu, setCpu] = useState(0);
  const [memory, setMemory] = useState(0);
  const [network, setNetwork] = useState(0);
  const [status, setStatus] = useState("safe");
  const [suggestedActions, setSuggestedActions] = useState([]);
  const [suspiciousProcesses, setSuspiciousProcesses] = useState([]);
  const [networkAlerts, setNetworkAlerts] = useState([]);
  const [alertVisible, setAlertVisible] = useState(false);

  // 🔵 NEW STATES
  const [progress, setProgress] = useState(0);
  const [trainingMessage, setTrainingMessage] = useState("");

  const fetchMetrics = async () => {
    try {
      const response = await fetch("http://127.0.0.1:5000/api/metrics");
      if (!response.ok) throw new Error("Network response was not ok");
      const data = await response.json();

      // Metrics
      setCpu(data.metrics.cpu);
      setMemory(data.metrics.memory);
      setNetwork(data.metrics.network);
      setStatus(data.status);
      setSuggestedActions(data.suggested_actions);

      // ✅ FIXED (correct field)
      setSuspiciousProcesses(data.suspicious_processes || []);

      // Training handling
      if (data.status === "training") {
        setProgress(data.progress || 0);
        setTrainingMessage(data.message || "Training...");

        // Toast only at intervals (avoid spam)
        if ((data.progress || 0) % 25 === 0) {
          toast.info(data.message);
        }
      }

      // Network alerts
      if (data.metrics.recent_network_alerts) {
        setNetworkAlerts(data.metrics.recent_network_alerts);
      }

      // Critical alert popup
      const hasCritical =
        (data.suspicious_processes &&
          data.suspicious_processes.some(
            (p) => p.type === "unknown_malware"
          )) ||
        (data.metrics.recent_network_alerts &&
          data.metrics.recent_network_alerts.some(
            (a) =>
              a.type === "syn_flood" ||
              a.type === "port_scan" ||
              a.type === "volumetric"
          ));

      setAlertVisible(hasCritical && data.status === "critical");

    } catch (error) {
      console.error("Error fetching metrics:", error);
      setStatus("offline");
    }
  };

  const fetchNetworkAlerts = async () => {
    try {
      const res = await fetch("http://127.0.0.1:5000/api/network_alerts");
      if (res.ok) {
        const data = await res.json();
        setNetworkAlerts(data.alerts || []);
      }
    } catch (err) {
      console.error("Error fetching network alerts:", err);
    }
  };

  useEffect(() => {
    fetchMetrics();
    const interval = setInterval(() => {
      fetchMetrics();
      fetchNetworkAlerts();
    }, 3000);
    return () => clearInterval(interval);
  }, []);

  // -----------------------
  // Process Table
  // -----------------------

  const renderProcessTable = () => {
    if (!suspiciousProcesses || suspiciousProcesses.length === 0)
      return <p className="none">No suspicious processes detected</p>;

    return (
      <table>
        <thead>
          <tr>
            <th>PID</th>
            <th>Name</th>
            <th>Type</th>
            <th>Path</th>
          </tr>
        </thead>
        <tbody>
          {suspiciousProcesses.map((proc) => {
            const color =
              proc.type === "known_malware"
                ? "orange"
                : proc.type === "unknown_malware"
                ? "red"
                : "white";
            return (
              <tr key={proc.pid} style={{ color }}>
                <td>{proc.pid}</td>
                <td>{proc.name}</td>
                <td>{proc.type}</td>
                <td>{proc.exe}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    );
  };

  // -----------------------
  // Network Alerts Table
  // -----------------------

  const renderNetworkAlerts = () => {
    if (!networkAlerts || networkAlerts.length === 0)
      return <p className="none">No network intrusions detected</p>;

    return (
      <table>
        <thead>
          <tr>
            <th>Time (UTC)</th>
            <th>Type</th>
            <th>Source</th>
            <th>Message</th>
          </tr>
        </thead>
        <tbody>
          {networkAlerts.slice(0, 10).map((alert, index) => {
            const color =
              alert.type === "syn_flood"
                ? "red"
                : alert.type === "port_scan"
                ? "orange"
                : alert.type === "volumetric"
                ? "purple"
                : "white";
            return (
              <tr key={index} style={{ color }}>
                <td>{alert.time || "-"}</td>
                <td>{alert.type}</td>
                <td>{alert.src || "N/A"}</td>
                <td>{alert.message}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    );
  };

  return (
    <div className="App">
      <ToastContainer position="top-right" autoClose={2000} />

      <h1 className="title">AI-Powered Intrusion Detection System</h1>

      {/* Metrics */}
      <div className="metrics">
        <div className="metric-card">
          <p>CPU</p>
          <h3>{cpu}%</h3>
        </div>
        <div className="metric-card">
          <p>Memory</p>
          <h3>{memory}%</h3>
        </div>
        <div className="metric-card">
          <p>Network</p>
          <h3>{network} KB/s</h3>
        </div>
      </div>

      {/* Detection Result */}
      <div className="detection">
        <h2>Detection Result</h2>

        <p>
          Status:{" "}
          <strong className={`status-${status}`}>
            {status.toUpperCase()}
          </strong>
        </p>

        <p>
          Suggested Actions: {suggestedActions.join(", ") || "None"}
        </p>

        {/* 🔵 TRAINING UI */}
        {status === "training" && (
  <div className="training-container">
    <h3 className="training-title">Setting up environment...</h3>

    <p className="training-message">{trainingMessage}</p>

    <div className="progress-wrapper">
      <div
        className="progress-bar"
        style={{ width: `${progress}%` }}
      ></div>
    </div>

    <div className="progress-info">
      <span>{progress}%</span>
      <span>Installing AI Engine...</span>
    </div>
  </div>
)}

        <h3>Suspicious Processes</h3>
        {renderProcessTable()}

        <h3 style={{ marginTop: "30px" }}>Network Intrusions</h3>
        {renderNetworkAlerts()}
      </div>

      {/* 🚨 ALERT POPUP */}
      {alertVisible && (
        <div className="alert-popup">
          <strong>Critical Alert:</strong> Intrusion Detected! Check logs now
        </div>
      )}
    </div>
  );
}

export default App;