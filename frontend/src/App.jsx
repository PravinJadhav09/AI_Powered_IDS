
import React, { useCallback, useEffect, useMemo, useState } from "react";
import "./App.css";

const REFRESH_INTERVAL = 5000;

function formatNumber(value) {
  if (value === null || value === undefined || value === "") {
    return "0";
  }

  const number = Number(value);

  if (!Number.isNaN(number)) {
    return number.toLocaleString();
  }

  return String(value);
}

function formatPercentage(value) {
  if (value === null || value === undefined || value === "") {
    return "0%";
  }

  const number = Number(value);

  if (Number.isNaN(number)) {
    return `${value}%`;
  }

  return `${number.toFixed(1)}%`;
}

function formatTime(value) {
  if (!value) {
    return "--";
  }

  try {
    const date = new Date(value);

    if (Number.isNaN(date.getTime())) {
      return String(value);
    }

    return date.toLocaleTimeString();
  } catch {
    return String(value);
  }
}

function formatTraffic(value) {
  if (value === null || value === undefined || value === "") {
    return "0 B/s";
  }

  const number = Number(value);

  if (Number.isNaN(number)) {
    return String(value);
  }

  if (number >= 1024 * 1024) {
    return `${(number / (1024 * 1024)).toFixed(2)} MB/s`;
  }

  if (number >= 1024) {
    return `${(number / 1024).toFixed(2)} KB/s`;
  }

  return `${number.toFixed(1)} B/s`;
}

function getSeverityClass(severity = "") {
  return String(severity).toLowerCase();
}

function getStatusClass(status = "") {
  return String(status).toLowerCase();
}

function getArrayFromResponse(data, possibleKeys = []) {
  if (Array.isArray(data)) {
    return data;
  }

  if (!data || typeof data !== "object") {
    return [];
  }

  for (const key of possibleKeys) {
    if (Array.isArray(data[key])) {
      return data[key];
    }
  }

  return [];
}

function MetricCard({
  icon,
  label,
  value,
  description,
  className = "",
}) {
  return (
    <div className={`metric-card ${className}`}>
      <div className="metric-icon">{icon}</div>

      <div className="metric-content">
        <p className="metric-label">{label}</p>
        <h2 className="metric-value">{value}</h2>
        <p className="metric-description">{description}</p>
      </div>
    </div>
  );
}

function App() {
  const [metrics, setMetrics] = useState({});
  const [flows, setFlows] = useState([]);
  const [threats, setThreats] = useState([]);
  const [loading, setLoading] = useState(true);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [error, setError] = useState("");

  const fetchDashboardData = useCallback(async () => {
    try {
      const responses = await Promise.all([
        fetch("/api/metrics"),
        fetch("/api/flows"),
        fetch("/api/threats"),
      ]);

      const [
        metricsResponse,
        flowsResponse,
        threatsResponse,
      ] = responses;

      if (!metricsResponse.ok) {
        throw new Error(
          `Metrics API error: ${metricsResponse.status}`
        );
      }

      const metricsData = await metricsResponse.json();

      let flowData = [];
      let threatData = [];

      if (flowsResponse.ok) {
        const flowsJson = await flowsResponse.json();

        flowData = getArrayFromResponse(flowsJson, [
          "flows",
          "data",
          "results",
        ]);
      }

      if (threatsResponse.ok) {
        const threatsJson = await threatsResponse.json();

        threatData = getArrayFromResponse(threatsJson, [
          "threats",
          "detections",
          "data",
          "results",
        ]);
      }

      setMetrics(metricsData || {});
      setFlows(flowData);
      setThreats(threatData);
      setLastUpdated(new Date());
      setError("");
    } catch (err) {
      console.error("Dashboard fetch error:", err);

      setError(
        "Unable to connect to the backend API. Make sure Flask is running on port 5000."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchDashboardData();

    const interval = setInterval(
      fetchDashboardData,
      REFRESH_INTERVAL
    );

    return () => clearInterval(interval);
  }, [fetchDashboardData]);

  /*
   * BACKEND METRICS MAPPING
   *
   * Example backend response:
   *
   * {
   *   "metrics": {
   *     "cpu": 7.6,
   *     "memory": 65.8,
   *     "network": 0.0
   *   },
   *   "monitoring": {
   *     "active_threats": 0,
   *     "running": true,
   *     "tracked_flows": 106
   *   },
   *   "network": {
   *     "active_flows": 36,
   *     "active_threats": 0,
   *     "tracked_flows": 106
   *   },
   *   "status": "online"
   * }
   */

  const backendMetrics = metrics.metrics || {};
  const monitoringData = metrics.monitoring || {};
  const networkData = metrics.network || {};

  const activeFlows =
    networkData.active_flows ??
    metrics.active_flows ??
    metrics.activeFlows ??
    flows.length ??
    0;

  const activeThreats =
    networkData.active_threats ??
    monitoringData.active_threats ??
    metrics.active_threats ??
    metrics.activeThreats ??
    threats.length ??
    0;

  const trackedFlows =
    networkData.tracked_flows ??
    monitoringData.tracked_flows ??
    metrics.tracked_flows ??
    metrics.trackedFlows ??
    0;

  const cpuUsage =
    backendMetrics.cpu ??
    metrics.cpu_usage ??
    metrics.cpu ??
    0;

  const memoryUsage =
    backendMetrics.memory ??
    metrics.memory_usage ??
    metrics.memory ??
    0;

  const networkRate =
    backendMetrics.network ??
    metrics.network_rate ??
    metrics.bytes_per_second ??
    0;

  const analyzedFlows =
    metrics.analyzed_flows ??
    metrics.analyzedFlows ??
    trackedFlows ??
    flows.length ??
    0;

  const ruleMatches =
    metrics.rule_matches ??
    metrics.ruleMatches ??
    0;

  const highRisk =
    metrics.high_risk ??
    metrics.highRisk ??
    flows.filter((flow) => {
      const severity = String(flow.severity || "").toUpperCase();

      return severity === "HIGH" || severity === "CRITICAL";
    }).length;

  const criticalCount = useMemo(() => {
    return flows.filter((flow) => {
      return (
        String(flow.severity || "").toUpperCase() ===
        "CRITICAL"
      );
    }).length;
  }, [flows]);

  const packetCount = useMemo(() => {
    const backendPacketCount =
      metrics.packets ??
      metrics.packet_count ??
      metrics.total_packets;

    if (
      backendPacketCount !== null &&
      backendPacketCount !== undefined
    ) {
      return backendPacketCount;
    }

    return flows.reduce((total, flow) => {
      return total + Number(flow.packet_count || 0);
    }, 0);
  }, [metrics, flows]);

  const engineStatus =
    metrics.status ||
    metrics.engine_status ||
    "online";

  const isMonitoringRunning =
    monitoringData.running === true ||
    metrics.running === true ||
    engineStatus.toLowerCase() === "online";

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand-section">
          <div className="brand-icon">◈</div>

          <div>
            <h1>AI-Powered IDS</h1>
            <p>Real-Time Network Security Monitoring</p>
          </div>
        </div>

        <div className="connection-status">
          <span
            className={`status-dot ${
              isMonitoringRunning ? "online" : "offline"
            }`}
          ></span>

          <span>
            Detection Engine{" "}
            {isMonitoringRunning ? "Online" : "Offline"}
          </span>
        </div>
      </header>

      <main className="dashboard-container">
        <section className="page-heading">
          <div>
            <p className="eyebrow">
              SECURITY OPERATIONS CENTER
            </p>

            <h2>Network Operations Center</h2>

            <p className="section-description">
              Monitor network traffic, machine learning
              predictions, and suspicious activity in real time.
            </p>
          </div>

          <div className="update-box">
            <span>Last update</span>

            <strong>
              {lastUpdated
                ? lastUpdated.toLocaleTimeString()
                : "--"}
            </strong>
          </div>
        </section>

        {error && (
          <div className="error-banner">
            <strong>Connection warning:</strong> {error}
          </div>
        )}

        <section className="metrics-grid">
          <MetricCard
            icon="↔"
            label="Active Flows"
            value={formatNumber(activeFlows)}
            description="Current network connections"
          />

          <MetricCard
            icon="⚠"
            label="Threats"
            value={formatNumber(activeThreats)}
            description="Currently detected"
            className={
              activeThreats > 0 ? "danger-card" : ""
            }
          />

          <MetricCard
            icon="▣"
            label="Packets"
            value={formatNumber(packetCount)}
            description="Tracked network packets"
          />

          <MetricCard
            icon="⇅"
            label="Traffic"
            value={formatTraffic(networkRate)}
            description="Observed network rate"
          />
        </section>

        <section className="section-card">
          <div className="section-title-row">
            <div>
              <p className="eyebrow">SYSTEM HEALTH</p>
              <h2>Host & Detection Engine</h2>
            </div>

            <span className="live-badge">
              <span className="status-dot online"></span>
              {isMonitoringRunning ? "LIVE" : "OFFLINE"}
            </span>
          </div>

          <div className="health-grid">
            <div className="health-item">
              <span>CPU Usage</span>

              <strong>
                {formatPercentage(cpuUsage)}
              </strong>

              <div className="progress-track">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min(
                      Number(cpuUsage) || 0,
                      100
                    )}%`,
                  }}
                ></div>
              </div>
            </div>

            <div className="health-item">
              <span>Memory Usage</span>

              <strong>
                {formatPercentage(memoryUsage)}
              </strong>

              <div className="progress-track">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min(
                      Number(memoryUsage) || 0,
                      100
                    )}%`,
                  }}
                ></div>
              </div>
            </div>

            <div className="health-item">
              <span>ML Detection Engine</span>

              <strong>Random Forest Classifier</strong>

              <small>
                AI-based network classification
              </small>
            </div>

            <div className="health-item">
              <span>Monitoring Status</span>

              <strong className="success-text">
                {monitoringData.running === false
                  ? "Inactive"
                  : "Active"}
              </strong>

              <small>
                Live packet monitoring enabled
              </small>
            </div>
          </div>
        </section>

        <section className="overview-grid">
          <div className="mini-stat">
            <span>Analyzed Flows</span>
            <strong>{formatNumber(analyzedFlows)}</strong>
          </div>

          <div className="mini-stat">
            <span>Rule Matches</span>
            <strong>{formatNumber(ruleMatches)}</strong>
          </div>

          <div className="mini-stat">
            <span>High Risk</span>
            <strong>{formatNumber(highRisk)}</strong>
          </div>

          <div className="mini-stat">
            <span>Critical</span>
            <strong>{formatNumber(criticalCount)}</strong>
          </div>
        </section>

        <section className="section-card">
          <div className="section-title-row">
            <div>
              <p className="eyebrow">NETWORK ANALYSIS</p>
              <h2>Active Network Flows</h2>
            </div>

            <span className="count-badge">
              {flows.length} flows
            </span>
          </div>

          <div className="table-container">
            <table className="flows-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Source</th>
                  <th>Destination</th>
                  <th>Protocol</th>
                  <th>ML Classification</th>
                  <th>Confidence</th>
                  <th>Rules</th>
                  <th>Risk</th>
                  <th>Severity</th>
                </tr>
              </thead>

              <tbody>
                {flows.length === 0 ? (
                  <tr>
                    <td
                      colSpan="9"
                      className="empty-state"
                    >
                      {loading
                        ? "Loading network flows..."
                        : "No network flows available"}
                    </td>
                  </tr>
                ) : (
                  flows.slice(0, 50).map((flow, index) => {
                    const severity =
                      flow.severity || "LOW";

                    const prediction =
                      flow.ml_prediction ||
                      flow.mlPrediction ||
                      flow.prediction ||
                      "Unknown";

                    const confidence =
                      flow.ml_confidence ??
                      flow.mlConfidence ??
                      flow.confidence ??
                      "--";

                    let confidenceText = "--";

                    if (
                      confidence !== null &&
                      confidence !== undefined &&
                      confidence !== "--"
                    ) {
                      const confidenceNumber =
                        Number(confidence);

                      if (!Number.isNaN(confidenceNumber)) {
                        const percentage =
                          confidenceNumber <= 1
                            ? confidenceNumber * 100
                            : confidenceNumber;

                        confidenceText =
                          `${percentage.toFixed(1)}%`;
                      } else {
                        confidenceText =
                          String(confidence).includes("%")
                            ? String(confidence)
                            : `${confidence}%`;
                      }
                    }

                    const rules = Array.isArray(
                      flow.rule_alerts
                    )
                      ? flow.rule_alerts.join(", ") || "None"
                      : flow.rule_alerts ||
                        flow.rules ||
                        "None";

                    const flowKey =
                      flow._flow_signature ||
                      `${flow.source || "source"}-${
                        flow.destination || "destination"
                      }-${flow.timestamp || index}`;

                    return (
                      <tr key={flowKey}>
                        <td>
                          {formatTime(
                            flow.timestamp ||
                              flow.last_seen ||
                              flow.updated_at
                          )}
                        </td>

                        <td>{flow.source || "--"}</td>

                        <td>
                          {flow.destination || "--"}
                        </td>

                        <td>
                          <span className="protocol-badge">
                            {flow.protocol || "--"}
                          </span>
                        </td>

                        <td>
                          <span
                            className={`classification ${getStatusClass(
                              prediction
                            )}`}
                          >
                            {prediction}
                          </span>
                        </td>

                        <td>{confidenceText}</td>

                        <td>{rules}</td>

                        <td>
                          {flow.risk_score ??
                            flow.risk ??
                            0}
                        </td>

                        <td>
                          <span
                            className={`severity-badge ${getSeverityClass(
                              severity
                            )}`}
                          >
                            {severity}
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </section>

        <section className="section-card">
          <div className="section-title-row">
            <div>
              <p className="eyebrow">
                DETECTION PIPELINE
              </p>

              <h2>Hybrid Threat Detection</h2>
            </div>
          </div>

          <div className="pipeline-grid">
            <div className="pipeline-step">
              <span>01</span>
              <h3>Packet Capture</h3>
              <p>Live network traffic</p>
            </div>

            <div className="pipeline-step">
              <span>02</span>
              <h3>Feature Extraction</h3>
              <p>41 network features</p>
            </div>

            <div className="pipeline-step">
              <span>03</span>
              <h3>ML Classification</h3>
              <p>Random Forest model</p>
            </div>

            <div className="pipeline-step">
              <span>04</span>
              <h3>Rule Engine</h3>
              <p>Behavioral detection</p>
            </div>

            <div className="pipeline-step">
              <span>05</span>
              <h3>Risk Assessment</h3>
              <p>Severity scoring</p>
            </div>
          </div>
        </section>

        <footer className="footer">
          <strong>
            AI-Powered Intrusion Detection System
          </strong>

          <span>
            Hybrid ML + Rule-Based Network Security
          </span>
        </footer>
      </main>
    </div>
  );
}

export default App;