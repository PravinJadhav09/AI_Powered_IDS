
import React, { useCallback, useEffect, useMemo, useState } from "react";
import "./App.css";

const API_BASE = "http://127.0.0.1:5000";

const REFRESH_INTERVAL = 5000;

function safeNumber(value, fallback = 0) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function formatTime(value) {
  if (!value) {
    return "--";
  }

  try {
    let date;

    if (typeof value === "number") {
      date = new Date(
        value < 10000000000 ? value * 1000 : value
      );
    } else {
      date = new Date(value);
    }

    if (Number.isNaN(date.getTime())) {
      return String(value);
    }

    return date.toLocaleTimeString();
  } catch {
    return "--";
  }
}

function getStatusClass(value) {
  const status = String(value || "Unknown")
    .toLowerCase()
    .replace(/\s+/g, "-");

  if (
    status.includes("normal") ||
    status.includes("benign") ||
    status.includes("safe")
  ) {
    return "status-normal";
  }

  if (
    status.includes("dos") ||
    status.includes("ddos") ||
    status.includes("probe") ||
    status.includes("r2l") ||
    status.includes("u2r") ||
    status.includes("attack") ||
    status.includes("malicious")
  ) {
    return "status-danger";
  }

  return "status-unknown";
}

function getSeverityClass(value) {
  const severity = String(value || "LOW").toLowerCase();

  if (severity === "critical") {
    return "critical";
  }

  if (severity === "high") {
    return "high";
  }

  if (severity === "medium") {
    return "medium";
  }

  return "low";
}

function getArrayFromResponse(data, keys = []) {
  if (Array.isArray(data)) {
    return data;
  }

  if (!data || typeof data !== "object") {
    return [];
  }

  for (const key of keys) {
    if (Array.isArray(data[key])) {
      return data[key];
    }
  }

  return [];
}

function normalizeFlow(flow = {}) {
  const source =
    flow.source ||
    flow.src ||
    flow.src_ip ||
    flow.source_ip ||
    "--";

  const destination =
    flow.destination ||
    flow.dest ||
    flow.dst_ip ||
    flow.destination_ip ||
    "--";

  const sourcePort =
    flow.src_port ||
    flow.source_port ||
    "";

  const destinationPort =
    flow.dst_port ||
    flow.destination_port ||
    "";

  const sourceText =
    source !== "--" && sourcePort
      ? `${source}:${sourcePort}`
      : source;

  const destinationText =
    destination !== "--" && destinationPort
      ? `${destination}:${destinationPort}`
      : destination;

  const prediction =
    flow.ml_prediction ||
    flow.mlPrediction ||
    flow.prediction ||
    flow.classification ||
    flow.label ||
    "Not Analyzed";

  const confidence =
    flow.ml_confidence ??
    flow.mlConfidence ??
    flow.confidence ??
    "--";

  let confidenceText = "--";

  if (typeof confidence === "number") {
    confidenceText = `${(
      confidence <= 1
        ? confidence * 100
        : confidence
    ).toFixed(1)}%`;
  } else if (
    confidence !== "--" &&
    confidence !== null &&
    confidence !== undefined
  ) {
    const confidenceString = String(confidence);

    confidenceText = confidenceString.includes("%")
      ? confidenceString
      : `${confidenceString}%`;
  }

  const ruleAlerts = Array.isArray(flow.rule_alerts)
    ? flow.rule_alerts
    : [];

  const rules =
    ruleAlerts.length > 0
      ? ruleAlerts.join(", ")
      : flow.rule_alerts ||
        flow.rules ||
        "None";

  return {
    ...flow,

    sourceText,
    destinationText,

    protocol: String(
      flow.protocol || "--"
    ).toUpperCase(),

    prediction,
    confidenceText,
    rules,

    risk:
      flow.risk_score ??
      flow.risk ??
      0,

    severity: String(
      flow.severity || "LOW"
    ).toUpperCase(),

    timestamp:
      flow.timestamp ||
      flow.last_seen ||
      flow.updated_at ||
      flow.created_at,
  };
}

function App() {
  const [metrics, setMetrics] = useState({});
  const [flows, setFlows] = useState([]);
  const [threats, setThreats] = useState([]);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdate, setLastUpdate] = useState(null);

  const fetchData = useCallback(async () => {
    try {
      setError("");

      const [metricsResponse, flowsResponse, threatsResponse] =
        await Promise.all([
          fetch(`${API_BASE}/api/metrics`),
          fetch(`${API_BASE}/api/flows`),
          fetch(`${API_BASE}/api/threats`),
        ]);

      if (!metricsResponse.ok) {
        throw new Error(
          `Metrics API error: ${metricsResponse.status}`
        );
      }

      const metricsData = await metricsResponse.json();

      let flowsData = [];
      let threatsData = [];

      if (flowsResponse.ok) {
        flowsData = await flowsResponse.json();
      }

      if (threatsResponse.ok) {
        threatsData = await threatsResponse.json();
      }

      const normalizedFlows = getArrayFromResponse(
        flowsData,
        ["flows", "data", "results"]
      ).map(normalizeFlow);

      const normalizedThreats = getArrayFromResponse(
        threatsData,
        ["threats", "detections", "data", "results"]
      );

      setMetrics(metricsData || {});
      setFlows(normalizedFlows);
      setThreats(normalizedThreats);
      setLastUpdate(new Date());
    } catch (fetchError) {
      console.error("Dashboard fetch error:", fetchError);

      setError(
        "Unable to connect to the backend. Please check Flask."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();

    const interval = setInterval(
      fetchData,
      REFRESH_INTERVAL
    );

    return () => clearInterval(interval);
  }, [fetchData]);

  const metricsData = metrics?.metrics || {};
  const monitoringData = metrics?.monitoring || {};
  const networkData = metrics?.network || {};

  const cpuUsage = safeNumber(
    metricsData.cpu ??
      metrics.cpu ??
      metricsData.cpu_usage ??
      metrics.cpu_usage
  );

  const memoryUsage = safeNumber(
    metricsData.memory ??
      metrics.memory ??
      metricsData.memory_usage ??
      metrics.memory_usage
  );

  const networkUsage = safeNumber(
    metricsData.network ??
      metrics.network ??
      metricsData.network_usage ??
      metrics.network_usage
  );

  const activeFlows = safeNumber(
    networkData.active_flows ??
      monitoringData.active_flows ??
      metrics.active_flows ??
      flows.length
  );

  const trackedFlows = safeNumber(
    networkData.tracked_flows ??
      monitoringData.tracked_flows ??
      metrics.tracked_flows ??
      flows.length
  );

  const backendThreatCount = safeNumber(
    networkData.active_threats ??
      monitoringData.active_threats ??
      metrics.active_threats
  );

  const criticalThreatCount = useMemo(() => {
    const flowThreats = flows.filter((flow) => {
      const severity = String(
        flow.severity || ""
      ).toUpperCase();

      return (
        severity === "CRITICAL" ||
        severity === "HIGH"
      );
    });

    return Math.max(
      backendThreatCount,
      flowThreats.length,
      threats.length
    );
  }, [backendThreatCount, flows, threats]);

  const packetCount = useMemo(() => {
    return flows.reduce((total, flow) => {
      return (
        total +
        safeNumber(
          flow.packet_count ??
            flow.packets ??
            flow.packetCount
        )
      );
    }, 0);
  }, [flows]);

  const trafficCount = useMemo(() => {
    return flows.reduce((total, flow) => {
      return (
        total +
        safeNumber(
          flow.byte_count ??
            flow.bytes ??
            flow.byteCount
        )
      );
    }, 0);
  }, [flows]);

  const ruleMatchCount = useMemo(() => {
    return flows.reduce((total, flow) => {
      const rules = flow.rule_alerts;

      if (Array.isArray(rules)) {
        return total + rules.length;
      }

      if (
        rules &&
        typeof rules === "string" &&
        rules !== "None"
      ) {
        return total + 1;
      }

      return total;
    }, 0);
  }, [flows]);

  const highRiskCount = useMemo(() => {
    return flows.filter((flow) => {
      const risk = safeNumber(
        flow.risk_score ?? flow.risk
      );

      return (
        risk >= 70 ||
        ["HIGH", "CRITICAL"].includes(
          String(flow.severity).toUpperCase()
        )
      );
    }).length;
  }, [flows]);

  const displayedFlows = useMemo(() => {
    return flows.slice(0, 50);
  }, [flows]);

  const formattedTraffic = useMemo(() => {
    if (trafficCount >= 1024 * 1024) {
      return `${(
        trafficCount /
        (1024 * 1024)
      ).toFixed(2)} MB`;
    }

    if (trafficCount >= 1024) {
      return `${(
        trafficCount / 1024
      ).toFixed(2)} KB`;
    }

    return `${trafficCount} B`;
  }, [trafficCount]);

  const monitoringStatus =
    metrics.status === "online" ||
    monitoringData.running === true ||
    metrics.running === true
      ? "Active"
      : "Inactive";

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand-container">
          <div className="brand-icon">
            ◇
          </div>

          <div>
            <h1>AI-Powered IDS</h1>
            <p>Real-Time Network Security Monitoring</p>
          </div>
        </div>

        <div className="engine-status">
          <span className="status-dot"></span>
          Detection Engine online
        </div>
      </header>

      <main className="dashboard-container">
        <section className="hero-section">
          <div>
            <p className="eyebrow">
              SECURITY OPERATIONS CENTER
            </p>

            <h2>Network Operations Center</h2>

            <p className="hero-description">
              Monitor network traffic, machine learning
              predictions, and suspicious activity in real time.
            </p>
          </div>

          <div className="last-update">
            <span>Last update</span>

            <strong>
              {lastUpdate
                ? lastUpdate.toLocaleTimeString()
                : "--"}
            </strong>
          </div>
        </section>

        {error && (
          <div className="error-message">
            {error}
          </div>
        )}

        <section className="metrics-grid">
          <div className="metric-card">
            <div className="metric-icon">
              ↔
            </div>

            <div>
              <p>Active Flows</p>
              <h3>{activeFlows}</h3>
              <span>Current network connections</span>
            </div>
          </div>

          <div className="metric-card">
            <div className="metric-icon">
              ⚠
            </div>

            <div>
              <p>Threats</p>
              <h3>{criticalThreatCount}</h3>
              <span>Currently detected</span>
            </div>
          </div>

          <div className="metric-card">
            <div className="metric-icon">
              ▣
            </div>

            <div>
              <p>Packets</p>
              <h3>{packetCount}</h3>
              <span>Tracked network packets</span>
            </div>
          </div>

          <div className="metric-card">
            <div className="metric-icon">
              ⇅
            </div>

            <div>
              <p>Traffic</p>
              <h3>{formattedTraffic}</h3>
              <span>Observed network data</span>
            </div>
          </div>
        </section>

        <section className="section-card health-section">
          <div className="section-title-row">
            <div>
              <p className="eyebrow">
                SYSTEM HEALTH
              </p>

              <h2>Host & Detection Engine</h2>
            </div>

            <div className="live-status">
              <span className="status-dot"></span>
              LIVE
            </div>
          </div>

          <div className="health-grid">
            <div className="health-card">
              <p>CPU Usage</p>

              <h3>{cpuUsage.toFixed(1)}%</h3>

              <div className="progress-bar">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min(
                      cpuUsage,
                      100
                    )}%`,
                  }}
                ></div>
              </div>
            </div>

            <div className="health-card">
              <p>Memory Usage</p>

              <h3>{memoryUsage.toFixed(1)}%</h3>

              <div className="progress-bar">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min(
                      memoryUsage,
                      100
                    )}%`,
                  }}
                ></div>
              </div>
            </div>

            <div className="health-card">
              <p>ML Detection Engine</p>

              <h3>Random Forest Classifier</h3>

              <span>
                AI-based network classification
              </span>
            </div>

            <div className="health-card">
              <p>Monitoring Status</p>

              <h3 className="active-text">
                {monitoringStatus}
              </h3>

              <span>
                Live packet monitoring enabled
              </span>
            </div>
          </div>
        </section>

        <section className="summary-grid">
          <div className="summary-card">
            <span>Analyzed Flows</span>
            <strong>{trackedFlows}</strong>
          </div>

          <div className="summary-card">
            <span>Rule Matches</span>
            <strong>{ruleMatchCount}</strong>
          </div>

          <div className="summary-card">
            <span>High Risk</span>
            <strong>{highRiskCount}</strong>
          </div>

          <div className="summary-card">
            <span>Detection Mode</span>
            <strong>Hybrid</strong>
          </div>
        </section>

        <section className="section-card">
          <div className="section-title-row">
            <div>
              <p className="eyebrow">
                NETWORK ANALYSIS
              </p>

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
                {displayedFlows.length === 0 ? (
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
                  displayedFlows.map((flow, index) => {
                    return (
                      <tr
                        key={
                          flow._flow_signature ||
                          flow.id ||
                          index
                        }
                      >
                        <td>
                          {formatTime(
                            flow.timestamp
                          )}
                        </td>

                        <td>
                          {flow.sourceText}
                        </td>

                        <td>
                          {flow.destinationText}
                        </td>

                        <td>
                          <span className="protocol-badge">
                            {flow.protocol}
                          </span>
                        </td>

                        <td>
                          <span
                            className={`classification ${getStatusClass(
                              flow.prediction
                            )}`}
                          >
                            {flow.prediction}
                          </span>
                        </td>

                        <td>
                          {flow.confidenceText}
                        </td>

                        <td>
                          {flow.rules}
                        </td>

                        <td>
                          {flow.risk}
                        </td>

                        <td>
                          <span
                            className={`severity-badge ${getSeverityClass(
                              flow.severity
                            )}`}
                          >
                            {flow.severity}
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
            <div className="pipeline-card">
              <span>01</span>
              <h3>Packet Capture</h3>
              <p>Live network traffic</p>
            </div>

            <div className="pipeline-card">
              <span>02</span>
              <h3>Feature Extraction</h3>
              <p>41 network features</p>
            </div>

            <div className="pipeline-card">
              <span>03</span>
              <h3>ML Classification</h3>
              <p>Random Forest model</p>
            </div>

            <div className="pipeline-card">
              <span>04</span>
              <h3>Rule Engine</h3>
              <p>Behavioral detection</p>
            </div>

            <div className="pipeline-card">
              <span>05</span>
              <h3>Risk Assessment</h3>
              <p>Severity scoring</p>
            </div>
          </div>
        </section>
      </main>

      <footer className="footer">
        <strong>
          AI-Powered Intrusion Detection System
        </strong>

        <span>
          Hybrid ML + Rule-Based Network Security
        </span>
      </footer>
    </div>
  );
}

export default App;