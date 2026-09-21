import React, { useEffect, useState } from "react";
import "./App.css";

const API_BASE = "http://127.0.0.1:5000";

function formatBytes(bytes = 0) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatRate(value = 0) {
  if (value < 1024) return `${value.toFixed(1)} B/s`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB/s`;
  return `${(value / (1024 * 1024)).toFixed(2)} MB/s`;
}

function formatTime(timestamp) {
  if (!timestamp) return "--";

  return new Date(timestamp * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

function SeverityBadge({ severity }) {
  const value = severity || "LOW";

  return (
    <span className={`severity severity-${value.toLowerCase()}`}>
      {value}
    </span>
  );
}

function StatusDot({ active }) {
  return (
    <span className={`status-dot ${active ? "active" : ""}`}>
      <span></span>
      {active ? "ACTIVE" : "OFFLINE"}
    </span>
  );
}

function App() {
  const [metrics, setMetrics] = useState(null);
  const [flows, setFlows] = useState([]);
  const [detections, setDetections] = useState([]);
  const [threats, setThreats] = useState([]);

  const [connected, setConnected] = useState(false);
  const [lastUpdate, setLastUpdate] = useState(null);
  const [error, setError] = useState("");

  const [activeTab, setActiveTab] = useState("detections");

  const fetchData = async () => {
    try {
      const [metricsRes, flowsRes, detectionsRes, threatsRes] =
        await Promise.all([
          fetch(`${API_BASE}/api/metrics`),
          fetch(`${API_BASE}/api/flows`),
          fetch(`${API_BASE}/api/detections`),
          fetch(`${API_BASE}/api/threats`),
        ]);

      if (
        !metricsRes.ok ||
        !flowsRes.ok ||
        !detectionsRes.ok ||
        !threatsRes.ok
      ) {
        throw new Error("Backend API request failed");
      }

      const metricsData = await metricsRes.json();
      const flowsData = await flowsRes.json();
      const detectionsData = await detectionsRes.json();
      const threatsData = await threatsRes.json();

      setMetrics(metricsData);
      setFlows(flowsData.flows || []);
      setDetections(detectionsData.detections || []);
      setThreats(threatsData.threats || []);

      setConnected(true);
      setError("");
      setLastUpdate(new Date());
    } catch (err) {
      console.error("Dashboard API error:", err);
      setConnected(false);
      setError("Unable to connect to AI-IDS backend");
    }
  };

  useEffect(() => {
    fetchData();

    const interval = setInterval(fetchData, 2000);

    return () => clearInterval(interval);
  }, []);

  const systemMetrics = metrics?.metrics || {};
  const monitoring = metrics?.monitoring || {};
  const network = metrics?.network || {};

  const activeThreats = monitoring.active_threats ?? 0;
  const activeFlows = network.active_flows ?? monitoring.tracked_flows ?? 0;

  const totalPackets = flows.reduce(
    (total, flow) => total + (flow.packet_count || 0),
    0
  );

  const totalBytes = flows.reduce(
    (total, flow) => total + (flow.byte_count || 0),
    0
  );

  const criticalCount = detections.filter(
    (item) => item.severity === "CRITICAL"
  ).length;

  const highCount = detections.filter(
    (item) => item.severity === "HIGH"
  ).length;

  const suspiciousCount = detections.filter(
    (item) =>
      item.rule_alerts?.length > 0 ||
      item.severity === "HIGH" ||
      item.severity === "CRITICAL"
  ).length;

  const displayedDetections = detections.slice(0, 12);
  const displayedFlows = flows.slice(0, 12);

  return (
    <div className="app">
      {/* HEADER */}
      <header className="topbar">
        <div className="brand">
          <div className="shield">🛡</div>

          <div>
            <h1>AI-Powered IDS</h1>
            <p>Real-Time Network Security Monitoring</p>
          </div>
        </div>

        <div className="header-right">
          <div className="engine-status">
            <span className={`pulse ${connected ? "online" : ""}`}></span>

            <div>
              <strong>{connected ? "SYSTEM ONLINE" : "DISCONNECTED"}</strong>
              <small>
                {connected
                  ? "AI detection engine operational"
                  : "Backend unavailable"}
              </small>
            </div>
          </div>

          <div className="monitor-status">
            <StatusDot active={monitoring.running} />
          </div>
        </div>
      </header>

      {/* CONNECTION ERROR */}
      {error && (
        <div className="connection-error">
          <span>⚠</span>
          {error}
          <button onClick={fetchData}>Retry</button>
        </div>
      )}

      {/* MAIN */}
      <main className="dashboard">
        {/* OVERVIEW */}
        <section className="section">
          <div className="section-heading">
            <div>
              <span className="eyebrow">SECURITY OVERVIEW</span>
              <h2>Network Operations Center</h2>
            </div>

            <div className="last-update">
              Last update:{" "}
              <strong>
                {lastUpdate ? lastUpdate.toLocaleTimeString() : "--"}
              </strong>
            </div>
          </div>

          <div className="metrics-grid">
            <MetricCard
              icon="◎"
              label="Active Flows"
              value={activeFlows}
              description="Network connections"
              className="cyan"
            />

            <MetricCard
              icon="◉"
              label="Threats"
              value={activeThreats}
              description="Currently detected"
              className={activeThreats > 0 ? "red" : "green"}
            />

            <MetricCard
              icon="↯"
              label="Packets"
              value={totalPackets.toLocaleString()}
              description="Tracked traffic"
              className="purple"
            />

            <MetricCard
              icon="⇅"
              label="Traffic"
              value={formatBytes(totalBytes)}
              description="Observed data"
              className="orange"
            />
          </div>
        </section>

        {/* SYSTEM HEALTH */}
        <section className="system-panel">
          <div className="panel-title">
            <div>
              <span className="eyebrow">SYSTEM HEALTH</span>
              <h3>Host & Detection Engine</h3>
            </div>

            <span className="live-label">
              <span></span> LIVE
            </span>
          </div>

          <div className="health-grid">
            <HealthBar
              label="CPU Usage"
              value={systemMetrics.cpu || 0}
              suffix="%"
            />

            <HealthBar
              label="Memory Usage"
              value={systemMetrics.memory || 0}
              suffix="%"
            />

            <HealthBar
              label="Network Rate"
              value={systemMetrics.network || 0}
              customValue={formatRate(systemMetrics.network || 0)}
            />

            <div className="engine-card">
              <div className="engine-icon">AI</div>

              <div>
                <strong>ML Detection Engine</strong>
                <span>Random Forest Classifier</span>
              </div>

              <span className="engine-online">●</span>
            </div>
          </div>
        </section>

        {/* DETECTION SUMMARY */}
        <section className="detection-summary">
          <SummaryCard
            label="Analyzed Flows"
            value={detections.length}
            icon="◌"
          />

          <SummaryCard
            label="Rule Matches"
            value={suspiciousCount}
            icon="⌁"
          />

          <SummaryCard
            label="High Risk"
            value={highCount}
            icon="▲"
          />

          <SummaryCard
            label="Critical"
            value={criticalCount}
            icon="◆"
          />
        </section>

        {/* DATA SECTION */}
        <section className="data-panel">
          <div className="tabs">
            <button
              className={activeTab === "detections" ? "active" : ""}
              onClick={() => setActiveTab("detections")}
            >
              <span>◈</span>
              Network Analysis
              <b>{detections.length}</b>
            </button>

            <button
              className={activeTab === "flows" ? "active" : ""}
              onClick={() => setActiveTab("flows")}
            >
              <span>⇄</span>
              Active Network Flows
              <b>{flows.length}</b>
            </button>

            <button
              className={activeTab === "threats" ? "active" : ""}
              onClick={() => setActiveTab("threats")}
            >
              <span>⚠</span>
              Threat Alerts
              <b>{threats.length}</b>
            </button>
          </div>

          {/* DETECTIONS TABLE */}
          {activeTab === "detections" && (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>TIME</th>
                    <th>SOURCE</th>
                    <th>DESTINATION</th>
                    <th>PROTO</th>
                    <th>ML CLASSIFICATION</th>
                    <th>CONFIDENCE</th>
                    <th>RULES</th>
                    <th>RISK</th>
                    <th>SEVERITY</th>
                  </tr>
                </thead>

                <tbody>
                  {displayedDetections.length === 0 ? (
                    <EmptyRow message="No detections available" />
                  ) : (
                    displayedDetections.map((detection, index) => (
                      <tr key={index}>
                        <td className="timestamp">
                          {formatTime(detection.timestamp)}
                        </td>

                        <td>
                          <span className="ip">
                            {detection.source || "--"}
                          </span>
                        </td>

                        <td>
                          <span className="ip">
                            {detection.destination || "--"}
                          </span>
                        </td>

                        <td>
                          <span className="protocol">
                            {detection.protocol?.toUpperCase()}
                          </span>
                        </td>

                        <td>
                          <span
                            className={`prediction ${
                              detection.ml_prediction === "Normal"
                                ? "normal"
                                : "threat"
                            }`}
                          >
                            {detection.ml_prediction}
                          </span>
                        </td>

                        <td>
                          <Confidence value={detection.ml_confidence || 0} />
                        </td>

                        <td>
                          {detection.rule_alerts?.length > 0 ? (
                            <div className="rule-list">
                            {detection.rule_alerts.map((rule, i) => (
                              <span key={i} title={rule.description || ""}>
                                {typeof rule === "object"
                                  ? rule.type || rule.description || "Rule Alert"
                                  : rule}
                              </span>
                            ))}
                          </div>
                          ) : (
                            <span className="no-rules">None</span>
                          )}
                        </td>

                        <td>
                          <span className="risk-score">
                            {detection.risk_score ?? 0}
                          </span>
                        </td>

                        <td>
                          <SeverityBadge severity={detection.severity} />
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {/* FLOWS TABLE */}
          {activeTab === "flows" && (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>SOURCE</th>
                    <th>DESTINATION</th>
                    <th>PROTO</th>
                    <th>PACKETS</th>
                    <th>BYTES</th>
                    <th>SYN</th>
                    <th>ACK</th>
                    <th>RST</th>
                    <th>PORTS</th>
                    <th>LAST SEEN</th>
                  </tr>
                </thead>

                <tbody>
                  {displayedFlows.length === 0 ? (
                    <EmptyRow message="No active flows available" />
                  ) : (
                    displayedFlows.map((flow, index) => (
                      <tr key={index}>
                        <td>
                          <span className="ip">{flow.src_ip}</span>
                          <small>:{flow.src_port}</small>
                        </td>

                        <td>
                          <span className="ip">{flow.dst_ip}</span>
                          <small>:{flow.dst_port}</small>
                        </td>

                        <td>
                          <span className="protocol">
                            {flow.protocol?.toUpperCase()}
                          </span>
                        </td>

                        <td className="number">
                          {(flow.packet_count || 0).toLocaleString()}
                        </td>

                        <td className="number">
                          {formatBytes(flow.byte_count || 0)}
                        </td>

                        <td>{flow.syn_count || 0}</td>
                        <td>{flow.ack_count || 0}</td>
                        <td>{flow.rst_count || 0}</td>
                        <td>{flow.unique_dst_ports || 0}</td>

                        <td className="timestamp">
                          {formatTime(flow.last_seen)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}

          {/* THREATS TABLE */}
          {activeTab === "threats" && (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>TIME</th>
                    <th>SOURCE</th>
                    <th>DESTINATION</th>
                    <th>TYPE</th>
                    <th>RULES</th>
                    <th>RISK</th>
                    <th>SEVERITY</th>
                  </tr>
                </thead>

                <tbody>
                  {threats.length === 0 ? (
                    <EmptyRow message="No active threats detected" />
                  ) : (
                    threats.map((threat, index) => (
                      <tr key={index}>
                        <td className="timestamp">
                          {formatTime(threat.timestamp)}
                        </td>

                        <td>
                          <span className="ip">
                            {threat.source_ip || "--"}
                          </span>
                        </td>

                        <td>
                          <span className="ip">
                            {threat.destination_ip || "--"}
                          </span>
                        </td>

                        <td>
                          {threat.ml_prediction || "Unknown"}
                        </td>

                        <td>
                          {threat.rule_alerts?.length
                            ? threat.rule_alerts
                                .map((rule) =>
                                  typeof rule === "object"
                                    ? rule.type || rule.description || "Rule Alert"
                                    : rule
                                )
                                .join(", ")
                            : "ML Detection"}
                        </td>

                        <td>
                          <span className="risk-score">
                            {threat.risk_score ?? 0}
                          </span>
                        </td>

                        <td>
                          <SeverityBadge severity={threat.severity} />
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* DETECTION ARCHITECTURE */}
        <section className="architecture">
          <div className="section-heading">
            <div>
              <span className="eyebrow">DETECTION PIPELINE</span>
              <h2>Hybrid Threat Detection</h2>
            </div>
          </div>

          <div className="pipeline">
            <PipelineStep
              number="01"
              title="Packet Capture"
              description="Live network traffic"
              icon="⇄"
            />

            <div className="connector"></div>

            <PipelineStep
              number="02"
              title="Feature Extraction"
              description="41 network features"
              icon="◈"
            />

            <div className="connector"></div>

            <PipelineStep
              number="03"
              title="ML Classification"
              description="Random Forest model"
              icon="AI"
            />

            <div className="connector"></div>

            <PipelineStep
              number="04"
              title="Rule Engine"
              description="Behavioral detection"
              icon="⌁"
            />

            <div className="connector"></div>

            <PipelineStep
              number="05"
              title="Risk Assessment"
              description="Severity scoring"
              icon="◆"
            />
          </div>
        </section>
      </main>

      {/* FOOTER */}
      <footer>
        <div>
          <strong>AI-Powered Intrusion Detection System</strong>
          <span>Hybrid ML + Rule-Based Network Security</span>
        </div>

        <div className="footer-status">
          <span className="footer-dot"></span>
          Monitoring {monitoring.running ? "Active" : "Stopped"}
        </div>
      </footer>
    </div>
  );
}

function MetricCard({ icon, label, value, description, className }) {
  return (
    <div className={`metric-card ${className}`}>
      <div className="metric-top">
        <span className="metric-icon">{icon}</span>
        <span className="metric-label">{label}</span>
      </div>

      <div className="metric-value">{value}</div>
      <div className="metric-description">{description}</div>
    </div>
  );
}

function HealthBar({ label, value, suffix, customValue }) {
  const percentage = Math.min(Math.max(Number(value) || 0, 0), 100);

  return (
    <div className="health-item">
      <div className="health-header">
        <span>{label}</span>
        <strong>
          {customValue || `${Number(value || 0).toFixed(1)}${suffix}`}
        </strong>
      </div>

      <div className="health-track">
        <div
          className="health-fill"
          style={{ width: `${percentage}%` }}
        ></div>
      </div>
    </div>
  );
}

function SummaryCard({ label, value, icon }) {
  return (
    <div className="summary-card">
      <span className="summary-icon">{icon}</span>

      <div>
        <span>{label}</span>
        <strong>{value}</strong>
      </div>
    </div>
  );
}

function Confidence({ value }) {
  return (
    <div className="confidence">
      <div className="confidence-bar">
        <div style={{ width: `${Math.min(value, 100)}%` }}></div>
      </div>

      <span>{value.toFixed(1)}%</span>
    </div>
  );
}

function EmptyRow({ message }) {
  return (
    <tr>
      <td colSpan="10" className="empty">
        <div className="empty-icon">✓</div>
        <strong>{message}</strong>
        <span>The monitoring engine is running normally.</span>
      </td>
    </tr>
  );
}

function PipelineStep({ number, title, description, icon }) {
  return (
    <div className="pipeline-step">
      <div className="pipeline-icon">{icon}</div>

      <span className="pipeline-number">{number}</span>

      <strong>{title}</strong>
      <small>{description}</small>
    </div>
  );
}

export default App;