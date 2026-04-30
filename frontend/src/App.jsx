import React, { useState } from 'react';

export default function App() {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  async function doTest() {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch('/api/test', { method: 'POST' });
      const j = await res.json();
      setResult(j);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  async function takeAction(action, pid = null) {
    if (!window.confirm(`Are you sure you want to run ${action}? This may be destructive.`)) return;
    try {
      const res = await fetch('/api/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, pid })
      });
      const j = await res.json();
      alert(JSON.stringify(j));
    } catch (e) {
      alert('Action error: ' + e.message);
    }
  }

  return (
    <div style={{ padding: 20, fontFamily: "Segoe UI, Tahoma, Geneva, Verdana, sans-serif" }}>
      <h1>AI-Powered Intrusion Detection System</h1>

      <button onClick={doTest} disabled={loading}>
        {loading ? 'Testing...' : 'Run IDS Test'}
      </button>

      {error && <p style={{ color: 'red' }}>Error: {error}</p>}
      {result && (
        <div style={{ marginTop: 20 }}>
          <h3>Test Result:</h3>
          <pre>{JSON.stringify(result, null, 2)}</pre>
        </div>
      )}

      <div style={{ marginTop: 20 }}>
        <button onClick={() => takeAction('shutdown')}>Shutdown System</button>
        <button onClick={() => takeAction('kill_process', 1234)}>Kill Process (PID 1234)</button>
      </div>
    </div>
  );
}
