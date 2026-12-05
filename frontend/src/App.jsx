import { useCallback, useEffect, useState } from "react";

const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");
const LABELS = ["benign", "phishing", "malicious"];

async function request(path, options) {
  const response = await fetch(`${API_BASE}/api/v1${path}`, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(body.detail || `Request failed (${response.status})`);
  }
  return body;
}

function formatDate(value) {
  return new Date(value).toLocaleString();
}

function titleCase(value) {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

export default function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [history, setHistory] = useState([]);
  const [modelReady, setModelReady] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [feedbackBusy, setFeedbackBusy] = useState("");

  const loadData = useCallback(async () => {
    try {
      const [health, scans] = await Promise.all([
        request("/health"),
        request("/scans?limit=8"),
      ]);
      setModelReady(health.model_ready);
      setHistory(scans);
    } catch (loadError) {
      setError(loadError.message);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    setResult(null);
    setBusy(true);
    try {
      const scan = await request("/scans", {
        method: "POST",
        body: JSON.stringify({ url }),
      });
      setResult(scan);
      setUrl("");
      await loadData();
    } catch (scanError) {
      setError(scanError.message);
    } finally {
      setBusy(false);
    }
  }

  async function submitFeedback(scan, correctedLabel) {
    setError("");
    setFeedbackBusy(scan.id);
    try {
      await request(`/scans/${scan.id}/feedback`, {
        method: "POST",
        body: JSON.stringify({ corrected_label: correctedLabel }),
      });
      await loadData();
    } catch (feedbackError) {
      setError(feedbackError.message);
    } finally {
      setFeedbackBusy("");
    }
  }

  return (
    <main className="shell">
      <header className="topbar">
        <a className="brand" href="/" aria-label="URL Sentinel home">
          <span className="brand-mark">U</span>
          <span>URL Sentinel</span>
        </a>
        <span className={`service-status ${modelReady ? "ready" : ""}`}>
          <span className="status-dot" />
          {modelReady === null ? "Connecting" : modelReady ? "Model ready" : "Model not trained"}
        </span>
      </header>

      <section className="hero">
        <div className="eyebrow"><span /> URL INTELLIGENCE</div>
        <h1>Know before<br />you <em>click.</em></h1>
        <p className="hero-copy">
          Check a link for suspicious patterns with a machine-learning model
          trained to recognize risky URLs.
        </p>

        <form className="scan-form" onSubmit={handleSubmit}>
          <label className="sr-only" htmlFor="url-input">URL to analyze</label>
          <span className="input-icon" aria-hidden="true">↗</span>
          <input
            id="url-input"
            type="text"
            inputMode="url"
            autoComplete="url"
            maxLength={2048}
            placeholder="Paste a URL to check..."
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            required
          />
          <button type="submit" disabled={busy || !url.trim()}>
            {busy ? "Checking..." : "Analyze URL"}
            {!busy && <span aria-hidden="true">→</span>}
          </button>
        </form>

        <p className="privacy-note"><span aria-hidden="true">◈</span> Scans store only the domain in your history.</p>
        {!modelReady && modelReady !== null && (
          <div className="notice" role="status">
            A trained model is required before scans can be analyzed. See the README for dataset and training instructions.
          </div>
        )}
        {error && <div className="error" role="alert">{error}</div>}
      </section>

      {result && (
        <section className={`result-card ${result.prediction}`} aria-live="polite">
          <div className="result-symbol">{result.prediction === "benign" ? "✓" : "!"}</div>
          <div className="result-copy">
            <span className="section-label">ANALYSIS RESULT</span>
            <h2>{titleCase(result.prediction)}</h2>
            <p>{result.url}</p>
          </div>
          <div className="confidence">
            <strong>{Math.round(result.confidence * 100)}%</strong>
            <span>model confidence</span>
          </div>
        </section>
      )}

      <section className="history-section">
        <div className="section-heading">
          <div>
            <span className="section-label">YOUR ACTIVITY</span>
            <h2>Recent scans</h2>
          </div>
          <span className="history-count">{history.length} {history.length === 1 ? "scan" : "scans"}</span>
        </div>

        {history.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">⌕</span>
            <p>Your recent scans will appear here.</p>
          </div>
        ) : (
          <div className="history-list">
            {history.map((scan) => (
              <article className="history-row" key={scan.id}>
                <span className={`history-indicator ${scan.prediction}`} />
                <div className="history-url">
                  <strong>{scan.url}</strong>
                  <span>{formatDate(scan.created_at)}</span>
                </div>
                <span className={`badge ${scan.prediction}`}>{titleCase(scan.prediction)}</span>
                <span className="history-confidence">{Math.round(scan.confidence * 100)}%</span>
                {scan.corrected_label ? (
                  <span className="feedback-saved">Feedback saved</span>
                ) : (
                  <details className="feedback-menu">
                    <summary>Wrong result?</summary>
                    <div className="feedback-options">
                      {LABELS.filter((label) => label !== scan.prediction).map((label) => (
                        <button
                          key={label}
                          type="button"
                          disabled={feedbackBusy === scan.id}
                          onClick={() => submitFeedback(scan, label)}
                        >
                          Mark {label}
                        </button>
                      ))}
                    </div>
                  </details>
                )}
              </article>
            ))}
          </div>
        )}
      </section>

      <footer>
        <span>URL Sentinel <span className="footer-dot">·</span> ML-assisted URL checks</span>
        <span>Predictions are estimates, not a safety guarantee.</span>
      </footer>
    </main>
  );
}
