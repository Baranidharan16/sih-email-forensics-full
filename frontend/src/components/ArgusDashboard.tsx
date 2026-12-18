import React, { useState } from "react";
import {
  FileText,
  Globe,
  ShieldAlert,
  ShieldCheck,
  Upload,
  AlertTriangle,
  Loader2,
} from "lucide-react";
import {
  analyzeWithArgusDocument,
  analyzeWithArgusFile,
  analyzeWithArgusUrl,
  type ArgusReport,
} from "../api/agents";

export const ArgusDashboard: React.FC = () => {
  const [mode, setMode] = useState<"file" | "url" | "document">("url");
  const [targetUrl, setTargetUrl] = useState("");
  const [urlType, setUrlType] = useState<"url" | "webpage">("url");
  const [docText, setDocText] = useState("");
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<ArgusReport | null>(null);
  const [history, setHistory] = useState<ArgusReport[]>([]);

  const handleAnalyze = async () => {
    setLoading(true);
    setError(null);
    try {
      let res: ArgusReport;
      if (mode === "file") {
        if (!selectedFile) {
          setError("Please select a file to analyze.");
          setLoading(false);
          return;
        }
        res = await analyzeWithArgusFile(selectedFile);
      } else if (mode === "url") {
        if (!targetUrl.trim()) {
          setError("Please enter a URL to analyze.");
          setLoading(false);
          return;
        }
        res = await analyzeWithArgusUrl(targetUrl.trim(), urlType);
      } else {
        if (!docText.trim()) {
          setError("Please enter document text to analyze.");
          setLoading(false);
          return;
        }
        res = await analyzeWithArgusDocument(docText);
      }
      setReport(res);
      setHistory((prev) => [res, ...prev].slice(0, 10));
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "ARGUS analysis failed";
      setError(msg);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-700/60 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div>
            <h3 className="text-base font-semibold text-slate-100">
              ARGUS — File & Web Intelligence Agent
            </h3>
            <p className="text-xs text-slate-400">
              Heuristic risk & indirect prompt injection analysis. Files are treated as inert data (never executed).
            </p>
          </div>
          <div className="flex gap-2">
            {(["url", "file", "document"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                  mode === m
                    ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                    : "bg-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {m === "url" ? "URL / Webpage" : m === "file" ? "File Upload" : "Document Text"}
              </button>
            ))}
          </div>
        </div>

        {mode === "url" && (
          <div className="space-y-3">
            <div className="flex gap-2">
              <input
                type="url"
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder="https://example.com/suspicious-link"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <select
                value={urlType}
                onChange={(e) => setUrlType(e.target.value as "url" | "webpage")}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200"
              >
                <option value="url">URL Structure</option>
                <option value="webpage">Webpage (Restricted)</option>
              </select>
            </div>
          </div>
        )}

        {mode === "file" && (
          <div className="rounded-lg border border-dashed border-slate-700 bg-slate-950/60 p-4 text-center">
            <Upload className="mx-auto h-6 w-6 text-slate-400 mb-2" />
            <input
              type="file"
              accept=".pdf,.txt,.csv,.md,.json,.html,.htm,.eml,.log"
              onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
              className="text-xs text-slate-300"
            />
            <p className="mt-1 text-xs text-slate-500">
              Supported: PDF, TXT, CSV, MD, JSON, HTML, EML, LOG (max 10 MB)
            </p>
          </div>
        )}

        {mode === "document" && (
          <textarea
            rows={4}
            value={docText}
            onChange={(e) => setDocText(e.target.value)}
            placeholder="Paste untrusted document or email attachment text here..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        )}

        {error && (
          <div className="mt-3 rounded-lg border border-red-500/40 bg-red-500/10 p-2.5 text-xs text-red-300">
            {error}
          </div>
        )}

        <div className="mt-3 flex justify-end">
          <button
            type="button"
            onClick={handleAnalyze}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-xs font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Globe className="h-4 w-4" />}
            {loading ? "Analyzing..." : "Run ARGUS Analysis"}
          </button>
        </div>
      </div>

      {report && (
        <div className="rounded-xl border border-slate-700/60 bg-slate-900/70 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              {report.security_decision === "BLOCK" ? (
                <ShieldAlert className="h-5 w-5 text-red-400" />
              ) : report.security_decision === "REVIEW" ? (
                <AlertTriangle className="h-5 w-5 text-amber-400" />
              ) : (
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
              )}
              <span className="text-sm font-semibold text-slate-100">
                Decision: {report.security_decision}
              </span>
              <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                Risk: {report.risk_score ?? "N/A"} ({report.risk_level})
              </span>
            </div>
            <span className="text-xs text-slate-400">
              {report.n8n_connected ? "n8n ARGUS" : "Local AEGIS Fallback"}
            </span>
          </div>

          <p className="text-xs text-slate-300">{report.content_summary}</p>
          <p className="text-xs text-slate-400">
            <strong className="text-slate-300">Reason:</strong> {report.decision_reason}
          </p>
          {report.file_hash && (
            <p className="text-xs font-mono text-cyan-300 break-all">
              SHA-256: {report.file_hash}
            </p>
          )}
          <div className="flex flex-wrap gap-1.5">
            <span
              className={`rounded px-2 py-0.5 text-xs font-medium ${
                report.prompt_injection_detected
                  ? "bg-red-500/20 text-red-300"
                  : "bg-emerald-500/15 text-emerald-300"
              }`}
            >
              Prompt Injection: {report.prompt_injection_detected ? "DETECTED" : "None"}
            </span>
            {report.detected_indicators.map((ind, idx) => (
              <span
                key={idx}
                className="rounded bg-slate-800 px-2 py-0.5 text-xs text-amber-300"
              >
                {ind}
              </span>
            ))}
          </div>
          <p className="text-xs text-cyan-300">
            <strong>Recommendation:</strong> {report.recommended_action}
          </p>
        </div>
      )}

      {history.length > 0 && (
        <div className="rounded-xl border border-slate-700/60 bg-slate-900/50 p-4">
          <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2 flex items-center gap-1.5">
            <FileText className="h-3.5 w-3.5" /> Recent ARGUS Analyses
          </h4>
          <div className="space-y-1.5">
            {history.map((h) => (
              <div
                key={h.request_id}
                className="flex items-center justify-between text-xs text-slate-300 border-b border-slate-800 pb-1"
              >
                <span className="truncate max-w-xs">
                  [{h.input_type.toUpperCase()}] {h.file_name || h.target_url || h.request_id}
                </span>
                <span className="font-mono text-slate-400">
                  {h.security_decision} ({h.risk_score ?? "?"})
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
