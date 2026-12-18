import { useEffect, useState } from "react";
import { Globe, ShieldAlert, FileCheck2, RefreshCw } from "lucide-react";
import { ArgusDashboard } from "../components/ArgusDashboard";
import { getArgusHistory, type ArgusHistoryRecord } from "../api/aegis";

export default function FileWebFirewallPage() {
  const [records, setRecords] = useState<ArgusHistoryRecord[]>([]);
  const [loading, setLoading] = useState(true);

  async function loadHistory() {
    setLoading(true);
    try {
      const res = await getArgusHistory(50);
      setRecords(res.records || []);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadHistory();
  }, []);

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      <div className="page-header-glass flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <Globe className="h-5 w-5 text-cyan-300" />
            <h1 className="text-xl font-bold text-white">File &amp; Web Firewall (ARGUS)</h1>
            <span className="status-pill bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">INERT DATA INSPECTION</span>
          </div>
          <p className="text-sm text-lab-400">
            Analyze PDFs, text documents, email attachments, suspicious URLs, and webpages for hidden prompt injection, SSRF, unsafe redirects, and active content — never executing scripts or macros.
          </p>
        </div>
        <button onClick={loadHistory} className="btn-glass-secondary text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh Log
        </button>
      </div>

      <ArgusDashboard />

      <div className="glass-section overflow-hidden">
        <div className="glass-section-header">
          <FileCheck2 className="h-4 w-4 text-cyan-300" />
          <h2 className="text-sm font-bold text-white flex-1">Persisted ARGUS Firewall Scans ({records.length})</h2>
        </div>
        {records.length === 0 ? (
          <div className="p-6 text-center text-xs text-lab-400">No persisted ARGUS scans yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="glass-table text-xs">
              <thead>
                <tr>
                  <th>TYPE · TARGET</th>
                  <th>SHA-256 / INDICATORS</th>
                  <th>DECISION · RISK</th>
                  <th>PI DETECTED</th>
                  <th>TIME</th>
                </tr>
              </thead>
              <tbody>
                {records.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <div className="font-semibold text-white uppercase">{r.input_type}</div>
                      <div className="font-data text-[11px] text-lab-400 truncate max-w-xs">{r.file_name || r.target_url || r.request_id}</div>
                    </td>
                    <td className="font-data text-[11px]">
                      {r.file_hash && <div className="text-cyan-300">{r.file_hash.slice(0, 20)}…</div>}
                      <div className="text-lab-400">{r.detected_indicators.join(", ") || "none"}</div>
                    </td>
                    <td>
                      <span className={`status-pill ${r.security_decision === "BLOCK" ? "bg-crimson-signal/15 text-crimson-glow" : r.security_decision === "REVIEW" ? "bg-amber-signal/15 text-amber-signal" : "bg-phosphor-500/15 text-phosphor-400"}`}>
                        {r.security_decision} ({r.risk_score ?? "N/A"})
                      </span>
                    </td>
                    <td>
                      {r.prompt_injection_detected ? (
                        <span className="text-crimson-glow flex items-center gap-1 font-semibold"><ShieldAlert className="h-3.5 w-3.5" /> YES</span>
                      ) : (
                        <span className="text-lab-400">No</span>
                      )}
                    </td>
                    <td className="font-data text-[10px] text-lab-500 whitespace-nowrap">
                      {r.created_at ? new Date(r.created_at).toLocaleString() : "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
