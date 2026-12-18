import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Inbox, Search, ShieldAlert, ShieldCheck, Globe, Mail, RefreshCw } from "lucide-react";
import { getSmartInbox, searchHermesEmails } from "../api/aegis";
import { getApiErrorMessage } from "../api/client";

export default function SmartInboxPage() {
  const navigate = useNavigate();
  const [items, setItems] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [sender, setSender] = useState("");
  const [searchResults, setSearchResults] = useState<any[] | null>(null);
  const [error, setError] = useState("");

  async function load() {
    setLoading(true);
    try {
      const res = await getSmartInbox(40);
      setItems(res.items || []);
    } catch (e) {
      setError(getApiErrorMessage(e, "Failed to load Smart Inbox."));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleSearch(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    try {
      const res = await searchHermesEmails({ query, sender });
      if (!res.allowed) {
        setError(`AEGIS blocked search: ${(res.reasons || []).join("; ")}`);
        setSearchResults([]);
      } else {
        setSearchResults(res.results || []);
      }
    } catch (err) {
      setError(getApiErrorMessage(err, "HERMES search failed."));
    }
  }

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      <div className="page-header-glass flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <Inbox className="h-5 w-5 text-cobalt" />
            <h1 className="text-xl font-bold text-white">Smart Inbox</h1>
            <span className="status-pill bg-cobalt/15 text-cobalt border border-cobalt/30">HERMES + SENTINEL + ARGUS</span>
          </div>
          <p className="text-sm text-lab-400">
            Authorized mailbox processing status: matched automation rules, SENTINEL threat verdicts, HERMES summaries, and ARGUS link/attachment firewall checks.
          </p>
        </div>
        <button onClick={load} className="btn-glass-secondary text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {/* AEGIS-Gated Search */}
      <form onSubmit={handleSearch} className="glass-section p-4 space-y-3">
        <div className="text-xs font-bold text-white flex items-center gap-2">
          <Search className="h-4 w-4 text-phosphor-400" /> HERMES Authorized Mail Search (AEGIS-Protected)
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Subject or keyword..." className="input-glass text-xs" />
          <input value={sender} onChange={(e) => setSender(e.target.value)} placeholder="Sender email or domain..." className="input-glass text-xs" />
          <button type="submit" className="btn-glass-primary text-xs justify-center">Search Authorized Mail</button>
        </div>
        {error && <div className="text-xs text-crimson-glow">{error}</div>}
        {searchResults && (
          <div className="space-y-1.5 pt-2 border-t border-white/10 text-xs">
            <div className="text-lab-400 font-data">{searchResults.length} match(es) returned</div>
            {searchResults.slice(0, 8).map((m, idx) => (
              <div key={m.id || idx} className="p-2 rounded bg-black/25 flex justify-between gap-2">
                <span className="text-white truncate">{m.subject || "(No Subject)"} — <span className="text-lab-400">{m.sender}</span></span>
                <span className="font-data text-[10px] text-lab-500">{m.date}</span>
              </div>
            ))}
          </div>
        )}
      </form>

      {/* Unified Processed Emails */}
      <div className="space-y-3">
        {items.length === 0 && !loading ? (
          <div className="glass-section p-8 text-center text-xs text-lab-400">
            No processed emails yet. Connect Gmail once on the Dashboard or upload an email in Email Analysis.
          </div>
        ) : (
          items.map((it) => (
            <div key={it.email_id} className="glass-card p-4 space-y-2.5">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-bold text-white">{it.subject || "(No Subject)"}</div>
                  <div className="text-xs font-data text-lab-400">From: {it.sender}</div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`status-pill ${it.sentinel.verdict === "Dangerous" ? "bg-crimson-signal/15 text-crimson-glow" : it.sentinel.verdict === "Suspicious" ? "bg-amber-signal/15 text-amber-signal" : "bg-phosphor-500/15 text-phosphor-400"}`}>
                    {it.sentinel.verdict === "Dangerous" ? <ShieldAlert className="h-3 w-3 mr-1" /> : <ShieldCheck className="h-3 w-3 mr-1" />}
                    SENTINEL: {it.sentinel.verdict} ({it.sentinel.risk_score}/100)
                  </span>
                  {it.hermes && (
                    <span className="status-pill bg-cobalt/15 text-cobalt">
                      <Mail className="h-3 w-3 mr-1" /> HERMES: {it.hermes.status}
                    </span>
                  )}
                  {it.investigation_id && (
                    <button onClick={() => navigate(`/investigations/${it.investigation_id}`)} className="btn-glass-secondary text-[11px] py-1 px-2">
                      Forensics
                    </button>
                  )}
                </div>
              </div>

              {it.hermes?.summary && (
                <div className="text-xs text-lab-200 bg-black/25 p-2.5 rounded-lg border border-white/5">
                  <strong>Summary:</strong> {it.hermes.summary}
                  {it.hermes.rule_name && <span className="ml-2 text-cyan-300 font-data">[Rule: {it.hermes.rule_name}]</span>}
                </div>
              )}

              {it.argus_scans?.length > 0 && (
                <div className="flex flex-wrap gap-2 text-[11px] font-data">
                  {it.argus_scans.map((a: any, idx: number) => (
                    <span key={idx} className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25 text-cyan-300 flex items-center gap-1">
                      <Globe className="h-3 w-3" /> ARGUS {a.input_type}: {a.security_decision} ({a.file_name || a.target_url})
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
