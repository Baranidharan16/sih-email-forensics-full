import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ShieldCheck, AlertTriangle, CheckCircle2, XCircle, RefreshCw, ScrollText } from "lucide-react";
import {
  acknowledgeSecurityIncident,
  getAegisAuditLedger,
  getSecurityIncidents,
  verifyAegisAuditLedger,
  type AegisAuditItem,
  type SecurityIncidentItem,
} from "../api/aegis";

export default function ForensicActivityLogsPage() {
  const [events, setEvents] = useState<AegisAuditItem[]>([]);
  const [incidents, setIncidents] = useState<SecurityIncidentItem[]>([]);
  const [verifyRes, setVerifyRes] = useState<{ verified: boolean; count: number; message: string } | null>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    try {
      const [l, inc] = await Promise.all([getAegisAuditLedger(80), getSecurityIncidents(50)]);
      setEvents(l.events || []);
      setIncidents(inc.incidents || []);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleVerify() {
    setVerifyRes(await verifyAegisAuditLedger());
  }

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      <div className="page-header-glass flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <ScrollText className="h-5 w-5 text-purple-signal" />
            <h1 className="text-xl font-bold text-white">Forensic Activity Logs</h1>
            <span className="status-pill bg-purple-signal/15 text-purple-300 border border-purple-signal/30">SHA-256 TAMPER-EVIDENT LEDGER</span>
          </div>
          <p className="text-sm text-lab-400">
            Cryptographically hash-chained audit trail across HERMES, ARGUS, SENTINEL, and AEGIS with automatic credential redaction.
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={handleVerify} className="btn-glass-primary text-xs">
            <ShieldCheck className="h-3.5 w-3.5" /> Verify SHA-256 Chain
          </button>
          <Link to="/ledger" className="btn-glass-secondary text-xs">SIH Email Ledger</Link>
          <button onClick={load} className="btn-glass-secondary text-xs">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
          </button>
        </div>
      </div>

      {verifyRes && (
        <div className={`p-4 rounded-xl border flex items-center gap-3 text-xs ${verifyRes.verified ? "bg-phosphor-500/10 border-phosphor-500/40 text-phosphor-300" : "bg-crimson-signal/10 border-crimson-signal/40 text-crimson-glow"}`}>
          {verifyRes.verified ? <CheckCircle2 className="h-5 w-5 shrink-0" /> : <XCircle className="h-5 w-5 shrink-0" />}
          <div><strong>{verifyRes.verified ? "CHAIN INTEGRITY VERIFIED" : "INTEGRITY FAILURE"}:</strong> {verifyRes.message}</div>
        </div>
      )}

      {/* Security Incidents */}
      <div className="glass-section overflow-hidden">
        <div className="glass-section-header">
          <AlertTriangle className="h-4 w-4 text-crimson-glow" />
          <h2 className="text-sm font-bold text-white flex-1">Security Incidents ({incidents.length})</h2>
        </div>
        {incidents.length === 0 ? (
          <div className="p-5 text-xs text-lab-400">No blocked security incidents recorded.</div>
        ) : (
          <div className="divide-y divide-white/10">
            {incidents.map((inc) => (
              <div key={inc.id} className="p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div>
                  <div className="font-bold text-white">
                    <span className="text-crimson-glow mr-2">[{inc.severity}]</span>
                    {inc.title}
                  </div>
                  <div className="text-lab-400 mt-0.5">{inc.detail}</div>
                </div>
                <div className="flex items-center gap-2">
                  <span className="status-pill bg-white/10 text-lab-200">{inc.status}</span>
                  {inc.status === "OPEN" && (
                    <button onClick={() => acknowledgeSecurityIncident(inc.id).then(load)} className="btn-glass-secondary text-[11px] py-1 px-2">
                      Acknowledge
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Audit Ledger */}
      <div className="glass-section overflow-hidden">
        <div className="glass-section-header">
          <ShieldCheck className="h-4 w-4 text-phosphor-400" />
          <h2 className="text-sm font-bold text-white flex-1">Agent Forensic Audit Ledger ({events.length})</h2>
        </div>
        {events.length === 0 ? (
          <div className="p-6 text-center text-xs text-lab-400">No agent forensic audit records yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="glass-table text-xs">
              <thead>
                <tr>
                  <th>REQUEST ID · AGENT</th>
                  <th>DECISION · APPROVAL</th>
                  <th>EXECUTION RESULT</th>
                  <th>EVIDENCE SHA-256</th>
                  <th>TIME</th>
                </tr>
              </thead>
              <tbody>
                {events.map((e) => (
                  <tr key={e.id}>
                    <td>
                      <div className="font-bold text-white">{e.agent_identity}.{e.requested_tool}</div>
                      <div className="font-data text-[10px] text-lab-500">{e.request_id}</div>
                    </td>
                    <td>
                      <span className={`status-pill ${e.security_decision === "BLOCK" ? "bg-crimson-signal/15 text-crimson-glow" : e.security_decision === "REVIEW" ? "bg-amber-signal/15 text-amber-signal" : "bg-phosphor-500/15 text-phosphor-400"}`}>
                        {e.security_decision}
                      </span>
                      <span className="ml-2 font-data text-[10px] text-lab-400">{e.approval_status}</span>
                    </td>
                    <td className="text-lab-300 max-w-md truncate">{e.execution_result}</td>
                    <td className="font-data text-[10px] text-cyan-300">{e.evidence_hash.slice(0, 20)}…</td>
                    <td className="font-data text-[10px] text-lab-500 whitespace-nowrap">
                      {e.created_at ? new Date(e.created_at).toLocaleString() : "—"}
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
