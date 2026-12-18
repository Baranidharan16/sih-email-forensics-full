import { useEffect, useState } from "react";
import { KeyRound, Lock, RefreshCw, ShieldAlert, Ban } from "lucide-react";
import { getAgentPermissions, revokeAgentPassport } from "../api/aegis";

export default function AgentPermissionsPage() {
  const [data, setData] = useState<Awaited<ReturnType<typeof getAgentPermissions>> | null>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    try {
      setData(await getAgentPermissions());
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const g = data?.aegis_guardian;

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      <div className="page-header-glass flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <KeyRound className="h-5 w-5 text-phosphor-400" />
            <h1 className="text-xl font-bold text-white">Agent Permissions &amp; Action Passports</h1>
          </div>
          <p className="text-sm text-lab-400">
            AEGIS centralized authorization gateway, per-agent tool boundaries, and single-use HMAC-SHA256 Agent Action Passports.
          </p>
        </div>
        <button onClick={load} className="btn-glass-secondary text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {/* Honest AEGIS Guardian Status Banner */}
      {g && (
        <div className="glass-section p-5 border-amber-signal/40 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-amber-signal" />
              <h2 className="text-sm font-bold text-white">AEGIS Centralized n8n Guardian Status</h2>
            </div>
            <span className="status-pill bg-amber-signal/15 text-amber-signal border border-amber-signal/30">
              {g.guardian_workflow_status}
            </span>
          </div>
          <p className="text-xs text-lab-300">{g.note}</p>
          <div className="text-[11px] font-data text-lab-400">
            Deterministic Backend Policy: <strong className="text-phosphor-400">ACTIVE (ALLOW / REVIEW / BLOCK)</strong> · Unapproved Live Auto-Send: <strong className="text-crimson-glow">DISABLED</strong>
          </div>
        </div>
      )}

      {/* Agent Tool Allowlists */}
      {data && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {Object.entries(data.agent_allowlists).map(([agent, tools]) => (
            <div key={agent} className="glass-card p-4 space-y-2">
              <div className="text-sm font-bold text-cyan-300 font-data">{agent}</div>
              <div className="text-[11px] text-lab-400">Authorized Tools:</div>
              <div className="flex flex-wrap gap-1.5">
                {tools.map((t) => (
                  <span key={t} className="px-2 py-0.5 rounded bg-phosphor-500/10 border border-phosphor-500/25 text-[11px] font-data text-phosphor-300">
                    {t}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}

      {data && (
        <div className="glass-section p-4 space-y-2">
          <div className="text-xs font-bold text-crimson-glow flex items-center gap-1.5">
            <Lock className="h-3.5 w-3.5" /> Strictly Prohibited Privilege-Escalation Tools (Always BLOCKED)
          </div>
          <div className="flex flex-wrap gap-1.5">
            {data.forbidden_privilege_escalation_tools.map((t) => (
              <span key={t} className="px-2 py-0.5 rounded bg-crimson-signal/10 border border-crimson-signal/30 text-[11px] font-data text-crimson-glow">
                {t}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Issued Agent Action Passports */}
      <div className="glass-section overflow-hidden">
        <div className="glass-section-header">
          <KeyRound className="h-4 w-4 text-phosphor-400" />
          <h2 className="text-sm font-bold text-white flex-1">Agent Action Passports ({data?.passports.length ?? 0})</h2>
        </div>
        {!data?.passports.length ? (
          <div className="p-6 text-center text-xs text-lab-400">No Agent Action Passports issued yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="glass-table text-xs">
              <thead>
                <tr>
                  <th>PASSPORT ID</th>
                  <th>AGENT · TOOL</th>
                  <th>RECIPIENT · SCOPE</th>
                  <th>STATUS</th>
                  <th>EXPIRES</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {data.passports.map((p) => (
                  <tr key={p.passport_id}>
                    <td className="font-data text-[11px] text-cyan-300">{p.passport_id.slice(0, 18)}…</td>
                    <td className="font-data text-white">{p.agent_id}.{p.tool}</td>
                    <td className="font-data text-lab-300">{p.authorized_recipient} · <span className="text-lab-500">{p.permitted_scope}</span></td>
                    <td>
                      <span className={`status-pill ${p.status === "CONSUMED" ? "bg-phosphor-500/15 text-phosphor-400" : p.status === "REVOKED" || p.status === "EXPIRED" ? "bg-crimson-signal/15 text-crimson-glow" : "bg-amber-signal/15 text-amber-signal"}`}>
                        {p.status}
                      </span>
                    </td>
                    <td className="font-data text-[10px] text-lab-400">{p.expires_at ? new Date(p.expires_at).toLocaleString() : "—"}</td>
                    <td>
                      {p.status === "ISSUED" && (
                        <button onClick={() => revokeAgentPassport(p.passport_id).then(load)} className="btn-glass-danger text-[10px] py-0.5 px-2">
                          <Ban className="h-3 w-3" /> Revoke
                        </button>
                      )}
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
