import { useEffect, useState } from "react";
import { Check, Edit3, RefreshCw, Send, ShieldCheck, X } from "lucide-react";
import {
  approveHermesDraft,
  getHumanApprovals,
  rejectHermesDraft,
  type ApprovalQueueItem,
} from "../api/aegis";
import { getApiErrorMessage } from "../api/client";

export default function HumanApprovalCentrePage() {
  const [items, setItems] = useState<ApprovalQueueItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editedBody, setEditedBody] = useState("");
  const [editedRecipient, setEditedRecipient] = useState("");
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  async function load() {
    setLoading(true);
    try {
      const res = await getHumanApprovals();
      setItems(res.approvals || []);
    } catch (e) {
      setFeedback({ ok: false, text: getApiErrorMessage(e, "Failed to load Human Approval Centre.") });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleApprove(item: ApprovalQueueItem, customBody?: string, customRecipient?: string) {
    setBusyId(item.id);
    setFeedback(null);
    try {
      const res = await approveHermesDraft(item.id, customBody, customRecipient);
      setEditingId(null);
      await load();
      setFeedback({
        ok: true,
        text: res.status === "SENT"
          ? `Single-use passport verified & reply sent (${res.sent_message_id || "ok"}).`
          : res.message || `Approval processed: ${res.status}`,
      });
    } catch (e) {
      setFeedback({ ok: false, text: getApiErrorMessage(e, "Approval blocked or failed.") });
    } finally {
      setBusyId(null);
    }
  }

  async function handleReject(item: ApprovalQueueItem) {
    setBusyId(item.id);
    setFeedback(null);
    try {
      await rejectHermesDraft(item.id, "Rejected by human reviewer in Human Approval Centre.");
      await load();
      setFeedback({ ok: true, text: "Action rejected, passport revoked, and logged to AEGIS ledger." });
    } catch (e) {
      setFeedback({ ok: false, text: getApiErrorMessage(e, "Failed to reject draft.") });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      <div className="page-header-glass flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <ShieldCheck className="h-5 w-5 text-amber-signal" />
            <h1 className="text-xl font-bold text-white">Human Approval Centre</h1>
            <span className="status-pill bg-amber-signal/15 text-amber-signal border border-amber-signal/30">SINGLE-USE PASSPORT GATE</span>
          </div>
          <p className="text-sm text-lab-400">
            Review every sensitive action proposed by HERMES. Editing the recipient or response revokes any prior authorization and requires fresh AEGIS validation before execution.
          </p>
        </div>
        <button onClick={load} className="btn-glass-secondary text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {feedback && (
        <div className={`p-3 rounded-lg border text-xs font-data ${feedback.ok ? "bg-phosphor-500/10 border-phosphor-500/30 text-phosphor-300" : "bg-crimson-signal/10 border-crimson-signal/30 text-crimson-glow"}`}>
          {feedback.text}
        </div>
      )}

      {items.length === 0 && !loading ? (
        <div className="glass-section p-8 text-center text-xs text-lab-400">
          No pending or recent approval requests. Triggered automation drafts appear here for review.
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((it) => {
            const isEditing = editingId === it.id;
            const actionable = it.status === "AWAITING_APPROVAL";
            return (
              <div key={it.id} className="glass-card p-5 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-bold text-white">{it.subject || "(No Subject)"}</div>
                    <div className="text-xs font-data text-lab-400">
                      Agent: <strong className="text-cyan-300">{it.requesting_agent}</strong> · Rule: <strong className="text-lab-200">{it.rule_name}</strong> · Recipient: <strong className="text-white">{it.recipient}</strong>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className={`status-pill ${it.status === "SENT" ? "bg-phosphor-500/15 text-phosphor-400" : it.status === "AWAITING_APPROVAL" ? "bg-amber-signal/15 text-amber-signal" : "bg-crimson-signal/15 text-crimson-glow"}`}>
                      {it.status}
                    </span>
                    <span className="text-[11px] font-data text-lab-300">AEGIS: {it.security_decision}</span>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="p-3 rounded-lg bg-black/25 border border-white/10 space-y-1">
                    <div className="text-[11px] font-bold text-lab-400">SENTINEL THREAT ASSESSMENT</div>
                    <div className="text-white font-semibold">{it.threat_assessment.verdict} ({it.threat_assessment.risk_score}/100) · {it.threat_assessment.threat_category}</div>
                    <div className="text-lab-400">{it.threat_assessment.explanation || it.email_summary}</div>
                  </div>
                  <div className="p-3 rounded-lg bg-black/25 border border-white/10 space-y-1">
                    <div className="text-[11px] font-bold text-lab-400">AUTHORIZATION &amp; REASON REQUIRED</div>
                    <div className="text-amber-signal">{it.reason_required}</div>
                    <div className="font-data text-[10px] text-lab-500">
                      {it.passport_id ? `Passport: ${it.passport_id}` : "Passport issued upon approval"} · {it.expires_at ? `Expires: ${new Date(it.expires_at).toLocaleString()}` : ""}
                    </div>
                  </div>
                </div>

                {isEditing ? (
                  <div className="space-y-2">
                    <label className="block text-xs text-lab-400">
                      Intended Recipient (editing invalidates prior authorization)
                      <input value={editedRecipient} onChange={(e) => setEditedRecipient(e.target.value)} className="input-glass w-full mt-1 font-data text-xs" />
                    </label>
                    <label className="block text-xs text-lab-400">
                      Generated Response
                      <textarea rows={5} value={editedBody} onChange={(e) => setEditedBody(e.target.value)} className="input-glass w-full mt-1 font-data text-xs" />
                    </label>
                  </div>
                ) : (
                  <pre className="p-3 rounded-lg bg-black/30 border border-white/10 text-xs font-data text-lab-200 whitespace-pre-wrap">
                    {it.generated_response || "(No reply body)"}
                  </pre>
                )}

                {actionable && (
                  <div className="flex flex-wrap gap-2 pt-1">
                    {isEditing ? (
                      <>
                        <button onClick={() => handleApprove(it, editedBody, editedRecipient)} disabled={busyId === it.id} className="btn-glass-primary text-xs">
                          <Check className="h-3.5 w-3.5" /> Re-authorize &amp; Send Edited Reply
                        </button>
                        <button onClick={() => setEditingId(null)} className="btn-glass-secondary text-xs">Cancel</button>
                      </>
                    ) : (
                      <>
                        <button onClick={() => handleApprove(it)} disabled={busyId === it.id} className="btn-glass-primary text-xs">
                          <Send className="h-3.5 w-3.5" /> Approve &amp; Send
                        </button>
                        <button
                          onClick={() => {
                            setEditingId(it.id);
                            setEditedBody(it.generated_response || "");
                            setEditedRecipient(it.recipient || "");
                          }}
                          className="btn-glass-secondary text-xs"
                        >
                          <Edit3 className="h-3.5 w-3.5" /> Edit Recipient / Message
                        </button>
                        <button onClick={() => handleReject(it)} disabled={busyId === it.id} className="btn-glass-danger text-xs">
                          <X className="h-3.5 w-3.5" /> Reject
                        </button>
                      </>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
