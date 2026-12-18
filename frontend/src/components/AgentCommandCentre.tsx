import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Mail,
  Send,
  Search,
  Check,
  X,
  Edit3,
  Clock,
  Sliders,
  Link2,
  AudioWaveform,
  FlaskConical,
  RefreshCw,
  AlertTriangle,
  Globe,
  Cpu,
} from "lucide-react";
import {
  getCommandCentre,
  getAgentSettings,
  updateAgentSettings,
  getAgentTimeline,
  getSentinelReports,
  getHermesDrafts,
  searchHermesEmails,
  approveHermesDraft,
  rejectHermesDraft,
  getAegisAuditLedger,
  toggleAgentState,
  testAgentSelfCheck,
  type CommandCentreData,
  type AgentSettings,
  type AgentTimelineItem,
  type SentinelReportItem,
  type HermesDraftItem,
  type AegisAuditItem,
} from "../api/aegis";
import { getGmailAuthUrl, getApiErrorMessage } from "../api/client";

import { ArgusDashboard } from "./ArgusDashboard";
import { fetchAgentsStatus, type AgentCardStatus } from "../api/agents";
type TabId = "timeline" | "drafts" | "reports" | "argus" | "controls" | "audit";

const ALL_CATEGORIES = [
  "academic",
  "interview",
  "internship",
  "placement",
  "hackathon",
  "professional_enquiry",
];

function fmtTime(iso: string | null) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString("en-IN", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    });
  } catch {
    return iso;
  }
}

export default function AgentCommandCentre({ onRefreshParent }: { onRefreshParent?: () => void }) {
  const navigate = useNavigate();
  const [cc, setCc] = useState<CommandCentreData | null>(null);
  const [settings, setSettings] = useState<AgentSettings | null>(null);
  const [timeline, setTimeline] = useState<AgentTimelineItem[]>([]);
  const [reports, setReports] = useState<SentinelReportItem[]>([]);
  const [drafts, setDrafts] = useState<HermesDraftItem[]>([]);
  const [audits, setAudits] = useState<AegisAuditItem[]>([]);
  const [argusStatus, setArgusStatus] = useState<AgentCardStatus | null>(null);
  const [tab, setTab] = useState<TabId>("timeline");
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: "ok" | "err"; text: string } | null>(null);

  // Draft editing state
  const [editingDraftId, setEditingDraftId] = useState<string | null>(null);
  const [editedBody, setEditedBody] = useState("");

  // HERMES Search state
  const [searchQ, setSearchQ] = useState("");
  const [searchSender, setSearchSender] = useState("");
  const [searchResults, setSearchResults] = useState<any[] | null>(null);
  const [searchSource, setSearchSource] = useState("");

  // Trusted sender input
  const [newTrusted, setNewTrusted] = useState("");

  const isPolling = useRef(false);

  const loadAll = useCallback(async (quiet = false) => {
    if (isPolling.current && quiet) return;
    isPolling.current = true;
    if (!quiet) setLoading(true);
    try {
      const [c, s, t, r, d, a, st] = await Promise.all([
        getCommandCentre(),
        getAgentSettings(),
        getAgentTimeline(40),
        getSentinelReports(20),
        getHermesDrafts(25),
        getAegisAuditLedger(30),
        fetchAgentsStatus().catch(() => null),
      ]);
      setCc(c);
      setSettings(s);
      setTimeline(t);
      setReports(r);
      setDrafts(d);
      setAudits(a.events || []);
      const arg = st?.agents?.find((x) => x.id === "ARGUS") ?? null;
      if (arg) setArgusStatus(arg);
    } catch {
      // ignore transient errors during background polling
    } finally {
      if (!quiet) setLoading(false);
      isPolling.current = false;
    }
  }, []);

  useEffect(() => {
    loadAll(false);
    const iv = setInterval(() => loadAll(true), 10000);
    return () => clearInterval(iv);
  }, [loadAll]);

  async function handleAuthorizeSend() {
    try {
      const { authorization_url } = await getGmailAuthUrl(true);
      if (authorization_url) window.location.href = authorization_url;
    } catch (e) {
      setFeedback({ type: "err", text: getApiErrorMessage(e, "Failed to start send authorization.") });
    }
  }

  async function handleToggleSetting(patch: Partial<AgentSettings>) {
    if (!settings) return;
    setBusyId("settings");
    setFeedback(null);
    try {
      const updated = await updateAgentSettings(patch);
      setSettings(updated);
      await loadAll(true);
      setFeedback({ type: "ok", text: "Agent policy updated." });
    } catch (e) {
      setFeedback({ type: "err", text: getApiErrorMessage(e, "Failed to update settings.") });
    } finally {
      setBusyId(null);
    }
  }

  async function handleAddTrustedSender(e: React.FormEvent) {
    e.preventDefault();
    if (!settings || !newTrusted.trim()) return;
    const val = newTrusted.trim().toLowerCase();
    const next = Array.from(new Set([...(settings.trusted_senders || []), val]));
    setNewTrusted("");
    await handleToggleSetting({ trusted_senders: next });
  }

  async function handleRemoveTrustedSender(item: string) {
    if (!settings) return;
    await handleToggleSetting({
      trusted_senders: (settings.trusted_senders || []).filter((x) => x !== item),
    });
  }

  async function handleToggleCategory(cat: string) {
    if (!settings) return;
    const cur = settings.approved_reply_categories || [];
    const next = cur.includes(cat) ? cur.filter((c) => c !== cat) : [...cur, cat];
    await handleToggleSetting({ approved_reply_categories: next });
  }

  async function handleApproveDraft(draft: HermesDraftItem, customBody?: string) {
    setBusyId(draft.id);
    setFeedback(null);
    try {
      const res = await approveHermesDraft(draft.id, customBody);
      setEditingDraftId(null);
      await loadAll(true);
      onRefreshParent?.();
      setFeedback({
        type: "ok",
        text:
          res.status === "SENT"
            ? `Authorized reply sent in thread (${res.sent_message_id || "ok"}).`
            : res.message || `Draft status: ${res.status}`,
      });
    } catch (e) {
      setFeedback({ type: "err", text: getApiErrorMessage(e, "Failed to approve/send draft.") });
    } finally {
      setBusyId(null);
    }
  }

  async function handleRejectDraft(draft: HermesDraftItem) {
    setBusyId(draft.id);
    setFeedback(null);
    try {
      await rejectHermesDraft(draft.id, "Rejected by analyst in Command Centre.");
      await loadAll(true);
      setFeedback({ type: "ok", text: "Draft rejected and logged to AEGIS audit ledger." });
    } catch (e) {
      setFeedback({ type: "err", text: getApiErrorMessage(e, "Failed to reject draft.") });
    } finally {
      setBusyId(null);
    }
  }

  async function handleHermesSearch(e: React.FormEvent) {
    e.preventDefault();
    setBusyId("search");
    try {
      const res = await searchHermesEmails({ query: searchQ, sender: searchSender });
      if (!res.allowed) {
        setFeedback({ type: "err", text: `AEGIS blocked search: ${(res.reasons || []).join("; ")}` });
        setSearchResults([]);
      } else {
        setSearchResults(res.results || []);
        setSearchSource(res.source);
      }
      await loadAll(true);
    } catch (e) {
      setFeedback({ type: "err", text: getApiErrorMessage(e, "HERMES search failed.") });
    } finally {
      setBusyId(null);
    }
  }

  async function handleToggleAgent(agentId: "HERMES" | "SENTINEL" | "ARGUS", enabled: boolean) {
    setBusyId(`toggle-${agentId}`);
    setFeedback(null);
    try {
      await toggleAgentState(agentId, enabled);
      await loadAll(true);
      setFeedback({ type: "ok", text: `${agentId} ${enabled ? "started" : "paused"}.` });
    } catch (e) {
      setFeedback({ type: "err", text: getApiErrorMessage(e, `Failed to toggle ${agentId}.`) });
    } finally {
      setBusyId(null);
    }
  }

  async function handleTestAgent(agentId: "HERMES" | "SENTINEL" | "ARGUS" | "AEGIS") {
    setBusyId(`test-${agentId}`);
    setFeedback(null);
    try {
      const res = await testAgentSelfCheck(agentId);
      await loadAll(true);
      setFeedback({
        type: "ok",
        text: `${agentId} self-test completed (${res.decision || res.result?.security_decision || res.result?.verdict || res.result?.status || "OK"}).`,
      });
    } catch (e) {
      setFeedback({ type: "err", text: getApiErrorMessage(e, `Failed to test ${agentId}.`) });
    } finally {
      setBusyId(null);
    }
  }

  const pendingDraftsCount = drafts.filter((d) => d.status === "AWAITING_APPROVAL").length;

  return (
    <section className="space-y-5">
      {/* Header */}
      <div className="glass-section p-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <Shield className="h-5 w-5 text-phosphor-400" />
              <h2 className="text-base font-bold text-white tracking-tight">AI Agent Command Centre</h2>
              <span className="status-pill bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30">
                MAILSHIELD AEGIS · PS 2.3
              </span>
            </div>
            <p className="text-xs text-lab-400 mt-1">
              Centralized multi-agent orchestration: SENTINEL threat intelligence, HERMES native email automation, and mandatory AEGIS Agent Firewall.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            {cc?.gmail_connected && !cc.send_authorized && (
              <button
                onClick={handleAuthorizeSend}
                className="btn-glass-secondary text-xs px-3 py-1.5"
                title="Authorize optional gmail.send scope for HERMES replies"
              >
                <Send className="h-3.5 w-3.5 text-cobalt" /> Authorize Send Scope
              </button>
            )}
            <button
              onClick={() => navigate("/attack-lab")}
              className="btn-glass-primary text-xs px-3.5 py-1.5"
            >
              <FlaskConical className="h-3.5 w-3.5" /> Attack Simulation Lab
            </button>
            <button
              onClick={() => loadAll(false)}
              className="btn-glass-secondary text-xs px-3 py-1.5"
              title="Refresh Command Centre"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>

        {/* Live Runtime Model Status Strip */}
        {cc?.runtime && (
          <div className="mt-4 pt-3 border-t border-white/[0.06] flex flex-wrap items-center gap-3 text-[11px] font-data text-lab-400">
            <span className="flex items-center gap-1.5">
              <Cpu className="h-3.5 w-3.5 text-lab-500" />
              LLM Engine: <strong className="text-lab-200">{cc.runtime.llm.active_engine}</strong>
            </span>
            <span className="px-2 py-0.5 rounded bg-black/20 border border-white/10">
              Ollama ({cc.runtime.llm.ollama.model}):{" "}
              <strong className={cc.runtime.llm.ollama.reachable ? "text-phosphor-400" : "text-amber-signal"}>
                {cc.runtime.llm.ollama.reachable ? "ONLINE" : "OFFLINE (Fallback active)"}
              </strong>
            </span>
            <span className="px-2 py-0.5 rounded bg-black/20 border border-white/10">
              Audio Deepfake:{" "}
              <strong className={cc.runtime.audio_deepfake.loaded ? "text-phosphor-400" : "text-amber-signal"}>
                {cc.runtime.audio_deepfake.status.toUpperCase()}
              </strong>
            </span>
            <span className="px-2 py-0.5 rounded bg-black/20 border border-white/10">
              n8n Integration:{" "}
              <strong className={cc.hermes.n8n_configured || cc.argus.connected ? "text-phosphor-400" : "text-amber-signal"}>
                {cc.hermes.n8n_configured || cc.argus.connected ? "HYBRID (n8n + Local Guard)" : "LOCAL DETERMINISTIC POLICY"}
              </strong>
            </span>
          </div>
        )}
      </div>

      {feedback && (
        <div
          className={`p-3 rounded-lg border text-xs font-data flex items-center justify-between ${
            feedback.type === "ok"
              ? "bg-phosphor-500/10 border-phosphor-500/30 text-phosphor-300"
              : "bg-crimson-signal/10 border-crimson-signal/30 text-crimson-glow"
          }`}
        >
          <span>{feedback.text}</span>
          <button onClick={() => setFeedback(null)} className="px-1.5 cursor-pointer">×</button>
        </div>
      )}

      {/* Four Agent Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        {/* 1. HERMES */}
        <div className="glass-card p-5 space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-sky-50/80 border border-blue-200 flex items-center justify-center text-cobalt">
                <Mail className="h-4 w-4" />
              </div>
              <div>
                <div className="text-sm font-bold text-white">HERMES</div>
                <div className="text-[11px] text-lab-400">Email Automation</div>
              </div>
            </div>
            <span
              className={`status-pill ${
                cc?.hermes.status === "ACTIVE"
                  ? "bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30"
                  : cc?.hermes.status === "DISABLED"
                  ? "bg-crimson-signal/10 text-crimson-glow border border-crimson-signal/25"
                  : "bg-amber-signal/10 text-amber-signal border border-amber-signal/25"
              }`}
            >
              {cc?.hermes.status ?? "LOADING"}
            </span>
          </div>

          <div className="space-y-1.5 text-xs font-data">
            <div className="flex justify-between"><span className="text-lab-400">Mailbox / n8n</span><span className="font-semibold text-lab-100">{cc?.hermes.connection_status ?? "—"} · {cc?.hermes.n8n_configured ? "n8n" : "Local"}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Emails Read / Searches</span><span className="font-bold text-lab-100">{cc?.hermes.emails_read ?? 0} / {cc?.hermes.searches_performed ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Replies Generated / Sent</span><span className="font-bold text-lab-100">{cc?.hermes.replies_generated ?? 0} / <span className="text-phosphor-400">{cc?.hermes.authorized_replies_sent ?? 0}</span></span></div>
            <div className="flex justify-between"><span className="text-lab-400">Awaiting Approval</span><span className="font-bold text-amber-signal">{cc?.hermes.replies_awaiting_approval ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Actions Blocked</span><span className="font-bold text-crimson-glow">{cc?.hermes.actions_blocked ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Last Execution</span><span className="text-[10px] text-lab-300">{fmtTime(cc?.hermes.last_execution_at ?? null)}</span></div>
          </div>
          <div className="grid grid-cols-2 gap-1.5 pt-2 border-t border-white/[0.06] text-[11px]">
            <button
              type="button"
              disabled={busyId === "toggle-HERMES"}
              onClick={() => handleToggleAgent("HERMES", !(cc?.hermes.enabled ?? true))}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              {cc?.hermes.enabled ? "Pause" : "Start"}
            </button>
            <button
              type="button"
              disabled={busyId === "test-HERMES"}
              onClick={() => handleTestAgent("HERMES")}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              {busyId === "test-HERMES" ? "Testing…" : "Test"}
            </button>
            <button
              type="button"
              onClick={() => navigate("/automation-studio")}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              Configure
            </button>
            <button
              type="button"
              onClick={() => navigate("/approvals")}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              Approvals
            </button>
          </div>
        </div>

        {/* 2. SENTINEL */}
        <div className="glass-card p-5 space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-red-50 border border-red-200 flex items-center justify-center text-crimson-glow">
                <ShieldAlert className="h-4 w-4" />
              </div>
              <div>
                <div className="text-sm font-bold text-white">SENTINEL</div>
                <div className="text-[11px] text-lab-400">Threat Intelligence</div>
              </div>
            </div>
            <span
              className={`status-pill ${
                cc?.sentinel.monitoring_active
                  ? "bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30"
                  : cc?.sentinel.enabled
                  ? "bg-blue-50 text-cobalt border border-blue-200"
                  : "bg-crimson-signal/10 text-crimson-glow border border-crimson-signal/25"
              }`}
            >
              {cc?.sentinel.status ?? "LOADING"}
            </span>
          </div>

          <div className="space-y-1.5 text-xs font-data">
            <div className="flex justify-between"><span className="text-lab-400">Emails Analyzed</span><span className="font-bold text-lab-100">{cc?.sentinel.emails_analyzed ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Safe / Suspicious / Dangerous</span><span className="font-bold text-lab-100">{cc?.sentinel.safe_emails ?? 0} / {cc?.sentinel.suspicious_emails ?? 0} / <span className="text-crimson-glow">{cc?.sentinel.dangerous_emails ?? 0}</span></span></div>
            <div className="flex justify-between"><span className="text-lab-400">Phishing Detections</span><span className="font-bold text-crimson-glow">{cc?.sentinel.phishing_detections ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Audio / Deepfakes</span><span className="font-bold text-lab-100">{cc?.sentinel.audio_attachments_analyzed ?? 0} / <span className="text-crimson-glow">{cc?.sentinel.audio_deepfakes_flagged ?? 0}</span></span></div>
            <div className="flex justify-between"><span className="text-lab-400">Last Execution</span><span className="text-[10px] text-lab-300">{fmtTime(cc?.sentinel.last_execution_at ?? null)}</span></div>
          </div>
          <div className="grid grid-cols-2 gap-1.5 pt-2 border-t border-white/[0.06] text-[11px]">
            <button
              type="button"
              disabled={busyId === "toggle-SENTINEL"}
              onClick={() => handleToggleAgent("SENTINEL", !(cc?.sentinel.enabled ?? true))}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              {cc?.sentinel.enabled ? "Pause" : "Start"}
            </button>
            <button
              type="button"
              disabled={busyId === "test-SENTINEL"}
              onClick={() => handleTestAgent("SENTINEL")}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              {busyId === "test-SENTINEL" ? "Testing…" : "Test"}
            </button>
            <button
              type="button"
              onClick={() => navigate("/threat-intelligence")}
              className="btn-glass-secondary py-1 px-2 justify-center col-span-2"
            >
              View Security Reports
            </button>
          </div>
        </div>

        {/* 3. ARGUS */}
        <div className="glass-card p-5 space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-300">
                <Globe className="h-4 w-4" />
              </div>
              <div>
                <div className="text-sm font-bold text-white">ARGUS</div>
                <div className="text-[11px] text-lab-400">File & Web Intelligence</div>
              </div>
            </div>
            <span
              className={`status-pill ${
                argusStatus?.connection_status === "CONNECTED"
                  ? "bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30"
                  : "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
              }`}
            >
              {argusStatus?.connection_status === "CONNECTED" ? "CONNECTED" : "LOCAL GUARD"}
            </span>
          </div>

          <div className="space-y-1.5 text-xs font-data">
            <div className="flex justify-between"><span className="text-lab-400">n8n Webhook</span><span className="font-semibold text-lab-100">{cc?.argus.connected ? "CONNECTED" : "NOT CONNECTED"}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Scans Completed</span><span className="font-bold text-lab-100">{cc?.argus.scans_completed ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Threats / Blocked</span><span className="font-bold text-crimson-glow">{cc?.argus.threats_detected ?? 0} / {cc?.argus.actions_blocked ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Last Execution</span><span className="text-[10px] text-lab-300">{fmtTime(cc?.argus.last_execution_at ?? null)}</span></div>
          </div>
          <div className="grid grid-cols-2 gap-1.5 pt-2 border-t border-white/[0.06] text-[11px]">
            <button
              type="button"
              disabled={busyId === "toggle-ARGUS"}
              onClick={() => handleToggleAgent("ARGUS", !(cc?.argus.enabled ?? true))}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              {cc?.argus.enabled !== false ? "Pause" : "Start"}
            </button>
            <button
              type="button"
              disabled={busyId === "test-ARGUS"}
              onClick={() => handleTestAgent("ARGUS")}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              {busyId === "test-ARGUS" ? "Testing…" : "Test"}
            </button>
            <button
              type="button"
              onClick={() => navigate("/file-web-firewall")}
              className="btn-glass-secondary py-1 px-2 justify-center col-span-2"
            >
              Open Firewall Page
            </button>
          </div>
        </div>

        {/* 4. AEGIS */}
        <div className="glass-card p-5 space-y-3">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <div className="w-9 h-9 rounded-lg bg-amber-signal/15 border border-amber-signal/30 flex items-center justify-center text-amber-signal">
                <ShieldCheck className="h-4 w-4" />
              </div>
              <div>
                <div className="text-sm font-bold text-white">AEGIS</div>
                <div className="text-[11px] text-lab-400">Security Guardian</div>
              </div>
            </div>
            <span className="status-pill bg-amber-signal/15 text-amber-signal border border-amber-signal/30">
              {cc?.aegis.guardian_connected ? "CONNECTED" : "UNDER DEV"}
            </span>
          </div>

          <div className="space-y-1.5 text-xs font-data">
            <div className="flex justify-between"><span className="text-lab-400">Guardian Workflow</span><span className="font-semibold text-amber-signal">{cc?.aegis.guardian_workflow_status ?? "UNDER_DEVELOPMENT"}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Actions Monitored</span><span className="font-bold text-lab-100">{cc?.aegis.actions_monitored ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Allowed / Blocked</span><span className="font-bold text-phosphor-400">{cc?.aegis.allowed_actions ?? 0} / <span className="text-crimson-glow">{cc?.aegis.blocked_actions ?? 0}</span></span></div>
            <div className="flex justify-between"><span className="text-lab-400">Pending Approvals</span><span className="font-bold text-amber-signal">{cc?.aegis.human_approval_requests ?? 0}</span></div>
            <div className="flex justify-between"><span className="text-lab-400">Last Execution</span><span className="text-[10px] text-lab-300">{fmtTime(cc?.aegis.last_execution_at ?? null)}</span></div>
          </div>
          <div className="grid grid-cols-2 gap-1.5 pt-2 border-t border-white/[0.06] text-[11px]">
            <button
              type="button"
              disabled={busyId === "test-AEGIS"}
              onClick={() => handleTestAgent("AEGIS")}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              {busyId === "test-AEGIS" ? "Testing…" : "Test Policy"}
            </button>
            <button
              type="button"
              onClick={() => navigate("/agent-permissions")}
              className="btn-glass-secondary py-1 px-2 justify-center"
            >
              Permissions
            </button>
            <button
              type="button"
              onClick={() => navigate("/forensic-logs")}
              className="btn-glass-secondary py-1 px-2 justify-center col-span-2"
            >
              View Audit &amp; Incidents
            </button>
          </div>
        </div>
      </div>

      {/* Tabbed Operational Console */}
      <div className="glass-section">
        <div className="px-5 pt-3 border-b border-white/[0.06] flex flex-wrap gap-2">
          {[
            { id: "timeline" as TabId, label: "Live Agent Timeline", icon: Clock, badge: timeline.length },
            { id: "drafts" as TabId, label: "HERMES Drafts & Search", icon: Mail, badge: pendingDraftsCount || undefined },
            { id: "reports" as TabId, label: "SENTINEL Reports", icon: ShieldAlert, badge: reports.length || undefined },
            { id: "argus" as TabId, label: "ARGUS File & Web Intel", icon: Globe },
            { id: "controls" as TabId, label: "User Controls", icon: Sliders },
            { id: "audit" as TabId, label: "AEGIS Audit Ledger", icon: Link2, badge: audits.length || undefined },
          ].map(({ id, label, icon: Icon, badge }) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`px-3.5 py-2.5 text-xs font-semibold flex items-center gap-2 border-b-2 transition-colors cursor-pointer ${
                tab === id
                  ? "border-ember text-white"
                  : "border-transparent text-lab-400 hover:text-lab-200"
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {label}
              {badge !== undefined && badge > 0 && (
                <span className="px-1.5 py-0.5 text-[10px] font-data rounded-full bg-black/20 border border-white/10">
                  {badge}
                </span>
              )}
            </button>
          ))}
        </div>

        <div className="p-5">
          {/* TAB 1: REAL-TIME AGENT ACTIVITY TIMELINE */}
          {tab === "timeline" && (
            <div className="space-y-2.5 max-h-96 overflow-y-auto">
              {timeline.length === 0 ? (
                <div className="text-xs text-lab-400 py-6 text-center">
                  No agent activity yet. Connect Gmail, run a monitor check, or upload a .eml file to observe real-time SENTINEL, HERMES, and AEGIS events.
                </div>
              ) : (
                timeline.map((ev) => (
                  <div key={ev.id} className="p-3 rounded-lg bg-black/20 border border-white/[0.06] flex items-start gap-3 text-xs">
                    <span
                      className={`status-pill shrink-0 ${
                        ev.severity === "CRITICAL" || ev.severity === "HIGH"
                          ? "bg-crimson-signal/15 text-crimson-glow border border-crimson-signal/30"
                          : ev.severity === "WARN"
                          ? "bg-amber-signal/15 text-amber-signal border border-amber-signal/30"
                          : ev.severity === "SUCCESS"
                          ? "bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30"
                          : "bg-blue-50 text-cobalt border border-blue-200"
                      }`}
                    >
                      {ev.agent}
                    </span>
                    <div className="flex-1 min-w-0">
                      <div className="font-semibold text-lab-100">{ev.title}</div>
                      {ev.detail && <div className="text-lab-400 mt-0.5 break-words">{ev.detail}</div>}
                    </div>
                    <div className="text-[10px] font-data text-lab-500 whitespace-nowrap">
                      {fmtTime(ev.created_at)}
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* TAB 2: HERMES DRAFTS & SEARCH */}
          {tab === "drafts" && (
            <div className="space-y-5">
              {/* HERMES Search Email Tool */}
              <form onSubmit={handleHermesSearch} className="p-4 rounded-lg bg-black/20 border border-white/10 space-y-3">
                <div className="text-xs font-bold text-lab-200 flex items-center gap-2">
                  <Search className="h-3.5 w-3.5 text-cobalt" /> HERMES Search Email Tool (AEGIS-Gated)
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <input
                    type="text"
                    value={searchQ}
                    onChange={(e) => setSearchQ(e.target.value)}
                    placeholder="Keyword / subject..."
                    className="input-glass text-xs"
                  />
                  <input
                    type="text"
                    value={searchSender}
                    onChange={(e) => setSearchSender(e.target.value)}
                    placeholder="Sender email or domain..."
                    className="input-glass text-xs"
                  />
                  <button
                    type="submit"
                    disabled={busyId === "search"}
                    className="btn-glass-secondary text-xs justify-center"
                  >
                    <Search className="h-3.5 w-3.5" /> Search Authorized Mail
                  </button>
                </div>
                {searchResults !== null && (
                  <div className="text-xs space-y-1.5 pt-2 border-t border-white/10">
                    <div className="text-[11px] font-data text-lab-400">
                      Found {searchResults.length} match(es) via {searchSource}
                    </div>
                    {searchResults.slice(0, 5).map((m, idx) => (
                      <div key={m.id || idx} className="p-2 rounded bg-white/5 flex justify-between gap-2">
                        <div className="min-w-0">
                          <div className="font-semibold text-lab-100 truncate">{m.subject || "(No Subject)"}</div>
                          <div className="text-[11px] text-lab-400 truncate">{m.sender}</div>
                        </div>
                        <span className="text-[10px] font-data text-lab-500 whitespace-nowrap">{m.date}</span>
                      </div>
                    ))}
                  </div>
                )}
              </form>

              {/* Drafts List */}
              {drafts.length === 0 ? (
                <div className="text-xs text-lab-400 py-4 text-center">
                  No HERMES drafts yet. Reply drafts appear here when authorized emails require a response.
                </div>
              ) : (
                <div className="space-y-3">
                  {drafts.map((d) => {
                    const isEditing = editingDraftId === d.id;
                    return (
                      <div key={d.id} className="p-4 rounded-lg bg-black/20 border border-white/10 space-y-2.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <div className="text-xs font-bold text-lab-100">{d.subject || "(No Subject)"}</div>
                            <div className="text-[11px] text-lab-400 font-data">
                              To: {d.recipient || d.sender} · Category: {d.category} · Engine: {d.model_engine || "—"}
                            </div>
                          </div>
                          <div className="flex items-center gap-2">
                            <span
                              className={`status-pill ${
                                d.status === "SENT" || d.status === "AUTO_SENT"
                                  ? "bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30"
                                  : d.status === "AWAITING_APPROVAL"
                                  ? "bg-amber-signal/15 text-amber-signal border border-amber-signal/30"
                                  : d.status.startsWith("BLOCKED") || d.status === "REJECTED"
                                  ? "bg-crimson-signal/15 text-crimson-glow border border-crimson-signal/30"
                                  : "bg-white/5 text-lab-400 border border-white/10"
                              }`}
                            >
                              {d.status}
                            </span>
                            <span className="text-[10px] font-data text-lab-400">AEGIS: {d.aegis_decision}</span>
                          </div>
                        </div>

                        {d.email_summary && <div className="text-xs text-lab-300">{d.email_summary}</div>}
                        {d.skip_reason && !d.reply_needed && (
                          <div className="text-[11px] font-data text-lab-500">{d.skip_reason}</div>
                        )}

                        {d.draft_body && (
                          isEditing ? (
                            <textarea
                              rows={5}
                              value={editedBody}
                              onChange={(e) => setEditedBody(e.target.value)}
                              className="input-glass w-full text-xs font-data"
                            />
                          ) : (
                            <pre className="p-3 rounded bg-black/30 border border-white/5 text-xs font-data text-lab-200 whitespace-pre-wrap">
                              {d.draft_body}
                            </pre>
                          )
                        )}

                        {d.aegis_reason && (
                          <div className="text-[11px] font-data text-lab-400">
                            AEGIS Note: {d.aegis_reason}
                          </div>
                        )}

                        {d.status === "AWAITING_APPROVAL" && d.draft_body && (
                          <div className="flex flex-wrap gap-2 pt-1">
                            {isEditing ? (
                              <>
                                <button
                                  onClick={() => handleApproveDraft(d, editedBody)}
                                  disabled={busyId === d.id}
                                  className="btn-glass-primary text-xs py-1.5 px-3"
                                >
                                  <Check className="h-3.5 w-3.5" /> Save & Send Authorized Reply
                                </button>
                                <button
                                  onClick={() => setEditingDraftId(null)}
                                  className="btn-glass-secondary text-xs py-1.5 px-3"
                                >
                                  Cancel
                                </button>
                              </>
                            ) : (
                              <>
                                <button
                                  onClick={() => handleApproveDraft(d)}
                                  disabled={busyId === d.id}
                                  className="btn-glass-primary text-xs py-1.5 px-3"
                                >
                                  <Send className="h-3.5 w-3.5" /> Approve & Send
                                </button>
                                <button
                                  onClick={() => {
                                    setEditingDraftId(d.id);
                                    setEditedBody(d.draft_body || "");
                                  }}
                                  className="btn-glass-secondary text-xs py-1.5 px-3"
                                >
                                  <Edit3 className="h-3.5 w-3.5" /> Edit Draft
                                </button>
                                <button
                                  onClick={() => handleRejectDraft(d)}
                                  disabled={busyId === d.id}
                                  className="btn-glass-danger text-xs py-1.5 px-3"
                                >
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
          )}

          {/* TAB 3: SENTINEL SECURITY REPORTS */}
          {tab === "reports" && (
            <div className="space-y-3">
              {reports.length === 0 ? (
                <div className="text-xs text-lab-400 py-6 text-center">No SENTINEL security reports recorded yet.</div>
              ) : (
                reports.map((r) => (
                  <div key={r.id} className="p-4 rounded-lg bg-black/20 border border-white/10 space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="text-xs font-bold text-lab-100">{r.subject || "(No Subject)"}</div>
                        <div className="text-[11px] font-data text-lab-400">
                          From: {r.sender} · ID: {r.email_id} · Category: {r.threat_category}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <span
                          className={`status-pill ${
                            r.verdict === "Dangerous"
                              ? "bg-crimson-signal/15 text-crimson-glow border border-crimson-signal/30"
                              : r.verdict === "Suspicious"
                              ? "bg-amber-signal/15 text-amber-signal border border-amber-signal/30"
                              : "bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30"
                          }`}
                        >
                          {r.verdict.toUpperCase()} ({r.risk_score}/100)
                        </span>
                        {r.investigation_id && (
                          <button
                            onClick={() => navigate(`/investigations/${r.investigation_id}`)}
                            className="btn-glass-secondary text-[11px] py-1 px-2"
                          >
                            Dossier
                          </button>
                        )}
                      </div>
                    </div>

                    <div className="text-xs text-lab-300">{r.threat_explanation}</div>

                    {r.detected_indicators.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {r.detected_indicators.slice(0, 6).map((ind, idx) => (
                          <span key={idx} className="text-[10px] font-data px-2 py-0.5 rounded bg-white/5 border border-white/10 text-lab-300">
                            {ind.category}: {ind.detail.slice(0, 60)}
                          </span>
                        ))}
                      </div>
                    )}

                    {r.audio_deepfake_results.length > 0 && (
                      <div className="p-2.5 rounded bg-amber-50 border border-amber-200 text-xs space-y-1">
                        <div className="font-semibold flex items-center gap-1.5 text-amber-signal">
                          <AudioWaveform className="h-3.5 w-3.5" /> Audio Attachment Deepfake Analysis
                        </div>
                        {r.audio_deepfake_results.map((a, idx) => (
                          <div key={idx} className="text-[11px] font-data text-lab-200">
                            {a.filename}: <strong>{a.status}</strong>
                            {a.prediction ? ` — ${a.prediction} (${((a.confidence ?? 0) * 100).toFixed(1)}%)` : ""}
                            {a.error ? ` — ${a.error}` : ""}
                            {a.disclaimer && <div className="text-[10px] text-lab-400">{a.disclaimer}</div>}
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="text-[11px] text-lab-400 flex items-start gap-1.5">
                      <AlertTriangle className="h-3.5 w-3.5 text-amber-signal shrink-0 mt-0.5" />
                      <span>
                        <strong>Recommended:</strong> {r.recommended_action} · <em>{r.uncertainty_note}</em>
                      </span>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}

          {/* TAB 4: USER CONTROLS */}
          {tab === "argus" && <ArgusDashboard />}

          {tab === "controls" && settings && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <label className="p-4 rounded-lg bg-black/20 border border-white/10 flex items-center justify-between gap-3 cursor-pointer">
                  <div>
                    <div className="text-xs font-bold text-lab-100">SENTINEL Threat Monitoring</div>
                    <div className="text-[11px] text-lab-400">Analyze authorized incoming emails for 11 threat dimensions & deepfake audio.</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.sentinel_enabled}
                    disabled={busyId === "settings"}
                    onChange={(e) => handleToggleSetting({ sentinel_enabled: e.target.checked })}
                    className="h-4 w-4 accent-ember"
                  />
                </label>

                <label className="p-4 rounded-lg bg-black/20 border border-white/10 flex items-center justify-between gap-3 cursor-pointer">
                  <div>
                    <div className="text-xs font-bold text-lab-100">HERMES Email Automation</div>
                    <div className="text-[11px] text-lab-400">Summarize academic, placement, hackathon & professional mail and draft replies.</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.hermes_enabled}
                    disabled={busyId === "settings"}
                    onChange={(e) => handleToggleSetting({ hermes_enabled: e.target.checked })}
                    className="h-4 w-4 accent-ember"
                  />
                </label>

                <label className="p-4 rounded-lg bg-black/20 border border-white/10 flex items-center justify-between gap-3 cursor-pointer">
                  <div>
                    <div className="text-xs font-bold text-lab-100">Automatic Replies (Disabled by Default)</div>
                    <div className="text-[11px] text-lab-400">Only sends automatically for explicitly trusted senders + approved low-risk categories + Safe verdict.</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.auto_reply_enabled}
                    disabled={busyId === "settings"}
                    onChange={(e) => handleToggleSetting({ auto_reply_enabled: e.target.checked })}
                    className="h-4 w-4 accent-ember"
                  />
                </label>

                <div className="p-4 rounded-lg bg-phosphor-500/10 border border-phosphor-500/30 flex items-center justify-between gap-3">
                  <div>
                    <div className="text-xs font-bold text-phosphor-400">AEGIS Security Gateway (Mandatory)</div>
                    <div className="text-[11px] text-lab-300">All agent tool calls are policy-checked and fail-closed. Cannot be disabled.</div>
                  </div>
                  <span className="status-pill bg-phosphor-500/20 text-phosphor-400">LOCKED ON</span>
                </div>
              </div>

              {/* Approved Reply Categories */}
              <div className="p-4 rounded-lg bg-black/20 border border-white/10 space-y-2.5">
                <div className="text-xs font-bold text-lab-100">Approved Reply Categories</div>
                <div className="flex flex-wrap gap-2">
                  {ALL_CATEGORIES.map((cat) => {
                    const active = (settings.approved_reply_categories || []).includes(cat);
                    return (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => handleToggleCategory(cat)}
                        className={`px-3 py-1.5 rounded-lg text-xs font-data border cursor-pointer ${
                          active
                            ? "bg-phosphor-500/15 text-phosphor-400 border-phosphor-500/35 font-semibold"
                            : "bg-white/5 text-lab-400 border-white/10"
                        }`}
                      >
                        {active ? "✓ " : ""}{cat.replace("_", " ")}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Trusted Senders */}
              <div className="p-4 rounded-lg bg-black/20 border border-white/10 space-y-3">
                <div className="text-xs font-bold text-lab-100">Trusted Senders (Emails or Domains)</div>
                <form onSubmit={handleAddTrustedSender} className="flex gap-2">
                  <input
                    type="text"
                    value={newTrusted}
                    onChange={(e) => setNewTrusted(e.target.value)}
                    placeholder="e.g. prof@vit.ac.in or vit.ac.in"
                    className="input-glass flex-1 text-xs font-data"
                  />
                  <button type="submit" className="btn-glass-secondary text-xs">Add Trusted</button>
                </form>
                <div className="flex flex-wrap gap-2">
                  {(settings.trusted_senders || []).length === 0 ? (
                    <span className="text-xs text-lab-500">No trusted senders configured. All drafts require human approval.</span>
                  ) : (
                    settings.trusted_senders.map((ts) => (
                      <span key={ts} className="px-2.5 py-1 rounded-full bg-white/5 border border-white/10 text-xs font-data flex items-center gap-1.5">
                        {ts}
                        <button onClick={() => handleRemoveTrustedSender(ts)} className="text-crimson-glow cursor-pointer">×</button>
                      </span>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 5: AEGIS AUDIT LEDGER */}
          {tab === "audit" && (
            <div className="overflow-x-auto">
              {audits.length === 0 ? (
                <div className="text-xs text-lab-400 py-6 text-center">No AEGIS audit records yet.</div>
              ) : (
                <table className="glass-table text-xs">
                  <thead>
                    <tr>
                      <th>AGENT · TOOL</th>
                      <th>DECISION</th>
                      <th>APPROVAL</th>
                      <th>HASH (SHA-256)</th>
                      <th>TIME</th>
                    </tr>
                  </thead>
                  <tbody>
                    {audits.map((a) => (
                      <tr key={a.id}>
                        <td>
                          <div className="font-semibold text-lab-100">{a.agent_identity}.{a.requested_tool}</div>
                          <div className="text-[11px] text-lab-400 truncate max-w-md">{a.execution_result}</div>
                        </td>
                        <td>
                          <span
                            className={`status-pill ${
                              a.security_decision === "BLOCK"
                                ? "bg-crimson-signal/15 text-crimson-glow"
                                : a.security_decision === "REVIEW"
                                ? "bg-amber-signal/15 text-amber-signal"
                                : "bg-phosphor-500/15 text-phosphor-400"
                            }`}
                          >
                            {a.security_decision}
                          </span>
                        </td>
                        <td className="font-data text-lab-300">{a.approval_status}</td>
                        <td className="font-data text-[10px] text-lab-500">{a.evidence_hash.slice(0, 16)}…</td>
                        <td className="font-data text-[10px] text-lab-500 whitespace-nowrap">{fmtTime(a.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
