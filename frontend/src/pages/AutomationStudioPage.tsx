import { useEffect, useState } from "react";
import {
  Wand2,
  Plus,
  Trash2,
  CheckCircle2,
  ShieldCheck,
  UserCheck,
  Sparkles,
  Pause,
  Play,
  AlertTriangle,
} from "lucide-react";
import {
  createAutomationRule,
  createTrustedContact,
  deleteAutomationRule,
  deleteTrustedContact,
  getAutomationRules,
  getTrustedContacts,
  parseNaturalLanguageRule,
  toggleAutomationRule,
  type AutomationRule,
  type TrustedContact,
} from "../api/aegis";
import { getApiErrorMessage } from "../api/client";

const SENDER_CATEGORIES = [
  "HOD",
  "HR",
  "Faculty",
  "Placement officer",
  "Manager",
  "Customer",
  "Family",
  "Custom contact",
];

const AVAILABLE_ACTIONS = [
  { id: "read_email", label: "Read email" },
  { id: "summarize_email", label: "Summarize email" },
  { id: "notify_user", label: "Notify user" },
  { id: "generate_reply", label: "Generate reply" },
  { id: "request_approval", label: "Request approval" },
  { id: "send_approved_reply", label: "Send approved reply" },
  { id: "ignore_email", label: "Ignore email" },
  { id: "flag_suspicious", label: "Flag suspicious email" },
  { id: "request_sentinel", label: "Request SENTINEL analysis" },
  { id: "request_argus", label: "Request ARGUS analysis" },
];

export default function AutomationStudioPage() {
  const [rules, setRules] = useState<AutomationRule[]>([]);
  const [contacts, setContacts] = useState<TrustedContact[]>([]);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  // Natural Language Builder state
  const [nlText, setNlText] = useState("");
  const [nlParsing, setNlParsing] = useState(false);
  const [nlPreview, setNlPreview] = useState<AutomationRule | null>(null);

  // Structured No-Code Rule Builder state
  const [name, setName] = useState("");
  const [senderName, setSenderName] = useState("");
  const [senderAddr, setSenderAddr] = useState("");
  const [senderCategory, setSenderCategory] = useState("HOD");
  const [keywordsStr, setKeywordsStr] = useState("");
  const [conditionsStr, setConditionsStr] = useState("");
  const [triggerType, setTriggerType] = useState<"new_email" | "manual" | "scheduled">("new_email");
  const [actions, setActions] = useState<string[]>(["read_email", "summarize_email", "generate_reply", "request_approval", "request_sentinel"]);
  const [approvalPolicy, setApprovalPolicy] = useState<"require_approval" | "draft_only" | "no_reply" | "auto_send_if_trusted">("require_approval");
  const [schedule, setSchedule] = useState<"realtime" | "hourly" | "daily" | "manual">("realtime");
  const [priority, setPriority] = useState(10);

  // Trusted Contact state
  const [cName, setCName] = useState("");
  const [cEmail, setCEmail] = useState("");
  const [cCat, setCCat] = useState("HOD");

  async function loadAll() {
    setLoading(true);
    try {
      const [rRes, cRes] = await Promise.all([getAutomationRules(), getTrustedContacts()]);
      setRules(rRes.rules || []);
      setContacts(cRes || []);
    } catch (e) {
      setMsg({ ok: false, text: getApiErrorMessage(e, "Failed to load Automation Studio data.") });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAll();
  }, []);

  function applyTemplate(tpl: "hod" | "hr" | "newsletter") {
    if (tpl === "hod") {
      setName("HOD Email Assistant");
      setSenderCategory("HOD");
      setKeywordsStr("project, report, meeting, submission");
      setConditionsStr("");
      setActions(["read_email", "summarize_email", "generate_reply", "request_approval", "request_sentinel"]);
      setApprovalPolicy("require_approval");
      setPriority(5);
    } else if (tpl === "hr") {
      setName("HR Interview Assistant");
      setSenderCategory("HR");
      setKeywordsStr("interview, recruitment, placement, internship");
      setConditionsStr("");
      setActions(["read_email", "summarize_email", "notify_user", "generate_reply", "request_approval", "request_sentinel"]);
      setApprovalPolicy("require_approval");
      setPriority(5);
    } else {
      setName("Newsletter Filter");
      setSenderCategory("Custom contact");
      setKeywordsStr("newsletter, digest");
      setConditionsStr("newsletter_or_automated");
      setActions(["read_email", "ignore_email"]);
      setApprovalPolicy("no_reply");
      setPriority(20);
    }
  }

  function toggleAction(id: string) {
    setActions((prev) => (prev.includes(id) ? prev.filter((a) => a !== id) : [...prev, id]));
  }

  async function handleCreateRule(e: React.FormEvent) {
    e.preventDefault();
    setMsg(null);
    try {
      await createAutomationRule({
        name,
        rule_type: "structured",
        priority,
        sender_name: senderName,
        sender_address_or_domain: senderAddr,
        sender_category: senderCategory,
        subject_keywords: keywordsStr.split(",").map((s) => s.trim()).filter(Boolean),
        content_conditions: conditionsStr.split(",").map((s) => s.trim()).filter(Boolean),
        trigger_type: triggerType,
        permitted_actions: actions,
        approval_policy: approvalPolicy,
        schedule,
        enabled: true,
      });
      setName("");
      setSenderName("");
      setSenderAddr("");
      setKeywordsStr("");
      setConditionsStr("");
      setMsg({ ok: true, text: "Automation rule saved and activated." });
      await loadAll();
    } catch (e) {
      setMsg({ ok: false, text: getApiErrorMessage(e, "Could not create rule.") });
    }
  }

  async function handleParseNL(e: React.FormEvent) {
    e.preventDefault();
    if (!nlText.trim()) return;
    setNlParsing(true);
    setMsg(null);
    try {
      const preview = await parseNaturalLanguageRule(nlText.trim());
      setNlPreview(preview);
    } catch (e) {
      setMsg({ ok: false, text: getApiErrorMessage(e, "Failed to parse natural language instruction.") });
    } finally {
      setNlParsing(false);
    }
  }

  async function handleActivateNlPreview() {
    if (!nlPreview) return;
    try {
      await createAutomationRule({
        ...nlPreview,
        rule_type: "natural_language",
        nl_instruction: nlText.trim(),
        enabled: true,
      });
      setNlPreview(null);
      setNlText("");
      setMsg({ ok: true, text: "Natural-language automation rule confirmed and activated." });
      await loadAll();
    } catch (e) {
      setMsg({ ok: false, text: getApiErrorMessage(e, "Failed to activate parsed rule.") });
    }
  }

  async function handleAddContact(e: React.FormEvent) {
    e.preventDefault();
    try {
      await createTrustedContact({ display_name: cName, email_or_domain: cEmail, category: cCat, verified: true });
      setCName("");
      setCEmail("");
      setMsg({ ok: true, text: "Verified contact saved." });
      await loadAll();
    } catch (e) {
      setMsg({ ok: false, text: getApiErrorMessage(e, "Failed to add contact.") });
    }
  }

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      <div className="page-header-glass flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <Wand2 className="h-5 w-5 text-phosphor-400" />
            <h1 className="text-xl font-bold text-white">Automation Studio</h1>
            <span className="status-pill bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30">
              HERMES NO-CODE RULES
            </span>
          </div>
          <p className="text-sm text-lab-400">
            Define deterministic email automation rules, bind verified sender categories, or build rules from natural language with mandatory human-approval controls.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => applyTemplate("hod")} className="btn-glass-secondary text-xs">HOD Template</button>
          <button type="button" onClick={() => applyTemplate("hr")} className="btn-glass-secondary text-xs">HR Interview Template</button>
          <button type="button" onClick={() => applyTemplate("newsletter")} className="btn-glass-secondary text-xs">Newsletter Filter</button>
        </div>
      </div>

      {msg && (
        <div className={`p-3 rounded-lg border text-xs font-data ${msg.ok ? "bg-phosphor-500/10 border-phosphor-500/30 text-phosphor-300" : "bg-crimson-signal/10 border-crimson-signal/30 text-crimson-glow"}`}>
          {msg.text}
        </div>
      )}

      {/* Natural Language Automation Builder */}
      <div className="glass-section p-5 space-y-4">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-phosphor-400" />
          <h2 className="text-sm font-bold text-white">Natural Language Automation Builder</h2>
        </div>
        <p className="text-xs text-lab-400">
          Authenticated user instructions are stored separately from untrusted email content. Rules are previewed for your confirmation before activation, and the AI never invents your availability or enables unapproved auto-sending.
        </p>
        <form onSubmit={handleParseNL} className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            value={nlText}
            onChange={(e) => setNlText(e.target.value)}
            placeholder='e.g. "Whenever my HOD sends an email, summarize it and prepare a professional reply. Ask me before sending."'
            className="input-glass flex-1 text-xs"
          />
          <button type="submit" disabled={nlParsing} className="btn-glass-primary text-xs shrink-0">
            <Sparkles className="h-3.5 w-3.5" /> {nlParsing ? "Parsing…" : "Generate Rule Preview"}
          </button>
        </form>

        {nlPreview && (
          <div className="p-4 rounded-xl bg-black/30 border border-phosphor-500/30 space-y-3">
            <div className="flex items-center justify-between">
              <div className="text-xs font-bold text-phosphor-400">Preview Generated Rule (Inactive until you confirm)</div>
              <span className="text-[10px] font-data text-lab-400">Engine: {nlPreview.parser_engine}</span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-data">
              <div><span className="text-lab-500">Rule Name:</span> <strong className="text-white">{nlPreview.name}</strong></div>
              <div><span className="text-lab-500">Sender Category:</span> <strong className="text-cyan-300">{nlPreview.sender_category}</strong></div>
              <div><span className="text-lab-500">Approval Policy:</span> <strong className="text-amber-signal">{nlPreview.approval_policy}</strong></div>
              <div><span className="text-lab-500">Keywords:</span> {nlPreview.subject_keywords.join(", ") || "none"}</div>
              <div className="md:col-span-2"><span className="text-lab-500">Permitted Actions:</span> {nlPreview.permitted_actions.join(", ")}</div>
            </div>
            {nlPreview.safety_notes?.map((n, i) => (
              <div key={i} className="text-[11px] text-amber-signal flex items-center gap-1.5">
                <AlertTriangle className="h-3.5 w-3.5 shrink-0" /> {n}
              </div>
            ))}
            <div className="flex gap-2">
              <button type="button" onClick={handleActivateNlPreview} className="btn-glass-primary text-xs">
                <CheckCircle2 className="h-3.5 w-3.5" /> Confirm &amp; Activate Rule
              </button>
              <button type="button" onClick={() => setNlPreview(null)} className="btn-glass-secondary text-xs">Discard</button>
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Structured No-Code Rule Builder */}
        <form onSubmit={handleCreateRule} className="lg:col-span-2 glass-section p-5 space-y-4">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <Plus className="h-4 w-4 text-cobalt" /> Create No-Code Automation Rule
          </h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <label className="space-y-1">
              <span className="text-lab-400">Rule Name *</span>
              <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. HOD Email Assistant" className="input-glass w-full" />
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Sender Category (requires verified contact)</span>
              <select value={senderCategory} onChange={(e) => setSenderCategory(e.target.value)} className="input-glass w-full bg-lab-900">
                {SENDER_CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Sender Name</span>
              <input value={senderName} onChange={(e) => setSenderName(e.target.value)} placeholder="e.g. Prof. Rao" className="input-glass w-full" />
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Sender Email or Domain</span>
              <input value={senderAddr} onChange={(e) => setSenderAddr(e.target.value)} placeholder="e.g. hod.cse@vit.ac.in or vit.ac.in" className="input-glass w-full font-data" />
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Subject Keywords (comma-separated)</span>
              <input value={keywordsStr} onChange={(e) => setKeywordsStr(e.target.value)} placeholder="interview, recruitment, internship" className="input-glass w-full" />
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Content Conditions</span>
              <input value={conditionsStr} onChange={(e) => setConditionsStr(e.target.value)} placeholder="newsletter_or_automated" className="input-glass w-full" />
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Trigger Type</span>
              <select value={triggerType} onChange={(e) => setTriggerType(e.target.value as any)} className="input-glass w-full bg-lab-900">
                <option value="new_email">New email received</option>
                <option value="scheduled">Scheduled sweep</option>
                <option value="manual">Manual trigger</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Approval Policy</span>
              <select value={approvalPolicy} onChange={(e) => setApprovalPolicy(e.target.value as any)} className="input-glass w-full bg-lab-900">
                <option value="require_approval">Require human approval</option>
                <option value="draft_only">Draft only (never send)</option>
                <option value="no_reply">Do not send replies</option>
                <option value="auto_send_if_trusted">Auto-send only if AEGIS + Trusted allows</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Schedule</span>
              <select value={schedule} onChange={(e) => setSchedule(e.target.value as any)} className="input-glass w-full bg-lab-900">
                <option value="realtime">Real-time</option>
                <option value="hourly">Hourly</option>
                <option value="daily">Daily</option>
                <option value="manual">Manual</option>
              </select>
            </label>
            <label className="space-y-1">
              <span className="text-lab-400">Priority (1 = highest)</span>
              <input type="number" min={1} max={100} value={priority} onChange={(e) => setPriority(Number(e.target.value))} className="input-glass w-full" />
            </label>
          </div>

          <div>
            <div className="text-xs text-lab-400 mb-2">Permitted Actions</div>
            <div className="flex flex-wrap gap-2">
              {AVAILABLE_ACTIONS.map((a) => {
                const on = actions.includes(a.id);
                return (
                  <button
                    key={a.id}
                    type="button"
                    onClick={() => toggleAction(a.id)}
                    className={`px-2.5 py-1 rounded-lg text-xs border cursor-pointer ${
                      on ? "bg-phosphor-500/15 text-phosphor-400 border-phosphor-500/35" : "bg-white/5 text-lab-400 border-white/10"
                    }`}
                  >
                    {on ? "✓ " : ""}{a.label}
                  </button>
                );
              })}
            </div>
          </div>

          <button type="submit" className="btn-glass-primary text-xs">
            <Plus className="h-3.5 w-3.5" /> Save Automation Rule
          </button>
        </form>

        {/* Verified Sender Contacts */}
        <div className="glass-section p-5 space-y-4">
          <h2 className="text-sm font-bold text-white flex items-center gap-2">
            <UserCheck className="h-4 w-4 text-phosphor-400" /> Verified Sender Contacts
          </h2>
          <p className="text-[11px] text-lab-400">
            MailShield never trusts an email claiming to be from an HOD or HR department unless its address or domain is registered here.
          </p>
          <form onSubmit={handleAddContact} className="space-y-2.5 text-xs">
            <input required value={cName} onChange={(e) => setCName(e.target.value)} placeholder="Contact name (e.g. Dr. Ramesh)" className="input-glass w-full" />
            <input required value={cEmail} onChange={(e) => setCEmail(e.target.value)} placeholder="Email or domain (e.g. hod.cse@vit.ac.in)" className="input-glass w-full font-data" />
            <select value={cCat} onChange={(e) => setCCat(e.target.value)} className="input-glass w-full bg-lab-900">
              {SENDER_CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
            <button type="submit" className="btn-glass-secondary w-full justify-center text-xs">
              <ShieldCheck className="h-3.5 w-3.5 text-phosphor-400" /> Add Verified Contact
            </button>
          </form>

          <div className="space-y-2 max-h-64 overflow-y-auto pt-2 border-t border-white/10">
            {contacts.length === 0 ? (
              <div className="text-xs text-lab-500">No verified contacts configured yet.</div>
            ) : (
              contacts.map((c) => (
                <div key={c.id} className="p-2.5 rounded-lg bg-black/25 border border-white/10 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-semibold text-white truncate">{c.display_name} <span className="text-[10px] text-cyan-300">[{c.category}]</span></div>
                    <div className="text-[11px] font-data text-lab-400 truncate">{c.email_or_domain}</div>
                  </div>
                  <button type="button" onClick={() => deleteTrustedContact(c.id).then(loadAll)} className="text-crimson-glow cursor-pointer p-1">
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Configured Automation Rules */}
      <div className="glass-section p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-white">Active &amp; Saved Automation Rules ({rules.length})</h2>
          <span className="text-[11px] text-lab-400">Sorted by priority (most restrictive policy wins on conflict)</span>
        </div>
        {loading ? (
          <div className="text-xs text-lab-400">Loading rules…</div>
        ) : rules.length === 0 ? (
          <div className="text-xs text-lab-400 py-4 text-center">No automation rules yet. Use a template, the no-code form, or the Natural Language Builder above.</div>
        ) : (
          <div className="space-y-2.5">
            {rules.map((r) => (
              <div key={r.id} className="p-4 rounded-xl bg-black/25 border border-white/10 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-[10px] font-data px-2 py-0.5 rounded bg-white/10 text-lab-300">P{r.priority}</span>
                    <span className="text-sm font-bold text-white">{r.name}</span>
                    <span className="status-pill bg-cyan-500/15 text-cyan-300">{r.sender_category}</span>
                    <span className={`status-pill ${r.enabled ? "bg-phosphor-500/15 text-phosphor-400" : "bg-white/10 text-lab-500"}`}>
                      {r.enabled ? "ENABLED" : "PAUSED"}
                    </span>
                    <span className="text-[10px] font-data text-amber-signal">{r.approval_policy}</span>
                  </div>
                  {r.nl_instruction && <div className="text-[11px] text-purple-300 italic">NL: “{r.nl_instruction}”</div>}
                  <div className="text-xs font-data text-lab-400">
                    Sender: {r.sender_address_or_domain || "via verified category"} · Keywords: {r.subject_keywords.join(", ") || "any"} · Actions: {r.permitted_actions.join(", ")}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => toggleAutomationRule(r.id, !r.enabled).then(loadAll)}
                    className="btn-glass-secondary text-xs py-1 px-2.5"
                  >
                    {r.enabled ? <><Pause className="h-3.5 w-3.5" /> Pause</> : <><Play className="h-3.5 w-3.5" /> Enable</>}
                  </button>
                  <button
                    type="button"
                    onClick={() => deleteAutomationRule(r.id).then(loadAll)}
                    className="btn-glass-danger text-xs py-1 px-2.5"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
