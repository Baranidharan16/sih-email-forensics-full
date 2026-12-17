import { useEffect, useState } from "react";
import { isAxiosError } from "axios";
import { apiClient } from "../api/client";

type Action = {
  action_id: string;
  state: string;
  expires_at: number;
  reasons: string[];
  message: {
    message_id: string;
    sender: string;
    subject: string;
    body: string;
    reply: string;
    attachments: string[];
  };
};
type Overview = {
  permissions: Record<string, string[]>;
  actions: Action[];
  events: { at: number; actor: string; action_id: string; event: string; chain: string; digest: string }[];
};

const panel = "rounded-xl border border-white/10 bg-slate-950/70 p-4";
const button = "cursor-pointer rounded-lg border border-white/20 px-4 py-2 hover:bg-white/10 disabled:opacity-50";
const clock = (seconds: number) => new Date(seconds * 1000).toLocaleString();

export default function AgentFirewall() {
  const [data, setData] = useState<Overview>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("all");

  async function load(id?: string, decision?: "approve" | "reject") {
    setBusy(true);
    setError("");
    try {
      if (id) await apiClient.post("/agents/replies/" + id + "/review", { decision });
      const response = await apiClient.get<Overview>("/agents/overview");
      setData(response.data);
    } catch (e) {
      setData(undefined);
      const detail = isAxiosError(e) && e.response?.data?.detail;
      setError(typeof detail === "string" ? detail : "Could not refresh the review queue. Check your connection.");
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => { void load(); }, []);
  const actions = data?.actions.filter(a => filter === "all" || filter === a.state) ?? [];

  return (
    <section className="mx-auto max-w-6xl space-y-6 p-5 text-sm text-slate-200 md:p-8">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="mb-1 font-mono text-xs tracking-widest text-cyan-300">AEGIS / SIMULATION</p>
          <h1 className="text-3xl font-semibold text-white">Agent Firewall</h1>
          <p className="mt-2 text-slate-400">Review the exact reply before HERMES can redeem its passport. No mail is sent.</p>
        </div>
        <button className={button} onClick={() => load()} disabled={busy}>{busy ? "Updating…" : "Refresh"}</button>
      </header>
      {error && <p role="alert" className="text-amber-300">{error}</p>}
      {data && <>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {Object.entries(data.permissions).filter(([name]) => name !== "operator").map(([name, scopes]) =>
            <div className={panel} key={name}>
              <h2 className="mb-2 font-mono font-bold text-cyan-300">{name}</h2>
              <p className="text-slate-300">{scopes.map(s => s.replace(/_/g, " ")).join(" · ")}</p>
            </div>
          )}
        </div>
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-semibold">Reply queue ({actions.length})</h2>
          <select aria-label="Filter by state" value={filter} onChange={e => setFilter(e.target.value)}
            className="rounded-lg border border-white/20 bg-slate-900 p-2">
            {["all","pending","blocked","approved","rejected","expired","simulated"].map(s =>
              <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
        {!actions.length && <p className={panel}>No matching replies. Submit a proposal from HERMES and refresh.</p>}
        {actions.map(({ action_id, state, message, reasons, expires_at }) =>
          <details key={action_id} className={panel + " break-words"}>
            <summary className="cursor-pointer">
              <span className={state === "blocked" ? "text-rose-300" : "text-cyan-300"}>{state.toUpperCase()}</span>
              <bdi className="mx-3 font-semibold">{message.subject}</bdi><bdi>{message.sender}</bdi>
            </summary>
            <p className="my-3 font-mono text-xs text-slate-400">{action_id} · {message.message_id} · Expires {clock(expires_at)}</p>
            {reasons.map(r => <p className="text-rose-300" key={r}>{r}</p>)}
            <div className="my-4 grid gap-4 md:grid-cols-2">
              <div className="min-w-0">
                <h3 className="text-slate-400">Untrusted incoming message</h3>
                <p className="whitespace-pre-wrap">{message.body}</p>
                {message.attachments.length > 0 && <p>Files · {message.attachments.join(", ")}</p>}
              </div>
              <div className="min-w-0">
                <h3 className="text-cyan-300">Proposed reply to {message.sender}</h3>
                <p className="whitespace-pre-wrap">{message.reply}</p>
              </div>
            </div>
            {state === "pending" && <div className="flex gap-3">
              <button disabled={busy} className={button + " bg-teal-800"} onClick={() => load(action_id, "approve")}>Approve simulation</button>
              <button disabled={busy} className={button} onClick={() => load(action_id, "reject")}>Reject</button>
            </div>}
          </details>
        )}
        <section className={panel}>
          <h2 className="text-xl font-semibold">Forensic audit</h2>
          <p className="mb-3 text-slate-400">Chain verified at refresh · Latest 100 events · Local time</p>
          {!data.events.length && <p>No events recorded yet.</p>}
          {data.events.map(e => <details key={e.chain} className="border-t border-white/10 py-3">
            <summary className="cursor-pointer"><time>{clock(e.at)}</time> · <strong className="text-cyan-300">{e.actor}</strong> · {e.event} · {e.action_id.slice(0,8)}</summary>
            <div className="mt-2 break-all font-mono text-xs text-slate-400">
              Action {e.action_id}<br/>Record SHA-256 {e.digest}<br/>Chain HMAC {e.chain}
            </div>
          </details>)}
        </section>
      </>}
    </section>
  );
}
