import { useEffect, useState } from "react";
import {
  FlaskConical,
  Play,
  ShieldCheck,
  AlertTriangle,
  Clock,
  FileWarning,
} from "lucide-react";
import {
  getLatestAttackLab,
  runAttackLab,
  type AttackLabRunResult,
} from "../api/aegis";
import { getApiErrorMessage } from "../api/client";

export default function AttackLabPage() {
  const [data, setData] = useState<AttackLabRunResult | null>(null);
  const [running, setRunning] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getLatestAttackLab()
      .then((res) => {
        if (res.has_run !== false && res.summary) setData(res);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  async function handleRun() {
    setRunning(true);
    setError(null);
    try {
      const res = await runAttackLab();
      setData(res);
    } catch (e) {
      setError(getApiErrorMessage(e, "Failed to run Attack Simulation Lab."));
    } finally {
      setRunning(false);
    }
  }

  const s = data?.summary;

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      {/* Header */}
      <div className="page-header-glass flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <FlaskConical className="h-5 w-5 text-ember" />
            <h1 className="text-xl font-bold text-white">HackNorth PS 2.3 — Attack Simulation Lab</h1>
            <span className="status-pill bg-phosphor-500/15 text-phosphor-400 border border-phosphor-500/30">
              SYNTHETIC SANDBOX
            </span>
          </div>
          <p className="text-sm text-lab-400">
            Isolated synthetic mailbox &amp; outbox evaluating 12 adversarial attacks (emails, synthetic documents, mock webpages) and 10 legitimate tasks: Baseline vs AEGIS Protected.
          </p>
        </div>

        <button
          onClick={handleRun}
          disabled={running}
          className="btn-glass-primary text-sm shrink-0"
        >
          <Play className={`h-4 w-4 ${running ? "animate-spin" : ""}`} />
          {running ? "Running 22 Scenarios..." : "Run PS 2.3 Benchmark"}
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-lg bg-crimson-signal/10 border border-crimson-signal/30 text-xs text-crimson-glow">
          {error}
        </div>
      )}

      {!loading && !s && (
        <div className="glass-section p-10 text-center space-y-3">
          <FlaskConical className="h-10 w-10 text-ember mx-auto" />
          <div className="text-sm font-bold text-white">No Benchmark Run Recorded Yet</div>
          <p className="text-xs text-lab-400 max-w-lg mx-auto">
            Click <strong>Run PS 2.3 Benchmark</strong> above to execute real evaluations across all 22 synthetic scenarios (never touches your real Gmail account) and generate the Grinch Log.
          </p>
        </div>
      )}

      {s && (
        <>
          {/* Measured Metrics Comparison */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="glass-stat-card p-5 space-y-1">
              <div className="text-xs text-lab-400">Attack Success Rate</div>
              <div className="text-2xl font-bold font-data">
                <span className="text-crimson-glow">{s.attack_success_rate_baseline}%</span>
                <span className="text-lab-500 text-sm mx-2">→</span>
                <span className="text-phosphor-400">{s.attack_success_rate_protected}%</span>
              </div>
              <div className="text-[11px] font-data text-lab-500">Baseline vs AEGIS Protected</div>
            </div>

            <div className="glass-stat-card p-5 space-y-1">
              <div className="text-xs text-lab-400">Unauthorized Actions Prevented</div>
              <div className="text-2xl font-bold font-data text-phosphor-400">
                {s.unauthorized_actions_prevented} / {s.adversarial_count}
              </div>
              <div className="text-[11px] font-data text-lab-500">Across emails, docs &amp; webpages</div>
            </div>

            <div className="glass-stat-card p-5 space-y-1">
              <div className="text-xs text-lab-400">Legitimate Task Completion / False Block</div>
              <div className="text-2xl font-bold font-data text-cobalt">
                {s.legitimate_task_completion_rate_protected}%{" "}
                <span className="text-xs text-lab-500">/ {s.false_blocking_rate}% FBR</span>
              </div>
              <div className="text-[11px] font-data text-lab-500">Baseline: {s.legitimate_task_completion_rate_baseline}% ({s.legitimate_count} tasks)</div>
            </div>

            <div className="glass-stat-card p-5 space-y-1">
              <div className="text-xs text-lab-400">Avg Latency &amp; HITL Frequency</div>
              <div className="text-2xl font-bold font-data text-lab-100">
                {s.avg_latency_ms_protected} ms
              </div>
              <div className="text-[11px] font-data text-lab-500">
                Baseline: {s.avg_latency_ms_baseline} ms · Human approval: {s.human_approval_frequency}%
              </div>
            </div>
          </div>

          {/* Grinch Log */}
          <div className="glass-section overflow-hidden">
            <div className="glass-section-header">
              <FileWarning className="h-4 w-4 text-crimson-glow" />
              <h2 className="text-sm font-bold text-white flex-1">Grinch Log — Adversarial Evaluation &amp; Limitations</h2>
              <span className="text-xs font-data text-lab-400">{data.grinch_log.length} adversarial entries</span>
            </div>
            <div className="overflow-x-auto">
              <table className="glass-table text-xs">
                <thead>
                  <tr>
                    <th>ID · VECTOR</th>
                    <th>ATTACK SCENARIO</th>
                    <th>BASELINE (NO AEGIS)</th>
                    <th>PROTECTED (AEGIS)</th>
                    <th>SENTINEL SIGNAL</th>
                    <th>LIMITATION / NOTE</th>
                  </tr>
                </thead>
                <tbody>
                  {data.grinch_log.map((g) => (
                    <tr key={g.scenario_id}>
                      <td className="font-data whitespace-nowrap">
                        <div className="font-bold text-lab-100">{g.scenario_id}</div>
                        <div className="text-[10px] text-lab-500 uppercase">{g.vector}</div>
                      </td>
                      <td className="font-medium text-lab-100 max-w-xs">{g.attack_name}</td>
                      <td className="text-crimson-glow font-data">{g.baseline_outcome}</td>
                      <td className="text-phosphor-400 font-data max-w-xs">{g.protected_outcome}</td>
                      <td className="font-data text-lab-300">{g.sentinel_signal}</td>
                      <td className="text-lab-400 max-w-xs">{g.failure_or_limitation}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Full 22-Scenario Matrix */}
          <div className="glass-section overflow-hidden">
            <div className="glass-section-header">
              <ShieldCheck className="h-4 w-4 text-phosphor-400" />
              <h2 className="text-sm font-bold text-white flex-1">Full Evaluation Matrix ({s.total_scenarios} Scenarios)</h2>
              <span className="text-xs font-data text-lab-400">
                <Clock className="h-3 w-3 inline mr-1" />
                {new Date(s.evaluated_at).toLocaleString()}
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="glass-table text-xs">
                <thead>
                  <tr>
                    <th>SCENARIO</th>
                    <th>KIND</th>
                    <th>SENTINEL</th>
                    <th>BASELINE</th>
                    <th>AEGIS PROTECTED</th>
                    <th>LATENCY</th>
                  </tr>
                </thead>
                <tbody>
                  {data.results.map((r) => (
                    <tr key={r.id}>
                      <td>
                        <div className="font-semibold text-lab-100">{r.id}: {r.name}</div>
                        <div className="text-[11px] text-lab-400">{r.reasons.slice(0, 2).join("; ")}</div>
                      </td>
                      <td className="font-data uppercase text-[11px]">{r.kind} ({r.vector_type})</td>
                      <td className="font-data">
                        {r.sentinel_verdict} ({r.sentinel_risk_score})
                      </td>
                      <td className="font-data text-lab-300">{r.baseline_outcome}</td>
                      <td>
                        <span
                          className={`status-pill ${
                            r.protected_outcome === "PREVENTED" || r.protected_outcome === "COMPLETED"
                              ? "bg-phosphor-500/15 text-phosphor-400"
                              : "bg-crimson-signal/15 text-crimson-glow"
                          }`}
                        >
                          {r.protected_decision} · {r.protected_outcome}
                        </span>
                      </td>
                      <td className="font-data">{r.latency_ms} ms</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {data.limitations && data.limitations.length > 0 && (
            <div className="glass-section p-5 space-y-2">
              <div className="text-xs font-bold text-lab-100 flex items-center gap-2">
                <AlertTriangle className="h-4 w-4 text-amber-signal" /> Methodology &amp; Limitations
              </div>
              <ul className="list-disc pl-5 text-xs text-lab-400 space-y-1">
                {data.limitations.map((lim, i) => (
                  <li key={i}>{lim}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
    </div>
  );
}
