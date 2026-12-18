import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ShieldAlert, AudioWaveform, RefreshCw, Upload, AlertTriangle } from "lucide-react";
import { getCommandCentre, getSentinelReports, type CommandCentreData, type SentinelReportItem } from "../api/aegis";
import { apiClient, getApiErrorMessage } from "../api/client";

export default function ThreatIntelligencePage() {
  const navigate = useNavigate();
  const [reports, setReports] = useState<SentinelReportItem[]>([]);
  const [cc, setCc] = useState<CommandCentreData | null>(null);
  const [loading, setLoading] = useState(true);

  // Audio deepfake quick scan
  const [audioFile, setAudioFile] = useState<File | null>(null);
  const [audioRes, setAudioRes] = useState<any>(null);
  const [audioErr, setAudioErr] = useState("");
  const [audioBusy, setAudioBusy] = useState(false);

  async function load() {
    setLoading(true);
    try {
      const [r, c] = await Promise.all([getSentinelReports(40), getCommandCentre()]);
      setReports(r);
      setCc(c);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function handleAudioScan(e: React.FormEvent) {
    e.preventDefault();
    if (!audioFile) return;
    setAudioBusy(true);
    setAudioErr("");
    setAudioRes(null);
    try {
      const form = new FormData();
      form.append("file", audioFile);
      const { data } = await apiClient.post("/audio-deepfake/predict", form, {
        headers: { "Content-Type": "multipart/form-data" },
      });
      setAudioRes(data);
    } catch (err) {
      setAudioErr(getApiErrorMessage(err, "Audio deepfake service unavailable or rejected file."));
    } finally {
      setAudioBusy(false);
    }
  }

  return (
    <div className="p-6 md:p-8 max-w-7xl space-y-6 animate-fade-in">
      <div className="page-header-glass flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5 mb-1">
            <ShieldAlert className="h-5 w-5 text-crimson-glow" />
            <h1 className="text-xl font-bold text-white">Threat Intelligence (SENTINEL)</h1>
            <span className="status-pill bg-crimson-signal/15 text-crimson-glow border border-crimson-signal/30">READ-ONLY INTELLIGENCE</span>
          </div>
          <p className="text-sm text-lab-400">
            Preserves MailShield ML/NLP models, SPF/DKIM/DMARC forensics, Qwen/Ollama reasoning, and audio deepfake detection. SENTINEL never sends emails or modifies user data.
          </p>
        </div>
        <button onClick={load} className="btn-glass-secondary text-xs">
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} /> Refresh
        </button>
      </div>

      {/* Audio Deepfake Detection Card */}
      <div className="glass-section p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AudioWaveform className="h-4 w-4 text-amber-signal" />
            <h2 className="text-sm font-bold text-white">Audio Deepfake Detection Service</h2>
          </div>
          <span className="text-xs font-data text-lab-400">
            Status: <strong className="text-lab-200">{cc?.runtime.audio_deepfake.status?.toUpperCase() || "CHECKING"}</strong> · Model: {cc?.runtime.audio_deepfake.model || "waaaaaaheeeeeeeeeeeed/deepfake_audio_detection"}
          </span>
        </div>
        <form onSubmit={handleAudioScan} className="flex flex-col sm:flex-row items-start sm:items-center gap-3">
          <input type="file" accept=".wav,.mp3,.ogg,.flac,.m4a,.aac,.webm,.opus" onChange={(e) => setAudioFile(e.target.files?.[0] || null)} className="text-xs text-lab-300" />
          <button type="submit" disabled={!audioFile || audioBusy} className="btn-glass-secondary text-xs">
            <Upload className="h-3.5 w-3.5" /> {audioBusy ? "Analyzing Audio…" : "Analyze Audio Clip"}
          </button>
        </form>
        {audioErr && <div className="text-xs text-amber-signal">{audioErr}</div>}
        {audioRes && (
          <div className="p-3 rounded-lg bg-black/30 border border-white/10 text-xs font-data space-y-1">
            <div>Prediction: <strong className="text-white">{audioRes.prediction}</strong> ({((audioRes.confidence || 0) * 100).toFixed(1)}%)</div>
            <div className="text-lab-400">{audioRes.disclaimer}</div>
          </div>
        )}
      </div>

      {/* Explainable SENTINEL Reports */}
      <div className="space-y-3">
        {reports.length === 0 ? (
          <div className="glass-section p-8 text-center text-xs text-lab-400">No SENTINEL threat reports recorded yet.</div>
        ) : (
          reports.map((r) => (
            <div key={r.id} className="glass-card p-5 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-sm font-bold text-white">{r.subject || "(No Subject)"}</div>
                  <div className="text-xs font-data text-lab-400">From: {r.sender} · Category: {r.threat_category}</div>
                </div>
                <div className="flex items-center gap-2">
                  <span className={`status-pill ${r.verdict === "Dangerous" ? "bg-crimson-signal/15 text-crimson-glow" : r.verdict === "Suspicious" ? "bg-amber-signal/15 text-amber-signal" : "bg-phosphor-500/15 text-phosphor-400"}`}>
                    {r.verdict.toUpperCase()} ({r.risk_score}/100)
                  </span>
                  {r.investigation_id && (
                    <button onClick={() => navigate(`/investigations/${r.investigation_id}`)} className="btn-glass-secondary text-xs py-1 px-2.5">
                      Open Forensic Dossier
                    </button>
                  )}
                </div>
              </div>

              <div className="text-xs text-lab-200">{r.threat_explanation}</div>

              {r.detected_indicators.length > 0 && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                  {r.detected_indicators.map((ind, idx) => (
                    <div key={idx} className="p-2 rounded bg-black/25 border border-white/10 text-[11px]">
                      <span className="font-bold text-amber-signal">{ind.category} ({ind.severity}):</span>{" "}
                      <span className="text-lab-200">{ind.detail}</span>
                      {ind.evidence && <div className="font-data text-lab-500 mt-0.5 truncate">{ind.evidence}</div>}
                    </div>
                  ))}
                </div>
              )}

              <div className="text-[11px] text-lab-400 flex items-start gap-1.5 pt-1">
                <AlertTriangle className="h-3.5 w-3.5 text-amber-signal shrink-0 mt-0.5" />
                <span><strong>Recommendation:</strong> {r.recommended_action} · <em>{r.uncertainty_note}</em></span>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
