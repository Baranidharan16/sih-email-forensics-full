import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle,
  Download,
  FileSearch,
  HelpCircle,
  Image as ImageIcon,
  ShieldAlert,
  ShieldCheck,
  Upload,
  XCircle,
} from "lucide-react";
import {
  getForensicsEvents,
  getForensicsReport,
  getForensicsResults,
  getForensicsStatus,
  submitImageForForensics,
  type AnalysisResultsResponse,
  type FindingStatus,
  type JobStatus,
  type ProcessingEvent,
} from "../api/imageForensics";
import { ForensicPipelineVisualizer } from "../components/image-forensics/ForensicPipelineVisualizer";
import { ChannelAndBitPlaneViewer } from "../components/image-forensics/ChannelAndBitPlaneViewer";

function findingBadge(status: FindingStatus) {
  switch (status) {
    case "detected":
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/20 px-2.5 py-0.5 text-xs font-medium text-amber-300">
          <AlertTriangle className="h-3.5 w-3.5" /> Detected
        </span>
      );
    case "not_detected":
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2.5 py-0.5 text-xs font-medium text-emerald-300">
          <CheckCircle className="h-3.5 w-3.5" /> Not Detected
        </span>
      );
    case "inconclusive":
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-sky-500/20 px-2.5 py-0.5 text-xs font-medium text-sky-300">
          <HelpCircle className="h-3.5 w-3.5" /> Inconclusive
        </span>
      );
    case "unsupported":
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-slate-600/30 px-2.5 py-0.5 text-xs font-medium text-slate-300">
          Unsupported
        </span>
      );
    case "failed":
      return (
        <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/20 px-2.5 py-0.5 text-xs font-medium text-rose-300">
          <XCircle className="h-3.5 w-3.5" /> Failed
        </span>
      );
  }
}

export default function ImageForensicsPage() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [analysisId, setAnalysisId] = useState<string | null>(null);
  const [jobStatus, setJobStatus] = useState<JobStatus | null>(null);
  const [currentStage, setCurrentStage] = useState<string | null>(null);
  const [events, setEvents] = useState<ProcessingEvent[]>([]);
  const [results, setResults] = useState<AnalysisResultsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const pollRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (pollRef.current) window.clearInterval(pollRef.current);
      if (previewUrl) URL.revokeObjectURL(previewUrl);
    };
  }, [previewUrl]);

  const handleFileChange = (file: File | null) => {
    if (!file) return;
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setSelectedFile(file);
    setPreviewUrl(URL.createObjectURL(file));
    setAnalysisId(null);
    setJobStatus(null);
    setCurrentStage(null);
    setEvents([]);
    setResults(null);
    setError(null);
  };

  const startAnalysis = async () => {
    if (!selectedFile) return;
    setError(null);
    setSubmitting(true);
    setResults(null);
    setEvents([]);

    try {
      const sub = await submitImageForForensics(selectedFile, true);
      setAnalysisId(sub.analysis_id);
      setJobStatus(sub.status);

      if (pollRef.current) window.clearInterval(pollRef.current);
      pollRef.current = window.setInterval(async () => {
        try {
          const [st, ev] = await Promise.all([
            getForensicsStatus(sub.analysis_id),
            getForensicsEvents(sub.analysis_id),
          ]);
          setJobStatus(st.status);
          setCurrentStage(st.current_stage || null);
          setEvents(ev.events);

          if (st.status === "completed" || st.status === "failed") {
            if (pollRef.current) {
              window.clearInterval(pollRef.current);
              pollRef.current = null;
            }
            const res = await getForensicsResults(sub.analysis_id);
            setResults(res);
            if (st.error) setError(st.error);
          }
        } catch (pollErr) {
          if (pollRef.current) {
            window.clearInterval(pollRef.current);
            pollRef.current = null;
          }
          setError(pollErr instanceof Error ? pollErr.message : "Polling error");
        }
      }, 450);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start analysis.");
    } finally {
      setSubmitting(false);
    }
  };

  const downloadReport = async () => {
    if (!analysisId) return;
    try {
      const report = await getForensicsReport(analysisId);
      const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${analysisId}-forensic-report.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to download report.");
    }
  };

  return (
    <div className="mx-auto max-w-7xl space-y-6 p-4 sm:p-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold text-slate-100">
            <FileSearch className="h-6 w-6 text-cyan-400" />
            Image Forensics Lab
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Local, privacy-preserving steganography, bit-plane, EXIF, embedded-file, and Morse analysis.
          </p>
        </div>
        {analysisId && jobStatus === "completed" && (
          <button
            type="button"
            onClick={downloadReport}
            className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2 text-sm font-medium text-cyan-300 transition hover:bg-cyan-500/20"
          >
            <Download className="h-4 w-4" />
            Export JSON Report
          </button>
        )}
      </div>

      {/* Upload & Preview */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-700/60 bg-slate-900/70 p-5 shadow-lg">
          <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-slate-700 bg-slate-950/50 p-8 text-center transition hover:border-cyan-500/60">
            <Upload className="mb-3 h-8 w-8 text-cyan-400" />
            <span className="text-sm font-medium text-slate-200">
              {selectedFile ? selectedFile.name : "Click to select an image for forensic analysis"}
            </span>
            <span className="mt-1 text-xs text-slate-400">
              PNG, JPEG, GIF, BMP, TIFF, WEBP (Max 20 MB, processed 100% locally)
            </span>
            <input
              type="file"
              accept="image/*"
              className="hidden"
              onChange={(e) => handleFileChange(e.target.files?.[0] || null)}
            />
          </label>

          <div className="mt-4 flex items-center justify-between gap-3">
            <div className="text-xs text-slate-400">
              {analysisId ? (
                <span>
                  Analysis ID: <code className="text-cyan-300">{analysisId}</code> ({jobStatus})
                </span>
              ) : (
                <span>Ready for local inspection</span>
              )}
            </div>
            <button
              type="button"
              disabled={!selectedFile || submitting || jobStatus === "processing"}
              onClick={startAnalysis}
              className="rounded-lg bg-cyan-600 px-5 py-2 text-sm font-semibold text-white transition hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {submitting || jobStatus === "processing" ? "Analyzing..." : "Run Forensic Analysis"}
            </button>
          </div>

          {error && (
            <div className="mt-4 rounded-lg border border-rose-500/40 bg-rose-950/40 p-3 text-sm text-rose-200">
              {error}
            </div>
          )}
        </div>

        <div className="flex flex-col items-center justify-center rounded-xl border border-slate-700/60 bg-slate-900/70 p-5 shadow-lg">
          {previewUrl ? (
            <img
              src={previewUrl}
              alt="Uploaded preview"
              className="max-h-64 rounded-lg border border-slate-800 object-contain"
            />
          ) : (
            <div className="flex flex-col items-center text-slate-500">
              <ImageIcon className="mb-2 h-10 w-10" />
              <span className="text-sm">Image preview will appear here</span>
            </div>
          )}
        </div>
      </div>

      {/* Live CV Pipeline Visualization */}
      {(events.length > 0 || jobStatus === "processing") && (
        <ForensicPipelineVisualizer
          events={events}
          currentStage={currentStage}
          visuals={results?.visuals}
        />
      )}

      {/* RGB & Bit-Plane Viewer */}
      {results?.visuals && <ChannelAndBitPlaneViewer visuals={results.visuals} />}

      {/* Risk Assessment & Explainable Findings */}
      {results?.risk_assessment && (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <div className="rounded-xl border border-slate-700/60 bg-slate-900/70 p-5 shadow-lg">
            <div className="mb-3 flex items-center gap-2">
              {results.risk_assessment.score >= 50 ? (
                <ShieldAlert className="h-5 w-5 text-amber-400" />
              ) : (
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
              )}
              <h2 className="text-base font-semibold text-slate-100">Risk Assessment</h2>
            </div>
            <div className="mb-2 text-3xl font-bold text-slate-100">
              {results.risk_assessment.score}
              <span className="text-sm font-normal text-slate-400"> / 100</span>
            </div>
            <div className="mb-3 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              Level: {results.risk_assessment.level}
            </div>
            <p className="mb-4 text-sm text-slate-300">{results.risk_assessment.summary}</p>
            <div className="space-y-1 text-xs text-slate-400">
              {results.risk_assessment.factors.map((f, i) => (
                <div key={i}>• {f}</div>
              ))}
            </div>
          </div>

          <div className="space-y-3 rounded-xl border border-slate-700/60 bg-slate-900/70 p-5 shadow-lg lg:col-span-2">
            <h2 className="text-base font-semibold text-slate-100">Explainable Forensic Findings</h2>
            {results.findings.map((finding) => (
              <div
                key={finding.id}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-4"
              >
                <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-slate-100">{finding.title}</span>
                  {findingBadge(finding.status)}
                </div>
                <p className="text-sm text-slate-300">{finding.summary}</p>
                {finding.visual_hint && (
                  <p className="mt-1 text-xs text-cyan-400">{finding.visual_hint}</p>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
