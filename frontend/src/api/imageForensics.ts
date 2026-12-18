import { API_ROOT } from "./client";

export type FindingStatus =
  | "detected"
  | "not_detected"
  | "inconclusive"
  | "unsupported"
  | "failed";

export type StageStatus = "pending" | "running" | "completed" | "failed" | "skipped";
export type JobStatus = "queued" | "processing" | "completed" | "failed";
export type RiskLevel = "low" | "medium" | "high" | "critical" | "unknown";

export interface ProcessingEvent {
  stage: string;
  status: StageStatus;
  message: string;
  timestamp: string;
  duration_ms?: number | null;
  details: Record<string, unknown>;
}

export interface ForensicFinding {
  id: string;
  category: string;
  title: string;
  status: FindingStatus;
  confidence: number;
  summary: string;
  evidence: Record<string, unknown>;
  visual_hint?: string | null;
}

export interface ImageMetadata {
  filename: string;
  format?: string | null;
  mode?: string | null;
  width?: number | null;
  height?: number | null;
  size_bytes: number;
  sha256: string;
  exif: Record<string, unknown>;
}

export interface RiskAssessment {
  score: number;
  level: RiskLevel;
  summary: string;
  factors: string[];
  recommendations: string[];
}

export interface VisualArtifacts {
  rgb_channels: Record<string, string>;
  bit_planes: Record<string, string>;
  bit_plane_entropy: number[];
  pixel_grid_sample: {
    width?: number;
    height?: number;
    colors?: string[][];
    mean_gradient_x?: number;
    mean_gradient_y?: number;
  };
}

export interface AnalyzeSubmitResponse {
  analysis_id: string;
  status: JobStatus;
  created_at: string;
  message: string;
  endpoints: Record<string, string>;
}

export interface AnalysisStatusResponse {
  analysis_id: string;
  status: JobStatus;
  current_stage?: string | null;
  completed_stages: string[];
  failed_stages: string[];
  created_at: string;
  updated_at: string;
  completed_at?: string | null;
  error?: string | null;
}

export interface AnalysisEventsResponse {
  analysis_id: string;
  status: JobStatus;
  events: ProcessingEvent[];
}

export interface AnalysisResultsResponse {
  analysis_id: string;
  status: JobStatus;
  metadata?: ImageMetadata | null;
  findings: ForensicFinding[];
  risk_assessment?: RiskAssessment | null;
  visuals?: VisualArtifacts | null;
  error?: string | null;
}

function authHeaders(): Record<string, string> {
  const token = localStorage.getItem("access_token") || localStorage.getItem("token");
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export async function submitImageForForensics(
  file: File,
  asyncMode = true
): Promise<AnalyzeSubmitResponse> {
  const form = new FormData();
  form.append("file", file);
  const res = await fetch(
    `${API_ROOT}/api/forensics/analyze?async_mode=${asyncMode ? "true" : "false"}`,
    {
      method: "POST",
      headers: authHeaders(),
      body: form,
    }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "Failed to submit image for forensic analysis.");
  }
  return res.json();
}

export async function getForensicsStatus(analysisId: string): Promise<AnalysisStatusResponse> {
  const res = await fetch(`${API_ROOT}/api/forensics/status/${analysisId}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error("Failed to fetch analysis status.");
  return res.json();
}

export async function getForensicsEvents(analysisId: string): Promise<AnalysisEventsResponse> {
  const res = await fetch(`${API_ROOT}/api/forensics/events/${analysisId}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error("Failed to fetch processing events.");
  return res.json();
}

export async function getForensicsResults(analysisId: string): Promise<AnalysisResultsResponse> {
  const res = await fetch(`${API_ROOT}/api/forensics/results/${analysisId}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error("Failed to fetch forensic results.");
  return res.json();
}

export async function getForensicsReport(analysisId: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${API_ROOT}/api/forensics/report/${analysisId}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error("Failed to fetch forensic report.");
  return res.json();
}
