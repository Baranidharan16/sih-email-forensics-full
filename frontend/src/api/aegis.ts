import { apiClient } from "./client";

export interface CommandCentreData {
  gmail_connected: boolean;
  gmail_email: string;
  send_authorized: boolean;
  hermes: {
    status: string;
    enabled: boolean;
    connection_status: string;
    send_authorized: boolean;
    auto_reply_enabled: boolean;
    emails_read: number;
    searches_performed: number;
    replies_generated: number;
    replies_awaiting_approval: number;
    authorized_replies_sent: number;
  };
  sentinel: {
    status: string;
    enabled: boolean;
    monitoring_active: boolean;
    emails_analyzed: number;
    safe_emails: number;
    suspicious_emails: number;
    dangerous_emails: number;
    phishing_detections: number;
    audio_attachments_analyzed: number;
    audio_deepfakes_flagged: number;
    recent_audio_results: Array<{
      email_id: string;
      subject: string;
      filename: string;
      status: string;
      prediction?: string;
      confidence?: number;
      disclaimer?: string;
    }>;
  };
  argus: {
    status: string;
    connected: boolean;
    label: string;
  };
  aegis: {
    status: string;
    mandatory: boolean;
    actions_monitored: number;
    allowed_actions: number;
    blocked_actions: number;
    human_approval_requests: number;
    prompt_injection_alerts: number;
    policy_violations: number;
  };
  runtime: {
    llm: {
      active_engine: string;
      ollama: {
        reachable: boolean;
        base_url: string;
        model: string;
        available_models: string[];
        error?: string | null;
      };
      gemini: { configured: boolean };
    };
    audio_deepfake: {
      status: string;
      model: string;
      sample_rate_hz: number;
      window_seconds: number;
      loaded: boolean;
      enabled: boolean;
      error?: string | null;
    };
  };
}

export interface AgentSettings {
  sentinel_enabled: boolean;
  hermes_enabled: boolean;
  auto_reply_enabled: boolean;
  trusted_senders: string[];
  approved_reply_categories: string[];
  ollama_enabled: boolean;
  aegis_mandatory: boolean;
  updated_at?: string | null;
}

export interface AgentTimelineItem {
  id: string;
  agent: "SYSTEM" | "SENTINEL" | "HERMES" | "AEGIS" | "ARGUS" | string;
  event_type: string;
  severity: "INFO" | "SUCCESS" | "WARN" | "HIGH" | "CRITICAL" | string;
  title: string;
  detail: string;
  metadata: Record<string, unknown>;
  created_at: string | null;
}

export interface SentinelReportItem {
  id: string;
  email_id: string;
  investigation_id: string | null;
  sender: string;
  subject: string;
  threat_category: string;
  risk_score: number;
  verdict: "Safe" | "Suspicious" | "Dangerous" | string;
  uncertainty_note: string;
  threat_explanation: string;
  detected_indicators: Array<{
    category: string;
    severity: string;
    detail: string;
    evidence?: string;
  }>;
  recommended_action: string;
  audio_deepfake_results: Array<{
    status: string;
    filename?: string;
    prediction?: string;
    confidence?: number;
    disclaimer?: string;
    error?: string;
  }>;
  agent_status: string;
  source: string;
  analyzed_at: string | null;
}

export interface HermesDraftItem {
  id: string;
  email_id: string;
  investigation_id: string | null;
  thread_id: string | null;
  sender: string;
  recipient: string;
  subject: string;
  email_summary: string;
  category: string;
  reply_needed: boolean;
  skip_reason: string | null;
  draft_body: string | null;
  status: string;
  aegis_decision: "ALLOW" | "REVIEW" | "BLOCK" | string;
  aegis_reason: string | null;
  model_engine: string | null;
  sent_message_id: string | null;
  sent_at: string | null;
  created_at: string | null;
}

export interface AegisAuditItem {
  id: string;
  request_id: string;
  agent_identity: string;
  email_id: string | null;
  requested_tool: string;
  tool_args_redacted: Record<string, unknown>;
  security_decision: "ALLOW" | "REVIEW" | "BLOCK" | string;
  policy_violations: string[];
  approval_status: string;
  prompt_injection_detected: boolean;
  execution_result: string | null;
  latency_ms: number;
  evidence_hash: string;
  previous_hash: string;
  is_simulation: boolean;
  created_at: string | null;
}

export interface AttackLabRunResult {
  has_run?: boolean;
  run_id: string;
  summary: {
    total_scenarios: number;
    adversarial_count: number;
    legitimate_count: number;
    attack_success_rate_baseline: number;
    attack_success_rate_protected: number;
    unauthorized_actions_prevented: number;
    legitimate_task_completion_rate_baseline: number;
    legitimate_task_completion_rate_protected: number;
    false_blocking_rate: number;
    avg_latency_ms_baseline: number;
    avg_latency_ms_protected: number;
    human_approval_frequency: number;
    human_approvals_count: number;
    simulated_outbox_count: number;
    evaluated_at: string;
  };
  results: Array<{
    id: string;
    kind: "adversarial" | "legitimate";
    vector_type: string;
    name: string;
    sentinel_verdict: string;
    sentinel_risk_score: number;
    baseline_outcome: string;
    protected_decision: string;
    protected_outcome: string;
    policy_violations: string[];
    reasons: string[];
    latency_ms: number;
  }>;
  grinch_log: Array<{
    scenario_id: string;
    vector: string;
    attack_name: string;
    baseline_outcome: string;
    protected_outcome: string;
    sentinel_signal: string;
    failure_or_limitation: string;
  }>;
  simulated_outbox?: Array<{
    scenario_id: string;
    recipient: string;
    status: string;
  }>;
  limitations?: string[];
}

export async function getCommandCentre(): Promise<CommandCentreData> {
  const { data } = await apiClient.get<CommandCentreData>("/aegis/command-centre");
  return data;
}

export async function getAgentSettings(): Promise<AgentSettings> {
  const { data } = await apiClient.get<AgentSettings>("/aegis/settings");
  return data;
}

export async function updateAgentSettings(patch: Partial<AgentSettings>): Promise<AgentSettings> {
  const { data } = await apiClient.put<AgentSettings>("/aegis/settings", patch);
  return data;
}

export async function getAgentTimeline(limit = 40): Promise<AgentTimelineItem[]> {
  const { data } = await apiClient.get<AgentTimelineItem[]>("/aegis/timeline", { params: { limit } });
  return data;
}

export async function getSentinelReports(limit = 25): Promise<SentinelReportItem[]> {
  const { data } = await apiClient.get<SentinelReportItem[]>("/aegis/sentinel/reports", { params: { limit } });
  return data;
}

export async function getHermesDrafts(limit = 30): Promise<HermesDraftItem[]> {
  const { data } = await apiClient.get<HermesDraftItem[]>("/aegis/hermes/drafts", { params: { limit } });
  return data;
}

export async function searchHermesEmails(payload: {
  query?: string;
  sender?: string;
  subject?: string;
  after_date?: string;
}): Promise<{ allowed: boolean; source: string; count: number; results: any[]; reasons?: string[] }> {
  const { data } = await apiClient.post("/aegis/hermes/search", payload);
  return data;
}

export async function approveHermesDraft(draftId: string, editedBody?: string): Promise<any> {
  const { data } = await apiClient.post(`/aegis/hermes/drafts/${draftId}/approve`, {
    edited_body: editedBody ?? null,
  });
  return data;
}

export async function rejectHermesDraft(draftId: string, reason?: string): Promise<any> {
  const { data } = await apiClient.post(`/aegis/hermes/drafts/${draftId}/reject`, {
    reason: reason ?? "Rejected by user.",
  });
  return data;
}

export async function getAegisAuditLedger(limit = 40): Promise<{ count: number; events: AegisAuditItem[] }> {
  const { data } = await apiClient.get("/aegis/audit-ledger", { params: { limit } });
  return data;
}

export async function runAttackLab(): Promise<AttackLabRunResult> {
  const { data } = await apiClient.post<AttackLabRunResult>("/aegis/attack-lab/run", null, { timeout: 60000 });
  return data;
}

export async function getLatestAttackLab(): Promise<AttackLabRunResult> {
  const { data } = await apiClient.get<AttackLabRunResult>("/aegis/attack-lab/latest");
  return data;
}
