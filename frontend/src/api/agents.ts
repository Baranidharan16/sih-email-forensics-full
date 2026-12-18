import { apiClient as client } from "./client";

export interface AgentCardStatus {
  id: string;
  name: string;
  role: string;
  connection_status: "CONNECTED" | "LOCAL_FALLBACK" | "NOT_CONNECTED" | "CONFIGURATION_REQUIRED";
  operational_status: string;
  n8n_configured: boolean;
  total_completed_tasks: number;
  security_incidents: number;
  blocked_actions: number;
  pending_approvals: number;
  last_activity: string | null;
}

export interface ArgusReport {
  request_id: string;
  agent_id?: string;
  input_type: string;
  file_name?: string | null;
  file_hash?: string | null;
  target_url?: string | null;
  content_summary: string;
  threat_category: string;
  risk_score: number | null;
  risk_level: string;
  detected_indicators: string[];
  prompt_injection_detected: boolean;
  security_decision: "ALLOW" | "REVIEW" | "BLOCK";
  decision_reason: string;
  recommended_action: string;
  execution_status: string;
  n8n_connected?: boolean;
  timestamp: string;
  notices?: string[];
}

export async function fetchAgentsStatus(): Promise<{ agents: AgentCardStatus[] }> {
  const { data } = await client.get("/agents/status", { baseURL: "/api" });
  return data;
}

export async function analyzeWithArgusUrl(
  target_url: string,
  input_type: "url" | "webpage" = "url",
  user_intent = "Analyze URL for phishing, SSRF, or prompt injection"
): Promise<ArgusReport> {
  const { data } = await client.post(
    "/agents/argus/analyze-url",
    { target_url, input_type, user_intent },
    { baseURL: "/api" }
  );
  return data;
}

export async function analyzeWithArgusDocument(
  text: string,
  user_intent = "Analyze document text for prompt injection and security risk"
): Promise<ArgusReport> {
  const { data } = await client.post(
    "/agents/argus/analyze-document",
    { text, user_intent },
    { baseURL: "/api" }
  );
  return data;
}

export async function analyzeWithArgusFile(
  file: File,
  user_intent = "Analyze uploaded file for security risk and prompt injection"
): Promise<ArgusReport> {
  const form = new FormData();
  form.append("file", file);
  form.append("user_intent", user_intent);
  const { data } = await client.post("/agents/argus/analyze-file", form, {
    baseURL: "/api",
    headers: { "Content-Type": "multipart/form-data" },
  });
  return data;
}

export async function analyzeWithHermes(payload: {
  sender: string;
  subject: string;
  body: string;
}) {
  const { data } = await client.post("/agents/hermes/analyze", payload, { baseURL: "/api" });
  return data;
}
