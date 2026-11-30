const API_BASE = (typeof window !== "undefined" && window.location.port === "5173")
  ? ""
  : "http://127.0.0.1:8000";

let authToken = localStorage.getItem("agentshield_token") || "";

export function setAuthToken(token: string) {
  authToken = token;
  if (token) {
    localStorage.setItem("agentshield_token", token);
  } else {
    localStorage.removeItem("agentshield_token");
  }
}

export function getAuthToken(): string {
  return authToken;
}

export async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const isFormData = typeof FormData !== "undefined" && options?.body instanceof FormData;
  const headers: Record<string, string> = {
    ...(isFormData ? {} : { "Content-Type": "application/json" }),
    ...(options?.headers as Record<string, string> || {})
  };

  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers
  });

  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.detail || `Request failed with status ${response.status}`);
  }

  return response.json();
}

// JARVIS Assistant API
export async function sendJarvisMessage(
  message: string,
  options?: {
    sessionId?: string;
    language?: import("./types").JarvisLanguage;
    isVoice?: boolean;
    context?: import("./types").JarvisSecurityContext;
    personalityMode?: "friendly" | "security";
    aiMode?: "local" | "online" | "auto";
    signal?: AbortSignal;
  }
) {
  return request<any>("/api/jarvis/chat", {
    method: "POST",
    signal: options?.signal,
    body: JSON.stringify({
      message,
      session_id: options?.sessionId,
      language: options?.language || "auto",
      is_voice: options?.isVoice || false,
      context: options?.context,
      personality_mode: options?.personalityMode || "friendly",
      ai_mode: options?.aiMode || "auto"
    })
  });
}

export async function confirmJarvisAction(
  actionId: string,
  confirmed: boolean,
  decisionNote?: string,
  idempotencyKey?: string
) {
  return request<{ success: boolean; status: string; message: string }>("/api/jarvis/confirm", {
    method: "POST",
    body: JSON.stringify({
      action_id: actionId,
      confirmed,
      decision_note: decisionNote,
      idempotency_key: idempotencyKey || ""
    })
  });
}

export async function getJarvisBriefing() {
  return request<import("./types").JarvisBriefing>("/api/jarvis/briefing");
}

export async function getJarvisTools() {
  return request<{ count: number; user_role: string; tools: Record<string, any> }>("/api/jarvis/tools");
}

export async function getJarvisSessions() {
  return request<any[]>("/api/jarvis/sessions");
}

export async function getJarvisHistory(sessionId: string) {
  return request<any[]>(`/api/jarvis/sessions/${sessionId}`);
}

export async function clearJarvisHistory(sessionId: string) {
  return request<{ message: string; session_id: string }>(`/api/jarvis/sessions/${sessionId}`, {
    method: "DELETE"
  });
}

export async function getJarvisPreferences() {
  return request<import("./types").JarvisPreferences>("/api/jarvis/preferences");
}

export async function saveJarvisPreferences(prefs: import("./types").JarvisPreferences) {
  return request<import("./types").JarvisPreferences>("/api/jarvis/preferences", {
    method: "POST",
    body: JSON.stringify(prefs)
  });
}

export async function getJarvisVoiceEngines() {
  return request<import("./types").JarvisVoiceEngineInfo>("/api/jarvis/voice/engines");
}

export async function transcribeAudio(
  audioBase64: string,
  language: import("./types").JarvisLanguage = "auto",
  audioFormat: string = "wav"
) {
  return request<{
    text: string;
    language: string;
    confidence: number;
    duration_seconds: number;
    engine: string;
    is_local: boolean;
    warning?: string;
  }>("/api/jarvis/voice/transcribe", {
    method: "POST",
    body: JSON.stringify({
      audio_base64: audioBase64,
      audio_format: audioFormat,
      language
    })
  });
}

export async function synthesizeAudioJson(
  text: string,
  language: string = "en",
  voiceId?: string,
  speed: number = 1.0,
  pitch: number = 1.0,
  provider?: string,
  modelId?: string,
  signal?: AbortSignal
) {
  return request<{
    audio_base64: string;
    format: string;
    duration_seconds: number;
    sample_rate: number;
    voice_id: string;
    is_local: boolean;
    provider_used?: string;
    fallback_used?: boolean;
    status_detail?: string;
  }>("/api/jarvis/voice/synthesize-json", {
    method: "POST",
    signal,
    body: JSON.stringify({
      text,
      language,
      voice_id: voiceId,
      speed,
      pitch,
      provider,
      model_id: modelId
    })
  });
}

export async function getJarvisVoiceStatus() {
  return request<{
    api_configured: boolean;
    elevenlabs_status: string;
    current_active_provider: string;
    last_synthesis_status: string;
    fallback_active: boolean;
    last_error?: string | null;
    default_voice_id: string;
    default_voice_name: string;
    default_model: string;
    preferences: Record<string, any>;
  }>("/api/jarvis/voice/status");
}

export async function startVoiceConversation(language: string = "auto", micPermissionGranted: boolean = true) {
  return request<{ session_id: string; state: string; preferred_language: string }>(
    "/api/jarvis/voice/conversation/start",
    {
      method: "POST",
      body: JSON.stringify({ language, mic_permission_granted: micPermissionGranted }),
    }
  );
}

export async function interruptVoiceConversation(sessionId: string) {
  return request<{ session_id: string; state: string; interruption_count: number }>(
    "/api/jarvis/voice/conversation/interrupt",
    {
      method: "POST",
      body: JSON.stringify({ session_id: sessionId }),
    }
  );
}

export async function endVoiceConversation(sessionId: string) {
  return request<{ session_id: string; state: string }>(
    "/api/jarvis/voice/conversation/end",
    {
      method: "POST",
      body: JSON.stringify({ session_id: sessionId }),
    }
  );
}

// ============================================================================
// Endpoint Security API Client Methods
// ============================================================================

export async function listEnrolledDevices() {
  return request<import("./types").EnrolledDevice[]>("/api/endpoint/devices");
}

export async function getDeviceDetails(deviceId: string) {
  return request<any>(`/api/endpoint/devices/${deviceId}`);
}

export async function pauseDeviceMonitoring(deviceId: string) {
  return request<{ status: string; device_id: string }>(`/api/endpoint/devices/${deviceId}/pause`, {
    method: "POST"
  });
}

export async function resumeDeviceMonitoring(deviceId: string) {
  return request<{ status: string; device_id: string }>(`/api/endpoint/devices/${deviceId}/resume`, {
    method: "POST"
  });
}

export async function disconnectDevice(deviceId: string) {
  return request<{ status: string; device_id: string }>(`/api/endpoint/devices/${deviceId}/disconnect`, {
    method: "POST"
  });
}

export async function revokeDevice(deviceId: string, reason: string) {
  return request<{ status: string; device_id: string; reason: string }>(`/api/endpoint/devices/${deviceId}/revoke?reason=${encodeURIComponent(reason)}`, {
    method: "POST"
  });
}

export async function getDeviceConsent(deviceId: string) {
  return request<import("./types").DeviceConsentRecord[]>(`/api/endpoint/devices/${deviceId}/consent`);
}

export async function updateDeviceConsent(deviceId: string, permissions: Record<string, boolean>) {
  return request<{ status: string; device_id: string; updated_permissions: Record<string, boolean> }>(`/api/endpoint/devices/${deviceId}/consent`, {
    method: "PUT",
    body: JSON.stringify({ permissions })
  });
}

export async function getDeviceProcesses(deviceId: string, suspiciousOnly: boolean = false) {
  return request<{ status: string; processes: import("./types").DeviceProcess[]; message?: string }>(`/api/endpoint/devices/${deviceId}/processes?suspicious_only=${suspiciousOnly}`);
}

export async function getDeviceConnections(deviceId: string, suspiciousOnly: boolean = false) {
  return request<{ status: string; connections: import("./types").DeviceConnection[]; message?: string }>(`/api/endpoint/devices/${deviceId}/connections?suspicious_only=${suspiciousOnly}`);
}

export async function getDeviceListeningPorts(deviceId: string) {
  return request<import("./types").DeviceListeningPort[]>(`/api/endpoint/devices/${deviceId}/listening-ports`);
}

export async function getDeviceFirewall(deviceId: string) {
  return request<import("./types").DeviceFirewallStatus>(`/api/endpoint/devices/${deviceId}/firewall`);
}

export async function getDeviceAlerts(deviceId: string, status?: string) {
  const url = status ? `/api/endpoint/devices/${deviceId}/alerts?status=${status}` : `/api/endpoint/devices/${deviceId}/alerts`;
  return request<import("./types").DeviceSecurityAlert[]>(url);
}

export async function resolveSecurityAlert(alertId: number) {
  return request<{ status: string; alert_id: number }>(`/api/endpoint/alerts/${alertId}/resolve`, {
    method: "POST"
  });
}

export async function requestFileScan(deviceId: string, filepath: string) {
  return request<any>(`/api/endpoint/devices/${deviceId}/scan-file`, {
    method: "POST",
    body: JSON.stringify({ filepath })
  });
}

export async function executeFirewallAction(deviceId: string, data: { action_type: string; target_value: string; reason: string; confirmation_code: string }) {
  return request<any>(`/api/endpoint/devices/${deviceId}/firewall-action`, {
    method: "POST",
    body: JSON.stringify(data)
  });
}

export async function createEnrollmentToken(validDays: number = 7) {
  return request<import("./types").EnrollmentToken>("/api/endpoint/enrollment-tokens", {
    method: "POST",
    body: JSON.stringify({ valid_days: validDays })
  });
}

export async function listEnrollmentTokens() {
  return request<import("./types").EnrollmentToken[]>("/api/endpoint/enrollment-tokens");
}

export async function enrollDevice(data: { token: string; device_name?: string; hostname?: string; os_type?: string; consent_permissions?: Record<string, boolean> }) {
  return request<any>("/api/endpoint/enroll", {
    method: "POST",
    body: JSON.stringify(data)
  });
}

// ============================================================================
// Phase 3 & 5: Personal Assistant, Memory, and System Status API
// ============================================================================

export async function getJarvisReminders(includeCompleted: boolean = false) {
  return request<{ reminders: import("./types").JarvisReminder[] }>(`/api/jarvis/reminders?include_completed=${includeCompleted}`);
}

export async function createJarvisReminder(title: string, dueTime?: string, priority: string = "NORMAL") {
  return request<import("./types").JarvisReminder>("/api/jarvis/reminders", {
    method: "POST",
    body: JSON.stringify({ title, due_time: dueTime, priority })
  });
}

export async function deleteJarvisReminder(id: number) {
  return request<{ message: string }>(`/api/jarvis/reminders/${id}`, {
    method: "DELETE"
  });
}

export async function getJarvisNotes(query?: string) {
  const url = query ? `/api/jarvis/notes?query=${encodeURIComponent(query)}` : "/api/jarvis/notes";
  return request<{ notes: import("./types").JarvisNote[] }>(url);
}

export async function createJarvisNote(title: string, content: string, tags?: string[]) {
  return request<import("./types").JarvisNote>("/api/jarvis/notes", {
    method: "POST",
    body: JSON.stringify({ title, content, tags })
  });
}

export async function deleteJarvisNote(id: number) {
  return request<{ message: string }>(`/api/jarvis/notes/${id}`, {
    method: "DELETE"
  });
}

export async function getJarvisTodos(includeCompleted: boolean = true) {
  return request<{ todos: import("./types").JarvisTodo[] }>(`/api/jarvis/todos?include_completed=${includeCompleted}`);
}

export async function createJarvisTodo(task: string, priority: string = "NORMAL") {
  return request<import("./types").JarvisTodo>("/api/jarvis/todos", {
    method: "POST",
    body: JSON.stringify({ task, priority })
  });
}

export async function toggleJarvisTodo(id: number) {
  return request<{ id: number; completed: boolean; message: string }>(`/api/jarvis/todos/${id}/toggle`, {
    method: "PATCH"
  });
}

export async function getJarvisMemories() {
  return request<{ memories: import("./types").JarvisMemory[] }>("/api/jarvis/memories");
}

export async function createJarvisMemory(key: string, value: string, category: string = "preference") {
  return request<import("./types").JarvisMemory>("/api/jarvis/memories", {
    method: "POST",
    body: JSON.stringify({ key, value, category })
  });
}

export async function deleteJarvisMemory(key: string) {
  return request<{ message: string }>(`/api/jarvis/memories/${encodeURIComponent(key)}`, {
    method: "DELETE"
  });
}

export async function clearJarvisMemories() {
  return request<{ message: string; count: number }>("/api/jarvis/memories", {
    method: "DELETE"
  });
}

export async function searchJarvisHistory(q: string) {
  return request<{ query: string; count: number; results: any[] }>(`/api/jarvis/history/search?q=${encodeURIComponent(q)}`);
}

export async function getJarvisSystemStatus() {
  return request<import("./types").JarvisSystemStatus>("/api/jarvis/system/status");
}

// Live Intelligence APIs
export async function fetchLiveWeather(city?: string, lang: string = "auto") {
  const params = new URLSearchParams();
  if (city) params.set("city", city);
  if (lang) params.set("lang", lang);
  const qs = params.toString() ? `?${params.toString()}` : "";
  return request<import("./types").LiveWeatherResult>(`/api/jarvis/live/weather${qs}`);
}

export async function fetchLiveCyberAdvisories(cveId?: string, limit: number = 10) {
  const params = new URLSearchParams();
  if (cveId) params.set("cve_id", cveId);
  params.set("limit", limit.toString());
  return request<{ status: string; advisories: import("./types").LiveCyberAdvisory[]; retrieved_at?: string; total_source_records?: number }>(
    `/api/jarvis/live/cyber-advisories?${params.toString()}`
  );
}

export async function fetchLiveNews(topic: string = "all", freshness: string = "week", limit: number = 10) {
  const params = new URLSearchParams({ topic, freshness, limit: limit.toString() });
  return request<{ status: string; topic: string; freshness: string; articles: import("./types").LiveNewsArticle[]; retrieved_at?: string }>(
    `/api/jarvis/live/news?${params.toString()}`
  );
}

export async function performLiveResearch(query: string, lang: string = "auto") {
  return request<{ status: string; query: string; synthesis: string; spoken_summary: string; citations: any[]; retrieved_at?: string }>(
    "/api/jarvis/live/research",
    {
      method: "POST",
      body: JSON.stringify({ query, language: lang })
    }
  );
}

export async function fetchWindowsUpdates() {
  return request<import("./types").WindowsUpdateIntel>("/api/jarvis/live/windows-updates");
}

export async function fetchLiveHistory(limit: number = 20) {
  return request<{ queries: import("./types").LiveQueryHistoryItem[] }>(`/api/jarvis/live/history?limit=${limit}`);
}

// =============================================================================
// REVERSE ENGINEERING LAB API
// =============================================================================

export async function uploadReLabFile(file: File): Promise<import("./types").ReLabAnalysis> {
  const formData = new FormData();
  formData.append("file", file);
  return request<import("./types").ReLabAnalysis>("/api/forensics/re-lab/upload", {
    method: "POST",
    body: formData
  });
}

export async function analyzeReLabCode(
  code: string,
  language: string,
  filename?: string
): Promise<import("./types").ReLabAnalysis> {
  return request<import("./types").ReLabAnalysis>("/api/forensics/re-lab/analyze-code", {
    method: "POST",
    body: JSON.stringify({ code, language, filename })
  });
}

export async function getReLabHistory(): Promise<import("./types").ReLabAnalysis[]> {
  return request<import("./types").ReLabAnalysis[]>("/api/forensics/re-lab/history");
}

export async function getReLabAnalysisDetail(analysisId: string): Promise<import("./types").ReLabAnalysis> {
  return request<import("./types").ReLabAnalysis>(`/api/forensics/re-lab/analysis/${encodeURIComponent(analysisId)}`);
}

export async function getReLabToolsStatus(): Promise<import("./types").ReLabToolsStatus> {
  return request<import("./types").ReLabToolsStatus>("/api/forensics/re-lab/tools-status");
}

export async function askAmojaReLab(
  analysisId: string,
  question: string,
  language: string = "auto"
): Promise<{ analysis_id: string; question: string; answer: string; language: string; grounded_sample: string }> {
  return request("/api/forensics/re-lab/ai-explain", {
    method: "POST",
    body: JSON.stringify({ analysis_id: analysisId, question, language })
  });
}

export function getReLabReportDownloadUrl(analysisId: string, format: "json" | "txt" = "json"): string {
  return `${API_BASE}/api/forensics/re-lab/report/${encodeURIComponent(analysisId)}/download?format=${format}`;
}

// =============================================================================
// REA (REVERSE ENGINEER ANYTHING) LAB API
// =============================================================================

export async function getReaStatus(): Promise<import("./types").ReaStatus> {
  return request<import("./types").ReaStatus>("/api/rea/status");
}

export async function uploadReaArtifact(file: File, workflow?: string): Promise<import("./types").ReaInvestigation> {
  const formData = new FormData();
  formData.append("file", file);
  if (workflow) formData.append("workflow", workflow);
  return request<import("./types").ReaInvestigation>("/api/rea/upload", {
    method: "POST",
    body: formData
  });
}

export async function inspectReaPath(path: string, workflow?: string): Promise<import("./types").ReaInvestigation> {
  return request<import("./types").ReaInvestigation>("/api/rea/inspect-path", {
    method: "POST",
    body: JSON.stringify({ path, workflow })
  });
}

export async function askAmojaRea(
  analysisId: string,
  question: string,
  language: string = "en"
): Promise<{
  analysis_id: string;
  filename: string;
  workflow: string;
  observed_facts: string[];
  inferred_risks: string[];
  limitations: string[];
  english_briefing: string;
  hinglish_briefing: string;
  custom_answer?: string | null;
  language_served: string;
}> {
  return request("/api/rea/explain", {
    method: "POST",
    body: JSON.stringify({ analysis_id: analysisId, question, language })
  });
}

export async function getReaHistory(): Promise<any[]> {
  return request<any[]>("/api/rea/history");
}

export async function getAuthorizedReaTargets(): Promise<import("./types").ReaAuthorizedTarget[]> {
  return request<import("./types").ReaAuthorizedTarget[]>("/api/rea/authorized-targets");
}

export async function validateReaTarget(targetPath: string): Promise<import("./types").ReaTargetValidation> {
  return request<import("./types").ReaTargetValidation>("/api/rea/validate-target", {
    method: "POST",
    body: JSON.stringify({ target_path: targetPath })
  });
}

export async function generateReaReport(
  analysisId?: string,
  investigation?: any
): Promise<import("./types").ReaForensicReport> {
  return request<import("./types").ReaForensicReport>("/api/rea/generate-report", {
    method: "POST",
    body: JSON.stringify({ analysis_id: analysisId, investigation })
  });
}

// =============================================================================
// PERSONAL ASSISTANT API (Windows Apps, Files, WhatsApp, System Status)
// =============================================================================

export async function getApprovedApps(): Promise<{ apps: Record<string, any> }> {
  return request<{ apps: Record<string, any> }>("/api/jarvis/personal/apps");
}

export async function launchApprovedApp(appName: string): Promise<any> {
  return request<any>("/api/jarvis/personal/launch-app", {
    method: "POST",
    body: JSON.stringify({ app_name: appName })
  });
}

export async function closeApprovedApp(appName: string, force = false): Promise<any> {
  return request<any>("/api/jarvis/personal/close-app", {
    method: "POST",
    body: JSON.stringify({ app_name: appName, force })
  });
}

export async function getAuthorizedFiles(query = "", scope?: string): Promise<{
  query: string;
  total_matches: number;
  authorized_scopes: string[];
  matches: Array<{
    name: string;
    filename: string;
    relative_path: string;
    full_path: string;
    scope: string;
    is_dir: boolean;
    size_bytes: number;
    modified_at: string;
  }>;
}> {
  const params = new URLSearchParams();
  if (query) params.append("query", query);
  if (scope) params.append("scope", scope);
  return request(`/api/jarvis/personal/files?${params.toString()}`);
}

export async function openAuthorizedFile(filepath: string): Promise<any> {
  return request<any>("/api/jarvis/personal/open-file", {
    method: "POST",
    body: JSON.stringify({ filepath })
  });
}

export async function prepareWhatsAppMessage(
  recipient: string,
  message: string,
  attachmentPath?: string
): Promise<any> {
  return request<any>("/api/jarvis/personal/whatsapp", {
    method: "POST",
    body: JSON.stringify({
      recipient,
      message,
      attachment_path: attachmentPath
    })
  });
}

export async function getWindowsSystemStatus(): Promise<any> {
  return request<any>("/api/jarvis/personal/windows-status");
}

export async function openWindowsSettings(settingPage: string = "settings"): Promise<any> {
  return request<any>("/api/jarvis/personal/windows-settings", {
    method: "POST",
    body: JSON.stringify({ setting_page: settingPage })
  });
}

// Unified Local & Cloud AI Router API
export async function getAIHealth(): Promise<import("./types").AIHealthResponsePayload> {
  return request<import("./types").AIHealthResponsePayload>("/api/ai/health");
}

export async function getAIProviders(): Promise<import("./types").AIProvidersResponsePayload> {
  return request<import("./types").AIProvidersResponsePayload>("/api/ai/providers");
}

export async function sendAIChat(
  payload: import("./types").AIChatRequestPayload
): Promise<import("./types").AIChatResponsePayload> {
  return request<import("./types").AIChatResponsePayload>("/api/ai/chat", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function getDualModelStatus(mode: string = "auto"): Promise<import("./types").AIDualModelStatusPayload> {
  return request<import("./types").AIDualModelStatusPayload>(`/api/ai/status?mode=${encodeURIComponent(mode)}`);
}

export async function testLocalModel(model?: string): Promise<import("./types").AIInferenceTestResultPayload> {
  return request<import("./types").AIInferenceTestResultPayload>("/api/ai/test/local", {
    method: "POST",
    body: JSON.stringify(model ? { model } : {})
  });
}

export async function testOnlineModel(provider?: string): Promise<import("./types").AIInferenceTestResultPayload> {
  return request<import("./types").AIInferenceTestResultPayload>("/api/ai/test/online", {
    method: "POST",
    body: JSON.stringify(provider ? { provider } : {})
  });
}

export async function getOllamaHealth(): Promise<import("./types").OllamaHealthPayload> {
  return request<import("./types").OllamaHealthPayload>("/api/ai/ollama/health");
}

export async function streamAIChat(
  payload: import("./types").AIChatRequestPayload,
  onToken: (token: string) => void,
  onComplete: (data: { model?: string; total_duration_ms?: number }) => void,
  onError: (err: string) => void,
  signal?: AbortSignal
): Promise<void> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json"
  };
  if (authToken) {
    headers["Authorization"] = `Bearer ${authToken}`;
  }

  try {
    const response = await fetch(`${API_BASE}/api/ai/chat/stream`, {
      method: "POST",
      headers,
      body: JSON.stringify(payload),
      signal
    });

    if (!response.ok) {
      const errData = await response.json().catch(() => ({}));
      throw new Error(errData.detail || `Stream request failed with status ${response.status}`);
    }

    if (!response.body) {
      throw new Error("ReadableStream not supported by browser environment.");
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;

      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";

      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed.startsWith("data: ")) {
          const jsonStr = trimmed.slice(6);
          try {
            const data: import("./types").AIStreamChunkPayload = JSON.parse(jsonStr);
            if (data.token) {
              onToken(data.token);
            }
            if (data.error) {
              onError(data.error);
            }
            if (data.done) {
              onComplete({ model: data.model, total_duration_ms: data.total_duration_ms });
            }
          } catch {
            // Ignore parse errors on malformed SSE chunks
          }
        }
      }
    }
  } catch (err: any) {
    if (err.name === "AbortError") {
      onComplete({});
      return;
    }
    onError(err.message || "Failed to stream AI response");
  }
}

// Chrome Browser Agent API
export async function getBrowserStatus(): Promise<any> {
  return request<any>("/api/browser/status");
}

export async function getBrowserActiveTab(): Promise<any> {
  return request<any>("/api/browser/active-tab");
}

export async function toggleBrowserPause(isPaused: boolean): Promise<any> {
  return request<any>("/api/browser/pause", {
    method: "POST",
    body: JSON.stringify({ is_paused: isPaused })
  });
}

export async function requestBrowserAction(action_type: string, target_url?: string, params?: any): Promise<any> {
  return request<any>("/api/browser/actions/request", {
    method: "POST",
    body: JSON.stringify({ action_type, target_url, params: params || {} })
  });
}

export async function decideBrowserAction(actionUuid: string, decision: "APPROVE" | "REJECT", reason?: string): Promise<any> {
  return request<any>(`/api/browser/actions/${actionUuid}/decision`, {
    method: "POST",
    body: JSON.stringify({ decision, reason })
  });
}

export async function updateBrowserConsent(permission_key: string, granted: boolean, requires_approval?: boolean): Promise<any> {
  return request<any>("/api/browser/consent", {
    method: "PUT",
    body: JSON.stringify({ permission_key, granted, requires_approval })
  });
}

// Gmail AI Agent API
export async function getGmailStatus(): Promise<any> {
  return request<any>("/api/gmail/status");
}

export async function getGmailAuthUrl(): Promise<any> {
  return request<any>("/api/gmail/auth/url");
}

export async function syncGmailEmails(accountEmail?: string, query?: string): Promise<any> {
  return request<any>("/api/gmail/sync", {
    method: "POST",
    body: JSON.stringify({ account_email: accountEmail, query, max_results: 25 })
  });
}

export async function getGmailInbox(unreadOnly: boolean = false, limit: number = 20): Promise<any> {
  const params = new URLSearchParams({ unread_only: unreadOnly ? "true" : "false", limit: limit.toString() });
  return request<any>(`/api/gmail/inbox?${params.toString()}`);
}

export async function getGmailEmail(id: string): Promise<any> {
  return request<any>(`/api/gmail/emails/${encodeURIComponent(id)}`);
}

export async function searchGmailEmails(query?: string, sender?: string, hasInvoice: boolean = false): Promise<any> {
  const params = new URLSearchParams();
  if (query) params.set("q", query);
  if (sender) params.set("sender", sender);
  if (hasInvoice) params.set("has_invoice", "true");
  return request<any>(`/api/gmail/emails/search?${params.toString()}`);
}

export async function createGmailDraft(recipient: string, subject: string, body: string, threadId?: string): Promise<any> {
  return request<any>("/api/gmail/actions/draft", {
    method: "POST",
    body: JSON.stringify({ recipient, subject, body, thread_id: threadId })
  });
}

export async function sendGmailEmail(recipient: string, subject: string, body: string, threadId?: string): Promise<any> {
  return request<any>("/api/gmail/actions/send", {
    method: "POST",
    body: JSON.stringify({ recipient, subject, body, thread_id: threadId })
  });
}

export async function disconnectGmail(accountEmail: string): Promise<any> {
  return request<any>("/api/gmail/disconnect", {
    method: "POST",
    body: JSON.stringify({ account_email: accountEmail })
  });
}

export async function getGmailConsent(): Promise<any> {
  return request<any>("/api/gmail/consent");
}

export async function updateGmailConsent(permissionKey: string, granted: boolean, requiresApproval?: boolean): Promise<any> {
  return request<any>("/api/gmail/consent", {
    method: "PUT",
    body: JSON.stringify({ permission_key: permissionKey, granted, requires_approval: requiresApproval })
  });
}

export async function decideGmailAction(actionUuid: string, decision: "APPROVE" | "REJECT", reason?: string): Promise<any> {
  return request<any>(`/api/gmail/actions/${encodeURIComponent(actionUuid)}/decision`, {
    method: "POST",
    body: JSON.stringify({ decision, reason })
  });
}

// =============================================================================
// Windows File Explorer AI Agent API
// =============================================================================

export interface PermittedFolder {
  folder_id: string;
  folder_path: string;
  canonical_path: string;
  display_name: string;
  access_scope: "read_only" | "read_write";
  is_active: number | boolean;
  created_at: string;
  updated_at?: string;
}

export interface PermittedFoldersResponse {
  folders: PermittedFolder[];
  count: number;
}

export interface FileItem {
  filename: string;
  extension: string;
  canonical_path: string;
  relative_path: string;
  folder_id: string;
  folder_name: string;
  size_bytes: number;
  modified_at: string;
  is_dangerous_type: boolean;
}

export interface FileSearchResponse {
  total_matches: number;
  results: FileItem[];
  limit: number;
  offset: number;
  authorized_folders_searched: number;
  message?: string;
}

export interface DocumentReadResponse {
  filename: string;
  extension: string;
  canonical_path: string;
  size_bytes: number;
  character_count: number;
  truncated: boolean;
  extracted_text: string;
}

export interface DocumentSummarizeResponse {
  filename: string;
  canonical_path: string;
  character_count: number;
  dlp_sanitized: boolean;
  dlp_violations_found: number;
  violations_summary: string[];
  summary: string;
  key_takeaways: string[];
  action_items: string[];
  word_count: number;
  sanitized_text: string;
}

export interface DuplicateSet {
  sha256_hash: string;
  file_size_bytes: number;
  reclaimable_bytes: number;
  count: number;
  files: string[];
}

export interface DuplicateDetectionResponse {
  total_duplicate_sets: number;
  total_duplicate_files: number;
  reclaimable_bytes: number;
  duplicate_sets: DuplicateSet[];
}

export interface FileSecurityScanResponse {
  scan_uuid: string;
  filename: string;
  canonical_path: string;
  file_size_bytes: number;
  sha256_hash: string;
  entropy_score: number;
  verdict: "CLEAN" | "SUSPICIOUS" | "MALICIOUS";
  threat_score: number;
  findings: string[];
  yara_scanner: {
    available: boolean;
    status: string;
    matches: any[];
  };
  clamav_scanner: {
    available: boolean;
    status: string;
    infected: boolean;
    details?: string | null;
  };
  scanned_at?: string;
}

export interface FileActionRequestResponse {
  message: string;
  action_uuid: string;
  approval_id: number;
  action_type: string;
  source_path: string;
  destination_path?: string | null;
  status: string;
  risk_score: number;
  expires_at: string;
}

export interface FileActionDecisionResponse {
  message: string;
  action_uuid: string;
  status: string;
  action_type: string;
  source_path: string;
  destination_path?: string | null;
}

export async function getFileExplorerFolders(): Promise<PermittedFoldersResponse> {
  return request<PermittedFoldersResponse>("/api/file-explorer/folders");
}

export async function addFileExplorerFolder(
  folder_path: string,
  display_name?: string,
  access_scope: "read_only" | "read_write" = "read_only"
): Promise<{ message: string; folder: PermittedFolder }> {
  return request<{ message: string; folder: PermittedFolder }>("/api/file-explorer/folders", {
    method: "POST",
    body: JSON.stringify({ folder_path, display_name, access_scope })
  });
}

export async function revokeFileExplorerFolder(
  folder_id: string
): Promise<{ message: string; folder_id: string; status: string }> {
  return request<{ message: string; folder_id: string; status: string }>(
    `/api/file-explorer/folders/${encodeURIComponent(folder_id)}`,
    {
      method: "DELETE"
    }
  );
}

export async function searchFileExplorer(params?: {
  query?: string;
  extension?: string;
  min_size_bytes?: number;
  max_size_bytes?: number;
  modified_after?: string;
  modified_before?: string;
  folder_id?: string;
  limit?: number;
  offset?: number;
}): Promise<FileSearchResponse> {
  const queryParams = new URLSearchParams();
  if (params?.query) queryParams.set("query", params.query);
  if (params?.extension) queryParams.set("extension", params.extension);
  if (params?.min_size_bytes !== undefined) queryParams.set("min_size_bytes", params.min_size_bytes.toString());
  if (params?.max_size_bytes !== undefined) queryParams.set("max_size_bytes", params.max_size_bytes.toString());
  if (params?.modified_after) queryParams.set("modified_after", params.modified_after);
  if (params?.modified_before) queryParams.set("modified_before", params.modified_before);
  if (params?.folder_id) queryParams.set("folder_id", params.folder_id);
  if (params?.limit !== undefined) queryParams.set("limit", params.limit.toString());
  if (params?.offset !== undefined) queryParams.set("offset", params.offset.toString());

  const qs = queryParams.toString();
  return request<FileSearchResponse>(`/api/file-explorer/search${qs ? `?${qs}` : ""}`);
}

export async function readDocument(
  file_path: string,
  max_chars?: number
): Promise<DocumentReadResponse> {
  return request<DocumentReadResponse>("/api/file-explorer/read", {
    method: "POST",
    body: JSON.stringify({ file_path, max_chars })
  });
}

export async function summarizeDocument(
  file_path: string,
  max_chars?: number
): Promise<DocumentSummarizeResponse> {
  return request<DocumentSummarizeResponse>("/api/file-explorer/summarize", {
    method: "POST",
    body: JSON.stringify({ file_path, max_chars })
  });
}

export async function findFileDuplicates(
  folder_id?: string,
  min_size_bytes?: number
): Promise<DuplicateDetectionResponse> {
  return request<DuplicateDetectionResponse>("/api/file-explorer/duplicates", {
    method: "POST",
    body: JSON.stringify({ folder_id, min_size_bytes })
  });
}

export async function scanFileSecurity(
  file_path: string
): Promise<FileSecurityScanResponse> {
  return request<FileSecurityScanResponse>("/api/file-explorer/scan", {
    method: "POST",
    body: JSON.stringify({ file_path })
  });
}

export async function requestFileAction(
  action_type: "delete" | "rename" | "move" | "copy",
  source_path: string,
  destination_path?: string,
  reason?: string
): Promise<FileActionRequestResponse> {
  return request<FileActionRequestResponse>("/api/file-explorer/actions/request", {
    method: "POST",
    body: JSON.stringify({
      action_type,
      source_path,
      destination_path,
      reason
    })
  });
}

export async function decideFileAction(
  action_id: string,
  decision: "APPROVE" | "REJECT",
  reason?: string
): Promise<FileActionDecisionResponse> {
  return request<FileActionDecisionResponse>(
    `/api/file-explorer/actions/${encodeURIComponent(action_id)}/decision`,
    {
      method: "POST",
      body: JSON.stringify({ decision, reason })
    }
  );
}

export async function createFileFolder(
  parent_folder_path: string,
  folder_name: string
): Promise<{ message: string; folder_path: string; parent_folder_id: string }> {
  return request<{ message: string; folder_path: string; parent_folder_id: string }>(
    "/api/file-explorer/actions/create-folder",
    {
      method: "POST",
      body: JSON.stringify({ parent_folder_path, folder_name })
    }
  );
}

// -------------------------------------------------------------
// CENTRAL AGENT ORCHESTRATOR TYPES & API METHODS (Stage 7)
// -------------------------------------------------------------

export interface OrchestratorAgent {
  id: string;
  name: string;
  type: string;
  description: string;
  endpoint: string;
  status: "ACTIVE" | "PAUSED" | "DISABLED" | "OFFLINE";
  health: "HEALTHY" | "DEGRADED" | "UNREACHABLE";
  capabilities: string[];
  permissions: {
    read_only: boolean;
    requires_approval_for: string[];
    allowed_file_types?: string[];
    max_network_calls_per_task?: number;
  };
  last_heartbeat: string;
  version?: string;
  domain?: string;
  availability_status?: string;
  execution_limits?: {
    max_concurrent: number;
    timeout_seconds: number;
    max_retries: number;
  };
  created_at: string;
  updated_at: string;
}

export interface OrchestratorTaskStep {
  id: string;
  task_id: string;
  step_order: number;
  assigned_agent_id: string;
  action: string;
  parameters: Record<string, any>;
  depends_on_step_ids: string[];
  is_parallel_eligible: boolean;
  status: "PENDING" | "RUNNING" | "COMPLETED" | "FAILED" | "WAITING_APPROVAL" | "CANCELLED";
  execution_start?: string;
  execution_end?: string;
  duration_ms?: number;
  result_data?: Record<string, any>;
  error_message?: string;
  approval_ticket_id?: string;
}

export interface OrchestratorTask {
  id: string;
  user_objective: string;
  created_by: string;
  status: "PENDING" | "PLANNING" | "EXECUTING" | "PAUSED_WAITING_APPROVAL" | "COMPLETED" | "FAILED" | "CANCELLED";
  total_steps: number;
  completed_steps?: number;
  current_step_index: number;
  required_agents: string[];
  execution_log: string[];
  created_at: string;
  updated_at: string;
  lifecycle_state?: string;
  aggregated_result?: {
    summary: string;
    lifecycle_state: string;
    agents_involved: string[];
    total_steps: number;
    completed_steps: number;
    failed_steps: number;
    waiting_approval_steps: number;
    retries_used: number;
    evidence_sources: Array<{ step_number: number; agent_id: string; source: string }>;
  };
  steps?: OrchestratorTaskStep[];
}

export interface TaskPlanResponse {
  objective: string;
  required_agents: string[];
  total_steps: number;
  plan_steps: Array<{
    step_order: number;
    assigned_agent_id: string;
    action: string;
    parameters: Record<string, any>;
    depends_on_steps: number[];
    is_parallel_eligible: boolean;
  }>;
}

export async function getOrchestratorAgents(): Promise<OrchestratorAgent[]> {
  return request<OrchestratorAgent[]>("/api/orchestrator/agents");
}

export async function getOrchestratorAgent(agentId: string): Promise<OrchestratorAgent> {
  return request<OrchestratorAgent>(`/api/orchestrator/agents/${encodeURIComponent(agentId)}`);
}

export async function updateOrchestratorAgentStatus(
  agentId: string,
  status?: "ACTIVE" | "PAUSED" | "DISABLED",
  health?: "HEALTHY" | "DEGRADED" | "UNREACHABLE"
): Promise<{ message: string; agent: OrchestratorAgent }> {
  return request<{ message: string; agent: OrchestratorAgent }>(
    `/api/orchestrator/agents/${encodeURIComponent(agentId)}/status`,
    {
      method: "PUT",
      body: JSON.stringify({ status, health })
    }
  );
}

export async function planOrchestratorTask(objective: string): Promise<TaskPlanResponse> {
  return request<TaskPlanResponse>("/api/orchestrator/tasks/plan", {
    method: "POST",
    body: JSON.stringify({ objective })
  });
}

export async function createOrchestratorTask(
  objective: string,
  auto_execute: boolean = true,
  steps?: any[]
): Promise<OrchestratorTask> {
  return request<OrchestratorTask>("/api/orchestrator/tasks", {
    method: "POST",
    body: JSON.stringify({ objective, auto_execute, steps })
  });
}

export async function getOrchestratorTasks(params?: {
  status?: string;
  limit?: number;
  offset?: number;
}): Promise<OrchestratorTask[]> {
  const queryParams = new URLSearchParams();
  if (params?.status) queryParams.set("status", params.status);
  if (params?.limit !== undefined) queryParams.set("limit", params.limit.toString());
  if (params?.offset !== undefined) queryParams.set("offset", params.offset.toString());
  const qs = queryParams.toString();
  return request<OrchestratorTask[]>(`/api/orchestrator/tasks${qs ? `?${qs}` : ""}`);
}

export async function getOrchestratorTask(taskId: string): Promise<OrchestratorTask> {
  return request<OrchestratorTask>(`/api/orchestrator/tasks/${encodeURIComponent(taskId)}`);
}

export async function executeOrchestratorTask(taskId: string): Promise<OrchestratorTask> {
  return request<OrchestratorTask>(`/api/orchestrator/tasks/${encodeURIComponent(taskId)}/execute`, {
    method: "POST"
  });
}

export async function cancelOrchestratorTask(
  taskId: string,
  reason?: string
): Promise<{ message: string; task_id: string; status: string }> {
  return request<{ message: string; task_id: string; status: string }>(
    `/api/orchestrator/tasks/${encodeURIComponent(taskId)}/cancel`,
    {
      method: "POST",
      body: JSON.stringify({ reason })
    }
  );
}

export async function pauseOrchestratorTask(
  taskId: string,
  reason?: string
): Promise<{ message: string; task_id: string; status: string; task: OrchestratorTask }> {
  return request<{ message: string; task_id: string; status: string; task: OrchestratorTask }>(
    `/api/orchestrator/tasks/${encodeURIComponent(taskId)}/pause`,
    {
      method: "POST",
      body: JSON.stringify({ reason })
    }
  );
}

export async function getOrchestratorFleetHealth(): Promise<{
  total_agents: number;
  healthy_agents: number;
  degraded_agents: number;
  disabled_agents: number;
  fleet_status: string;
  agents: OrchestratorAgent[];
}> {
  return request(`/api/orchestrator/agents/health`);
}

// =============================================================================
// STAGE 13: PERSONAL PRODUCTIVITY & WORKFLOW AUTOMATION API
// =============================================================================

export async function getProductivityCalendarAccounts() {
  return request<{ count: number; accounts: any[] }>("/api/productivity/calendar/accounts");
}

export async function getProductivityCalendarAuthUrl(provider: "google" | "outlook") {
  return request<{ provider: string; auth_url: string; state: string; scopes: string[] }>(
    `/api/productivity/calendar/auth/url?provider=${provider}`
  );
}

export async function completeCalendarOAuthCallback(code: string, state: string) {
  return request<any>("/api/productivity/calendar/oauth/callback", {
    method: "POST",
    body: JSON.stringify({ code, state })
  });
}

export async function getProductivityCalendarEvents(view: "today" | "week" | "month" = "today", query?: string) {
  const params = new URLSearchParams({ view });
  if (query) params.set("query", query);
  return request<any>(`/api/productivity/calendar/events?${params.toString()}`);
}

export async function createProductivityCalendarEvent(payload: {
  title: string;
  start_time: string;
  end_time: string;
  description?: string;
  location?: string;
  confirmed: boolean;
}) {
  return request<any>("/api/productivity/calendar/events", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function getSmartReminders(includeCompleted = false) {
  return request<{ count: number; reminders: any[] }>(
    `/api/productivity/reminders?include_completed=${includeCompleted}`
  );
}

export async function createSmartReminder(payload: {
  title: string;
  due_time?: string;
  timezone?: string;
  recurrence_rule?: string;
  category?: string;
  priority?: string;
}) {
  return request<any>("/api/productivity/reminders", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function deleteSmartReminder(id: number) {
  return request<any>(`/api/productivity/reminders/${id}`, { method: "DELETE" });
}

export async function evaluateDueReminders() {
  return request<any>("/api/productivity/reminders/evaluate", { method: "POST" });
}

export async function getReminderNotifications() {
  return request<{ count: number; notifications: any[] }>("/api/productivity/reminders/notifications");
}

export async function getProductivityTasks(includeCompleted = true, query?: string) {
  const params = new URLSearchParams({ include_completed: String(includeCompleted) });
  if (query) params.set("query", query);
  return request<{ count: number; tasks: any[] }>(`/api/productivity/tasks?${params.toString()}`);
}

export async function getProductivityTasksSummary() {
  return request<any>("/api/productivity/tasks/summary");
}

export async function createProductivityTask(payload: {
  title: string;
  priority?: string;
  deadline?: string;
  category?: string;
  description?: string;
}) {
  return request<any>("/api/productivity/tasks", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function updateProductivityTask(taskId: number, payload: any) {
  return request<any>(`/api/productivity/tasks/${taskId}`, {
    method: "PATCH",
    body: JSON.stringify(payload)
  });
}

export async function deleteProductivityTask(taskId: number, confirmed = false) {
  return request<any>(`/api/productivity/tasks/${taskId}?confirmed=${confirmed}`, { method: "DELETE" });
}

export async function getProductivityMeetings() {
  return request<{ count: number; meetings: any[] }>("/api/productivity/meetings");
}

export async function prepareMeetingBrief(payload: { event_id?: string; title?: string }) {
  return request<any>("/api/productivity/meetings/prepare", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function saveMeetingNotes(payload: {
  meeting_id?: string;
  title?: string;
  notes: string;
  participant_consent: boolean;
  transcription_enabled: boolean;
}) {
  return request<any>("/api/productivity/meetings/notes", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function getUnreadEmailSummary() {
  return request<any>("/api/productivity/emails/summary");
}

export async function prepareFollowUpEmailDraft(payload: {
  recipient: string;
  subject: string;
  body: string;
}) {
  return request<any>("/api/productivity/emails/follow-up-draft", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function getProductivityWorkflows() {
  return request<{ count: number; workflows: any[] }>("/api/productivity/workflows");
}

export async function runProductivityWorkflow(payload: {
  workflow_type: string;
  params?: Record<string, any>;
  user_consent: boolean;
}) {
  return request<any>("/api/productivity/workflows/run", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function cancelProductivityWorkflow(workflowId: string) {
  return request<any>(`/api/productivity/workflows/${encodeURIComponent(workflowId)}/cancel`, {
    method: "POST"
  });
}

// =============================================================================
// STAGE 14: KNOWLEDGE BASE & PERSONAL LEARNING ASSISTANT API
// =============================================================================

export async function getKbOverview() {
  return request<any>("/api/knowledge/overview");
}

export async function getKbCollections() {
  return request<{ count: number; collections: any[] }>("/api/knowledge/collections");
}

export async function getKbDocuments(collectionId?: string, tag?: string) {
  const params = new URLSearchParams();
  if (collectionId) params.set("collection_id", collectionId);
  if (tag) params.set("tag", tag);
  const qs = params.toString();
  return request<{ count: number; documents: any[] }>(`/api/knowledge/documents${qs ? `?${qs}` : ""}`);
}

export async function ingestKbDocument(payload: {
  title?: string;
  source_type: "FILE" | "NOTE" | "WEB_ARTICLE" | "TEXT";
  source_path?: string;
  raw_content?: string;
  collection_name?: string;
  tags?: string[];
  consent_external_ai?: boolean;
}) {
  return request<any>("/api/knowledge/documents/ingest", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function reindexKbDocument(docId: string) {
  return request<any>(`/api/knowledge/documents/${encodeURIComponent(docId)}/reindex`, { method: "POST" });
}

export async function removeKbDocument(docId: string) {
  return request<any>(`/api/knowledge/documents/${encodeURIComponent(docId)}`, { method: "DELETE" });
}

export async function searchKb(query: string, mode: "hybrid" | "semantic" | "keyword" = "hybrid", topK = 5) {
  return request<any>("/api/knowledge/search", {
    method: "POST",
    body: JSON.stringify({ query, mode, top_k: topK })
  });
}

export async function askKbQuestion(query: string, collectionId?: string) {
  return request<any>("/api/knowledge/ask", {
    method: "POST",
    body: JSON.stringify({ query, collection_id: collectionId })
  });
}

export async function compareKbDocuments(docId1: string, docId2: string) {
  return request<any>("/api/knowledge/compare", {
    method: "POST",
    body: JSON.stringify({ doc_id_1: docId1, doc_id_2: docId2 })
  });
}

export async function getKbNotes(query?: string) {
  const qs = query ? `?query=${encodeURIComponent(query)}` : "";
  return request<{ count: number; notes: any[] }>(`/api/knowledge/notes${qs}`);
}

export async function saveKbNote(payload: {
  note_id?: number;
  title: string;
  content: string;
  tags?: string[];
  overwrite_confirmed?: boolean;
}) {
  return request<any>("/api/knowledge/notes", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function deleteKbNote(noteId: number, confirmed = false) {
  return request<any>(`/api/knowledge/notes/${noteId}?confirmed=${confirmed}`, { method: "DELETE" });
}

export async function explainConcept(topic: string, language = "en") {
  return request<any>("/api/knowledge/learning/explain", {
    method: "POST",
    body: JSON.stringify({ topic, language })
  });
}

export async function getStudyPlans() {
  return request<{ count: number; plans: any[] }>("/api/knowledge/learning/study-plans");
}

export async function createStudyPlan(payload: { topic: string; duration_days?: number; goal?: string; doc_id?: string }) {
  return request<any>("/api/knowledge/learning/study-plans", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function updateStudyPlanProgress(planId: string, completedDay: number, feedback?: string) {
  return request<any>(`/api/knowledge/learning/study-plans/${encodeURIComponent(planId)}/progress`, {
    method: "POST",
    body: JSON.stringify({ completed_day: completedDay, feedback })
  });
}

export async function generateQuiz(payload: { topic?: string; doc_id?: string; question_type?: string; count?: number }) {
  return request<any>("/api/knowledge/learning/quiz/generate", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function submitQuizAnswers(quizId: string, answers: Record<string, string>) {
  return request<any>(`/api/knowledge/learning/quiz/${encodeURIComponent(quizId)}/submit`, {
    method: "POST",
    body: JSON.stringify({ answers })
  });
}

export async function getFlashcards() {
  return request<{ count: number; flashcards: any[] }>("/api/knowledge/learning/flashcards");
}

export async function generateFlashcards(payload: { topic?: string; doc_id?: string; count?: number }) {
  return request<any>("/api/knowledge/learning/flashcards/generate", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function reviewFlashcard(cardId: string, quality: number) {
  return request<any>(`/api/knowledge/learning/flashcards/${encodeURIComponent(cardId)}/review`, {
    method: "POST",
    body: JSON.stringify({ quality })
  });
}

export async function getLearningProgress() {
  return request<any>("/api/knowledge/learning/progress");
}

// ==========================================
// Stage 15: Autonomous Agents & Personalization
// ==========================================

export async function getAutonomousDashboard() {
  return request<any>("/api/autonomous/dashboard");
}

export async function updatePersonalizationProfile(updates: Record<string, any>) {
  return request<any>("/api/autonomous/personalization", {
    method: "PUT",
    body: JSON.stringify(updates)
  });
}

export async function resetPersonalizationProfile() {
  return request<any>("/api/autonomous/personalization/reset", { method: "POST" });
}

export async function createAutonomousTask(payload: {
  objective: string;
  selected_agent_id: string;
  schedule_interval_minutes?: number;
  user_consent: boolean;
  plan_steps?: any[];
}) {
  return request<any>("/api/autonomous/tasks", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function runAutonomousTask(taskId: string) {
  return request<any>(`/api/autonomous/tasks/${encodeURIComponent(taskId)}/run`, { method: "POST" });
}

export async function pauseAutonomousTask(taskId: string) {
  return request<any>(`/api/autonomous/tasks/${encodeURIComponent(taskId)}/pause`, { method: "POST" });
}

export async function resumeAutonomousTask(taskId: string) {
  return request<any>(`/api/autonomous/tasks/${encodeURIComponent(taskId)}/resume`, { method: "POST" });
}

export async function cancelAutonomousTask(taskId: string, reason = "Cancelled by user") {
  return request<any>(`/api/autonomous/tasks/${encodeURIComponent(taskId)}/cancel`, {
    method: "POST",
    body: JSON.stringify({ reason })
  });
}

export async function runCollaborativeSecurityReport(targetLabel = "Local Windows Laptop") {
  return request<any>("/api/autonomous/tasks/collaborate", {
    method: "POST",
    body: JSON.stringify({ target_label: targetLabel })
  });
}

export async function createProactiveMonitorRule(payload: {
  category: string;
  title: string;
  frequency_minutes: number;
  user_consent: boolean;
  target_config?: Record<string, any>;
}) {
  return request<any>("/api/autonomous/proactive/rules", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function toggleProactiveMonitorRule(ruleId: string, payload: { enabled?: boolean; paused?: boolean; user_consent?: boolean }) {
  return request<any>(`/api/autonomous/proactive/rules/${encodeURIComponent(ruleId)}/toggle`, {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function evaluateProactiveRules(bypassFrequencyWindow = true) {
  return request<any>("/api/autonomous/proactive/evaluate", {
    method: "POST",
    body: JSON.stringify({ bypass_frequency_window: bypassFrequencyWindow })
  });
}

export async function ackProactiveAlert(alertId: string) {
  return request<any>(`/api/autonomous/proactive/alerts/${encodeURIComponent(alertId)}/ack`, { method: "POST" });
}

export async function createAutonomousWorkflow(payload: {
  name: string;
  template_key?: string;
  steps?: any[];
  trigger_type?: string;
  user_consent: boolean;
}) {
  return request<any>("/api/autonomous/workflows", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function toggleAutonomousWorkflow(workflowId: string, payload: { enabled?: boolean; paused?: boolean; user_consent?: boolean }) {
  return request<any>(`/api/autonomous/workflows/${encodeURIComponent(workflowId)}/toggle`, {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function runAutonomousWorkflow(workflowId: string) {
  return request<any>(`/api/autonomous/workflows/${encodeURIComponent(workflowId)}/run`, { method: "POST" });
}

// ==========================================
// Stage 16: Advanced AI Defense Center
// ==========================================

export async function getDefenseOverview(deviceId?: string) {
  const qs = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : "";
  return request<any>(`/api/defense/overview${qs}`);
}

export async function runDefenseScan(deviceId?: string) {
  return request<any>("/api/defense/scan", {
    method: "POST",
    body: JSON.stringify({ device_id: deviceId || null })
  });
}

export async function getDefenseCorrelations(deviceId?: string) {
  const qs = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : "";
  return request<{ count: number; correlations: any[] }>(`/api/defense/correlations${qs}`);
}

export async function stageDefenseMitigation(payload: {
  action_type: string;
  target: string;
  reason: string;
  correlation_id?: string;
  device_id?: string;
}) {
  return request<any>("/api/defense/mitigations/stage", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function executeDefenseMitigation(actionId: string) {
  return request<any>(`/api/defense/mitigations/${encodeURIComponent(actionId)}/execute`, { method: "POST" });
}

export async function getIncidentsList() {
  return request<any[]>("/api/incidents");
}

export async function addIncidentNote(incidentId: number, note: string) {
  return request<any>(`/api/incidents/${incidentId}/notes`, {
    method: "POST",
    body: JSON.stringify({ note })
  });
}

export async function closeIncident(incidentId: number) {
  return request<any>(`/api/incidents/${incidentId}/close`, { method: "POST" });
}

export async function reopenIncident(incidentId: number) {
  return request<any>(`/api/incidents/${incidentId}/reopen`, { method: "POST" });
}

// --- Stage 17 Behavioral Threat Detection & Automated Incident Response APIs ---
export async function getIrDashboard(deviceId?: string) {
  const qs = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : "";
  return request<any>(`/api/ir/dashboard${qs}`);
}

export async function buildIrBaseline(deviceId?: string) {
  return request<any>("/api/ir/baselines/build", {
    method: "POST",
    body: JSON.stringify({ device_id: deviceId || null })
  });
}

export async function resetIrBaseline(deviceId: string) {
  return request<any>(`/api/ir/baselines/${encodeURIComponent(deviceId)}`, { method: "DELETE" });
}

export async function detectBehavioralAnomaliesApi(deviceId?: string) {
  return request<any>("/api/ir/detect", {
    method: "POST",
    body: JSON.stringify({ device_id: deviceId || null })
  });
}

export async function dismissBehavioralAnomalyApi(anomalyId: string, notes: string, addToBaseline: boolean) {
  return request<any>(`/api/ir/anomalies/${encodeURIComponent(anomalyId)}/dismiss`, {
    method: "POST",
    body: JSON.stringify({ notes, add_to_baseline: addToBaseline })
  });
}

export async function correlateAttackChainsApi(deviceId?: string) {
  return request<any>("/api/ir/attack-chains/correlate", {
    method: "POST",
    body: JSON.stringify({ device_id: deviceId || null })
  });
}

export async function getIncidentInvestigationApi(incidentId: number) {
  return request<any>(`/api/ir/incidents/${incidentId}/investigation`);
}

export async function toggleIrPlaybookApi(playbookId: number, enabled: boolean) {
  return request<any>(`/api/ir/playbooks/${playbookId}`, {
    method: "PATCH",
    body: JSON.stringify({ enabled })
  });
}

export async function triggerIrPlaybookApi(playbookId: number, payload: {
  device_id?: string;
  incident_id?: number;
  chain_id?: string;
  target_indicator?: string;
}) {
  return request<any>(`/api/ir/playbooks/${playbookId}/trigger`, {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function finalizeIrExecutionApi(executionId: string) {
  return request<any>(`/api/ir/executions/${encodeURIComponent(executionId)}/execute-approved`, {
    method: "POST"
  });
}

// --- Stage 18 Advanced Network Intelligence & Live Threat Map APIs ---
export async function getLiveThreatMapApi(deviceId?: string, severity?: string) {
  const params = new URLSearchParams();
  if (deviceId) params.append("device_id", deviceId);
  if (severity) params.append("severity", severity);
  const qs = params.toString() ? `?${params.toString()}` : "";
  return request<any>(`/api/network-intel/threat-map${qs}`);
}

export async function getNetworkFlowsApi(filter?: {
  deviceId?: string;
  direction?: string;
  protocol?: string;
  isAnomalous?: boolean;
  limit?: number;
}) {
  const params = new URLSearchParams();
  if (filter?.deviceId) params.append("device_id", filter.deviceId);
  if (filter?.direction) params.append("direction", filter.direction);
  if (filter?.protocol) params.append("protocol", filter.protocol);
  if (filter?.isAnomalous !== undefined) params.append("is_anomalous", filter.isAnomalous ? "true" : "false");
  if (filter?.limit) params.append("limit", filter.limit.toString());
  const qs = params.toString() ? `?${params.toString()}` : "";
  return request<any>(`/api/network-intel/flows${qs}`);
}

export async function ingestNetworkFlowApi(flow: any) {
  return request<any>("/api/network-intel/flows/ingest", {
    method: "POST",
    body: JSON.stringify(flow)
  });
}

export async function getIndicatorReputationApi(indicator: string) {
  return request<any>(`/api/network-intel/reputation/${encodeURIComponent(indicator)}`);
}

export async function getNetworkAnomaliesApi(deviceId?: string) {
  const qs = deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : "";
  return request<any>(`/api/network-intel/anomalies${qs}`);
}

export async function getDnsAnalyticsApi(deviceId?: string, limit: number = 50) {
  const params = new URLSearchParams();
  if (deviceId) params.append("device_id", deviceId);
  params.append("limit", limit.toString());
  return request<any>(`/api/network-intel/dns-analytics?${params.toString()}`);
}

export async function recordDnsQueryApi(payload: {
  device_id: string;
  query_domain: string;
  query_type?: string;
  resolved_ips?: string[];
}) {
  return request<any>("/api/network-intel/dns-analytics/record", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function getNetworkAttackPathsApi(deviceId?: string, correlateNow: boolean = false) {
  const params = new URLSearchParams();
  if (deviceId) params.append("device_id", deviceId);
  if (correlateNow) params.append("correlate_now", "true");
  const qs = params.toString() ? `?${params.toString()}` : "";
  return request<any>(`/api/network-intel/attack-paths${qs}`);
}

export async function stageNetworkMitigationApi(payload: {
  action_type: string;
  target: string;
  reason: string;
  device_id?: string;
}) {
  return request<any>("/api/network-intel/mitigations/stage", {
    method: "POST",
    body: JSON.stringify(payload)
  });
}

export async function getNetworkTimelineApi(deviceId?: string, limit: number = 40) {
  const params = new URLSearchParams();
  if (deviceId) params.append("device_id", deviceId);
  params.append("limit", limit.toString());
  return request<any>(`/api/network-intel/timeline?${params.toString()}`);
}

// ============================================================================
// Stage 19: Multi-Device Management & Secure Remote Access APIs
// ============================================================================

export interface FleetDeviceItem {
  id: string;
  device_name: string;
  hostname: string;
  os_type: string;
  os_release: string;
  os_version: string;
  agent_version: string;
  enrolled_at: string;
  last_heartbeat: string;
  monitoring_status: string;
  is_revoked: number;
  revocation_reason?: string;
  ip_address: string;
  mac_address?: string;
  cpu_cores: number;
  total_memory_mb: number;
  device_group: string;
  tags: string[];
  posture_score: number;
  compliance_status: string;
  is_online: boolean;
}

export interface FleetInventoryResponse {
  fleet_metrics: {
    total_devices: number;
    online_devices: number;
    average_posture_score: number;
    non_compliant_devices: number;
  };
  devices: FleetDeviceItem[];
}

export interface PostureBreakdownFactor {
  factor: string;
  points: number;
  max_points: number;
  status: string;
  detail: string;
}

export interface DevicePostureResponse {
  device_id: string;
  device_name: string;
  device_group: string;
  posture_score: number;
  compliance_status: string;
  summary: string;
  factors: PostureBreakdownFactor[];
}

export interface ZeroTrustAccessResult {
  decision: "ALLOW" | "BLOCK" | "REQUIRE_STEP_UP_APPROVAL";
  device_id: string;
  resource_name: string;
  posture_score: number;
  reasons: string[];
  policy_matched: string | null;
  require_mfa?: boolean;
  authorized: boolean;
}

export interface ZeroTrustPolicyItem {
  id: number;
  policy_name: string;
  resource_name: string;
  min_posture_score: number;
  allowed_groups: string[];
  allowed_cidrs: string[];
  require_mfa: number;
  require_operator_approval: number;
  enabled: number;
  created_at: string;
}

export interface RemoteCommandItem {
  id: number;
  command_id: string;
  device_id: string;
  command_type: string;
  parameters: Record<string, any>;
  status: string;
  approval_id?: number;
  requested_by: string;
  approved_by?: string;
  result: Record<string, any>;
  created_at: string;
  executed_at?: string;
}

export interface CrossDeviceCorrelationItem {
  id: number;
  correlation_id: string;
  campaign_name: string;
  threat_type: string;
  severity: string;
  affected_device_ids: string[];
  indicator_value: string;
  evidence: Record<string, any>;
  confidence_score: number;
  status: string;
  created_at: string;
}

export async function getFleetInventoryApi(params?: {
  group?: string;
  compliance_status?: string;
  search?: string;
}): Promise<FleetInventoryResponse> {
  const q = new URLSearchParams();
  if (params?.group) q.append("group", params.group);
  if (params?.compliance_status) q.append("compliance_status", params.compliance_status);
  if (params?.search) q.append("search", params.search);
  const qs = q.toString() ? `?${q.toString()}` : "";
  return request<FleetInventoryResponse>(`/api/devices/fleet${qs}`);
}

export async function getDevicePostureApi(deviceId: string): Promise<DevicePostureResponse> {
  return request<DevicePostureResponse>(`/api/devices/${deviceId}/posture`);
}

export async function evaluateDeviceAccessApi(
  deviceId: string,
  resourceName: string,
  clientIp?: string
): Promise<ZeroTrustAccessResult> {
  return request<ZeroTrustAccessResult>(`/api/devices/${deviceId}/evaluate-access`, {
    method: "POST",
    body: JSON.stringify({ resource_name: resourceName, client_ip: clientIp })
  });
}

export async function listZeroTrustPoliciesApi(): Promise<ZeroTrustPolicyItem[]> {
  return request<ZeroTrustPolicyItem[]>("/api/devices/zero-trust-policies");
}

export async function stageRemoteCommandApi(
  deviceId: string,
  commandType: string,
  parameters: Record<string, any> = {}
) {
  return request<any>("/api/devices/remote-commands/stage", {
    method: "POST",
    body: JSON.stringify({ device_id: deviceId, command_type: commandType, parameters })
  });
}

export async function listRemoteCommandsApi(deviceId?: string): Promise<RemoteCommandItem[]> {
  const qs = deviceId ? `?device_id=${deviceId}` : "";
  return request<RemoteCommandItem[]>(`/api/devices/remote-commands${qs}`);
}

export async function executeApprovedRemoteCommandApi(commandId: string) {
  return request<any>(`/api/devices/remote-commands/${commandId}/execute`, {
    method: "POST"
  });
}

export async function requestReenrollChallengeApi(deviceId: string) {
  return request<any>(`/api/devices/${deviceId}/re-enroll/challenge`, {
    method: "POST",
    body: JSON.stringify({ requested_by: "admin" })
  });
}

export async function getCrossDeviceCorrelationsApi(): Promise<CrossDeviceCorrelationItem[]> {
  return request<CrossDeviceCorrelationItem[]>("/api/devices/cross-correlations");
}

export async function triggerCrossDeviceCorrelationApi() {
  return request<any>("/api/devices/cross-correlations/run", {
    method: "POST"
  });
}










