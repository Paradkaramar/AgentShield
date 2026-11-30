export type Agent = {
  id: string;
  name: string;
  owner: string;
  org_id?: string;
  model: string;
  purpose: string;
  tools: string[];
  permissions?: Record<string, string[]>;
  baseline_permissions?: Record<string, string[]>;
  status: "ACTIVE" | "DISABLED" | "KILLED" | "QUARANTINED";
  risk_score: number;
  trust_score: number;
  baseline_instructions?: string;
  current_instructions?: string;
  last_activity?: string;
  version?: string;
  created_at: string;
};

export type EventItem = {
  id: number;
  agent_id: string;
  action: string;
  target: string;
  decision: "ALLOW" | "BLOCK" | "ASK_HUMAN" | "APPROVED" | "REJECTED";
  risk_score: number;
  trust_score: number;
  reason: string;
  latency_ms?: number;
  payload_sanitized?: string;
  tool_id?: string;
  approver?: string;
  created_at: string;
};

export type Approval = {
  id: number;
  agent_id: string;
  action: string;
  target: string;
  payload?: string;
  reason: string;
  risk_score: number;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED";
  approver?: string;
  decision_note?: string;
  created_at: string;
};

export type Incident = {
  id: number;
  incident_number: string;
  title: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  status: "OPEN" | "INVESTIGATING" | "CONTAINED" | "RESOLVED";
  agent_id?: string;
  summary: string;
  root_cause?: string;
  attack_vector?: string;
  evidence_json?: string;
  evidence?: Record<string, any>;
  response_playbook?: string;
  created_at: string;
  updated_at: string;
};

export type AuditRecord = {
  id: number;
  actor: string;
  action: string;
  resource: string;
  details_json: string;
  details?: Record<string, any>;
  prev_hash: string;
  current_hash: string;
  timestamp: string;
};

export type Policy = {
  id: number;
  name: string;
  description?: string;
  action: string;
  target_pattern: string;
  effect: "ALLOW" | "BLOCK" | "ASK_HUMAN" | "QUARANTINE";
  risk_threshold: number;
  priority: number;
  enabled: number;
  created_at: string;
};

export type PolicyVersion = {
  id: number;
  version: string;
  policy_yaml: string;
  author: string;
  status: "DEPLOYED" | "DRAFT" | "SUPERSEDED";
  change_summary: string;
  created_at: string;
};

export type ShadowAIDetection = {
  id: number;
  process_name: string;
  destination_ip_host: string;
  token_signature: string;
  confidence: number;
  evidence: string;
  status: "DETECTED" | "INVESTIGATING" | "REGISTERED" | "BLOCKED";
  detected_at: string;
};

export type CanaryToken = {
  id: number;
  token_type: string;
  token_value: string;
  location_tag: string;
  triggered: number;
  last_triggered_at?: string;
  trigger_details?: string;
  created_at: string;
};

export type User = {
  id: number;
  username: string;
  role: "admin" | "security_analyst" | "operator" | "auditor";
  full_name: string;
  email: string;
  created_at: string;
  active: number;
};

export type SOC_Overview = {
  total_agents: number;
  active_agents: number;
  total_events: number;
  blocked_actions: number;
  pending_approvals: number;
  high_risk_events: number;
  open_incidents: number;
  canary_trips: number;
  shadow_ai_count: number;
  system_status: string;
  zero_trust_enforcement: string;
};

export type GraphNode = {
  id: string;
  label: string;
  type?: string;
  status?: string;
  risk?: number;
  trust?: number;
};

export type GraphEdge = {
  source: string;
  target: string;
  action?: string;
  decision?: string;
  is_blocked?: boolean;
  relationship?: string;
  risk?: number;
};

export type JarvisState = "IDLE" | "LISTENING" | "PROCESSING" | "SPEAKING" | "INTERRUPTED" | "ERROR";
export type JarvisLanguage = "en" | "hi" | "mr" | "hinglish" | "auto";

export type JarvisToolCall = {
  tool_name: string;
  arguments: Record<string, any>;
  rationale?: string;
};

export type JarvisToolResult = {
  tool_name: string;
  success: boolean;
  data: any;
  error?: string;
  execution_time_ms?: number;
};

export type JarvisConfirmationRequest = {
  action_id: string;
  action_type: string;
  target_id: string;
  target_name?: string;
  risk_level: string;
  impact_explanation: string;
  idempotency_key: string;
  created_at: string;
  details?: Record<string, any>;
};

export type JarvisSecurityContext = {
  selected_agent_id?: string;
  selected_incident_id?: string | number;
  selected_alert_id?: string | number;
  current_page?: string;
  zero_trust_status?: string;
  investigation_notes?: string;
};

export type JarvisMessage = {
  id?: number | string;
  role: "user" | "assistant" | "system";
  content: string;
  speech_text?: string;
  language?: string;
  tool_calls?: JarvisToolCall[];
  tool_results?: JarvisToolResult[];
  action_required?: JarvisConfirmationRequest | null;
  navigation_target?: string | null;
  created_at: string;
  audio_confidence?: number;
  is_local_mode?: boolean;
  audio_base64?: string;
  personality_mode?: "friendly" | "security";
  citations?: Array<{ title?: string; publisher?: string; publication_date?: string; url: string; snippet?: string }>;
  live_intelligence?: { tool?: string; retrieved_at?: string; cached?: boolean; stale?: boolean; status?: string };
  ai_mode?: "local" | "online" | "auto";
  model_used?: string;
  provider_used?: string;
};

export interface LiveWeatherResult {
  status: string;
  city?: string;
  country?: string;
  latitude?: number;
  longitude?: number;
  observation_time?: string;
  temperature_c?: number;
  apparent_temperature_c?: number;
  humidity_percent?: number;
  wind_speed_kmh?: number;
  condition?: string;
  condition_mr?: string;
  condition_hi?: string;
  icon?: string;
  is_severe?: boolean;
  daily_forecast?: Array<{
    date: string;
    max_c: number;
    min_c: number;
    rain_probability: number;
    condition: string;
    condition_mr?: string;
    condition_hi?: string;
    icon: string;
  }>;
  sources?: Array<{ publisher: string; url: string }>;
  needs_location_input?: boolean;
  cached?: boolean;
}

export interface LiveCyberAdvisory {
  cve_id: string;
  vendor_product?: string;
  name?: string;
  date_added?: string;
  short_description?: string;
  required_action?: string;
  due_date?: string;
  url?: string;
  exploitation_status?: string;
}

export interface LiveNewsArticle {
  title: string;
  publisher: string;
  publication_date: string;
  url: string;
  snippet?: string;
  source_type?: string;
}

export interface WindowsUpdateIntel {
  status: string;
  software: string;
  installed_on_device: {
    os_version: string;
    hostname?: string;
    status: string;
  };
  official_release_status: {
    current_general_version?: string;
    latest_patch_tuesday?: string;
    official_health_url?: string;
  };
  update_distinction: {
    public_advisory_status: string;
    device_availability: string;
    installation_status: string;
  };
  official_source?: string;
  verified_at?: string;
}

export interface LiveQueryHistoryItem {
  id: number;
  query_text: string;
  category: string;
  latency_ms: number;
  retrieved_at: string;
}

export type JarvisBriefing = {
  timestamp: string;
  summary: string;
  threat_level: "LOW" | "ELEVATED" | "HIGH" | "CRITICAL";
  active_agents_count: number;
  open_incidents_count: number;
  pending_approvals_count: number;
  critical_alerts: any[];
  high_risk_agents: any[];
  suspicious_activities: any[];
  recommended_actions: string[];
};

export type JarvisPreferences = {
  voice_enabled: boolean;
  default_language: JarvisLanguage;
  selected_voice?: string;
  speech_rate: number;
  speech_pitch: number;
  auto_speak_responses: boolean;
  proactive_briefings_enabled: boolean;
  sound_effects_enabled: boolean;
  local_mode?: boolean;
  wake_word_enabled?: boolean;
  cloud_processing_consent?: boolean;
  push_to_talk_mode?: boolean;
  mic_muted?: boolean;
  personality_mode?: "friendly" | "security";
  ai_mode?: "local" | "online" | "auto";
  tts_provider?: "elevenlabs" | "local";
  tts_voice_id?: string;
  tts_model?: string;
  voice_volume?: number;
};

export type JarvisVoiceEngineInfo = {
  local_mode_enabled: boolean;
  asr_engine: string;
  asr_model: string;
  asr_is_local: boolean;
  asr_supported_languages: string[];
  tts_engine: string;
  tts_is_local: boolean;
  tts_voices: Array<{
    id: string;
    name: string;
    language: string;
    gender: string;
    is_local: boolean;
    engine?: string;
  }>;
};

// --- Network Monitoring Control Plane Types ---

export type ScanJob = {
  id: string;
  status: "PENDING" | "RUNNING" | "COMPLETED" | "FAILED" | "CANCELLED" | "PAUSED";
  triggered_by: string;
  target_scope_json?: string;
  hosts_scanned: number;
  hosts_up: number;
  ports_found: number;
  changes_detected: number;
  alerts_generated: number;
  error_message?: string | null;
  started_at: string;
  completed_at?: string | null;
};

export type NetworkMonitoringStatus = {
  state: "ACTIVE" | "PAUSED" | "STOPPED" | "EMERGENCY_STOP" | "SCANNING" | "NOT_CONFIGURED";
  service_enabled: boolean;
  is_paused: boolean;
  emergency_stop: boolean;
  scan_interval_seconds: number;
  scan_duration_limit_seconds: number;
  max_concurrency: number;
  probe_timeout_seconds: number;
  last_scan_at: string | null;
  next_scan_at: string | null;
  seconds_until_next_scan: number;
  approved_scopes_count: number;
  exclusions_count: number;
  total_assets_known: number;
  reachable_assets: number;
  total_open_services: number;
  unresolved_alerts: number;
  current_job?: ScanJob | null;
  last_completed_job?: ScanJob | null;
};

export type ApprovedScope = {
  id: number;
  name: string;
  cidr_or_ip: string;
  is_approved: number;
  organization_id?: string;
  asset_tag: string;
  created_by: string;
  created_at: string;
};

export type NetworkExclusion = {
  id: number;
  scope_id?: number | null;
  ip_address: string;
  reason: string;
  created_by: string;
  created_at: string;
};

export type NetworkAsset = {
  id: string;
  ip_address: string;
  hostname?: string | null;
  mac_address?: string | null;
  status: "REACHABLE" | "OFFLINE" | "UNKNOWN";
  in_baseline: number;
  first_seen: string;
  last_seen: string;
  last_scan_job_id?: string | null;
  latency_ms?: number | null;
  open_ports_count?: number;
};

export type ServiceObservation = {
  id: number;
  asset_id: string;
  ip_address: string;
  port: number;
  protocol: string;
  service_name: string;
  banner?: string | null;
  state: "OPEN" | "CLOSED" | "FILTERED";
  is_baseline: number;
  first_observed: string;
  last_observed: string;
  last_scan_job_id?: string | null;
};

export type NetworkSecurityAlert = {
  id: number;
  scan_job_id?: string | null;
  alert_type: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  title: string;
  observed_fact: string;
  suspected_threat: string;
  target_ip: string;
  target_port?: number | null;
  evidence_json?: string;
  evidence?: Record<string, any>;
  status: "OPEN" | "ACKNOWLEDGED" | "RESOLVED";
  created_at: string;
};

export type ScanDiff = {
  newly_discovered_hosts: NetworkAsset[];
  unexpected_open_ports: ServiceObservation[];
  offline_baseline_hosts: NetworkAsset[];
  active_alerts: NetworkSecurityAlert[];
  total_discrepancies: number;
};

export type NetworkFirewallStatus = {
  layer_name: string;
  status: string;
  firewall_type: string;
  real_enforcement_capable: boolean;
  platform: string;
  diagnostics: string;
  management_ips: string[];
  ssh_port: number;
  app_ports: number[];
  postgres_port: number;
  postgres_isolated_to: string[];
  ssh_lockout_protected: boolean;
  total_network_drop_events: number;
  is_simulated_telemetry: boolean;
  notice: string;
};

export type ApplicationFirewallStatus = {
  layer_name: string;
  status: string;
  mode: "DETECTION_ONLY" | "BLOCKING";
  owasp_crs_active: boolean;
  rate_limit_rpm: number;
  max_body_bytes: number;
  trusted_proxies: string[];
  total_inspected_alerts: number;
  total_blocked_requests: number;
  reverse_proxy_modsec_compatible: boolean;
};

export type AIAgentFirewallStatus = {
  layer_name: string;
  status: string;
  mode: string;
  fail_closed_enabled: boolean;
  kill_switch_active: boolean;
  total_evaluations: number;
  total_blocked_actions: number;
  total_require_approvals: number;
  strict_schema_validation: boolean;
  prompt_injection_defense: boolean;
  outbound_dlp_checks: boolean;
};

export type UnifiedFirewallStatusResponse = {
  timestamp: string;
  layers: {
    layer1_network: NetworkFirewallStatus;
    layer2_application: ApplicationFirewallStatus;
    layer3_ai_agent: AIAgentFirewallStatus;
  };
};

export type NetworkRulesetPreview = {
  firewall_type: string;
  status: string;
  host_platform: string;
  real_enforcement_capable: boolean;
  nftables_conf: string;
  ufw_script: string;
  rollback_script: string;
  safety_checks: {
    operator_lockout_safe: boolean;
    postgres_public_exposure_blocked: boolean;
    ssh_port: number;
    management_cidrs_count: number;
    message: string;
  };
};

export type WAFEvent = {
  id: number;
  client_ip: string;
  method: string;
  path: string;
  rule_category: string;
  action_taken: string;
  matched_pattern: string;
  request_id: string;
  redacted_details: string;
  timestamp: string;
};

export type NetworkDropEvent = {
  id: number;
  source_ip: string;
  dest_port: number;
  protocol: string;
  action: string;
  rule_matched: string;
  is_simulated: number;
  timestamp: string;
};

export type AIFirewallEvent = {
  id: number;
  agent_id: string;
  user_id: string;
  tool_name: string;
  decision: "ALLOW" | "BLOCK" | "REQUIRE_HUMAN_APPROVAL";
  risk_score: number;
  risk_level: string;
  reason: string;
  prompt_injection_signal: number;
  dlp_violation: number;
  is_fail_closed: number;
  sanitized_args: string;
  timestamp: string;
};

export type EnrolledDevice = {
  id: string;
  device_name: string;
  hostname: string;
  os_type: "windows" | "linux" | "darwin" | string;
  os_release: string;
  os_version: string;
  agent_version: string;
  enrolled_at: string;
  last_heartbeat: string;
  monitoring_status: "ACTIVE" | "PAUSED" | "DISCONNECTED" | "REVOKED";
  is_revoked: number;
  revocation_reason?: string;
  ip_address?: string;
  mac_address?: string;
  cpu_cores: number;
  total_memory_mb: number;
  open_alerts_count?: number;
  firewall_enabled?: boolean;
  firewall_type?: string;
  is_online?: boolean;
};

export type DeviceConsentRecord = {
  id: number;
  device_id: string;
  permission_key: string;
  display_name: string;
  description: string;
  is_mandatory: number;
  granted: number;
  requires_admin: number;
  updated_at: string;
  consent_signature?: string;
};

export type DeviceProcess = {
  id: number;
  device_id: string;
  pid: number;
  name: string;
  username?: string;
  exe_path?: string;
  cmdline?: string;
  cpu_percent: number;
  memory_mb: number;
  is_suspicious: number;
  suspicious_reason?: string;
  fact_classification: "observed_fact" | "heuristic_flag" | "confirmed_threat";
  observed_at: string;
};

export type DeviceConnection = {
  id: number;
  device_id: string;
  local_ip: string;
  local_port: number;
  remote_ip?: string;
  remote_port?: number;
  protocol: string;
  status: string;
  pid?: number;
  process_name?: string;
  is_suspicious: number;
  suspicious_reason?: string;
  fact_classification: "observed_fact" | "heuristic_flag" | "confirmed_threat";
  observed_at: string;
};

export type DeviceListeningPort = {
  id: number;
  device_id: string;
  port: number;
  protocol: string;
  bind_address: string;
  pid?: number;
  service_name?: string;
  is_unexpected: number;
  observed_at: string;
};

export type DeviceFirewallStatus = {
  id: number;
  device_id: string;
  os_firewall_type: string;
  is_enabled: number;
  profile_statuses_json?: string;
  profile_statuses?: Record<string, string>;
  default_inbound: string;
  default_outbound: string;
  active_rules_count: number;
  last_inspected: string;
  raw_summary?: string;
};

export type DeviceSecurityAlert = {
  id: number;
  device_id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  title: string;
  description: string;
  evidence_json?: string;
  evidence?: Record<string, any>;
  classification: "observed_fact" | "heuristic_flag" | "confirmed_threat";
  status: "OPEN" | "ACKNOWLEDGED" | "RESOLVED";
  suggested_action?: string;
  created_at: string;
};

export type EnrollmentToken = {
  token: string;
  created_by: string;
  expires_at: string;
  used: number;
  used_by_device_id?: string;
  created_at: string;
};

// Personal Assistant & User-Controlled Memory Types
export interface JarvisReminder {
  id: number;
  user_id: string;
  title: string;
  due_time?: string;
  priority: string;
  completed: boolean | number;
  created_at: string;
}

export interface JarvisNote {
  id: number;
  user_id: string;
  title: string;
  content: string;
  tags: string[];
  created_at: string;
  updated_at: string;
}

export interface JarvisTodo {
  id: number;
  user_id: string;
  task: string;
  completed: boolean | number;
  priority: string;
  created_at: string;
}

export interface JarvisMemory {
  id: number;
  user_id: string;
  memory_key: string;
  memory_value: string;
  category: string;
  created_at: string;
  updated_at: string;
}

export interface JarvisSystemStatus {
  status: string;
  zero_trust_status: string;
  cloud_processing_consent: boolean;
  local_mode_active: boolean;
  providers: Record<string, {
    name: string;
    available: boolean;
    status: string;
    mode?: string;
    languages?: string[];
    requires_consent?: boolean;
    consent_granted?: boolean;
  }>;
  approved_apps: string[];
  security_safeguards: Record<string, boolean>;
}

export interface ReLabIndicator {
  api: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  mitre_technique: string;
  description: string;
}

export interface ReLabSection {
  name: string;
  virtual_size: number;
  virtual_address: string;
  raw_size: number;
  entropy: number;
  is_packed: boolean;
}

export interface ReLabAnalysis {
  id: string;
  filename: string;
  file_size: number;
  size_formatted?: string;
  sha256_hash: string;
  sha1_hash: string;
  md5_hash: string;
  file_type: string;
  mime_type?: string;
  entropy: number;
  is_packed: boolean;
  analysis_mode: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "BENIGN";
  verdict: string;
  confidence: number;
  summary: string;
  indicators: ReLabIndicator[];
  yara_matches: Array<{
    rule_id: string;
    rule_name: string;
    description: string;
    severity: string;
  }>;
  yara_engine_status?: string;
  strings_summary?: {
    total_extracted: number;
    sample_strings: string[];
    urls: string[];
    ips: string[];
    paths: string[];
    reg_keys: string[];
  };
  pe_metadata?: {
    is_valid_pe?: boolean;
    machine?: string;
    architecture?: string;
    subsystem?: string;
    compile_timestamp?: string;
    entry_point?: string;
    sections_count?: number;
    sections?: ReLabSection[];
    packed_sections_detected?: number;
    suspected_packing?: boolean;
  };
  elf_metadata?: {
    is_valid_elf?: boolean;
    bitness?: string;
    endianness?: string;
    os_abi?: string;
    file_type?: string;
    machine?: string;
    entry_point?: string;
  };
  source_analysis?: {
    language_evaluated?: string;
    total_security_findings?: number;
    findings?: Array<{
      type: string;
      line?: number;
      severity: string;
      code_snippet: string;
      remediation: string;
    }>;
    redacted_secret_instances?: number;
    high_entropy_payload_blobs?: number;
    is_suspicious_script?: boolean;
  };
  ghidra_status?: {
    installed: boolean;
    status: string;
    detail: string;
    setup_guide?: string;
  };
  sandbox_status?: {
    host_execution: string;
    sandbox_isolation: string;
    default_mode: string;
    disclaimer: string;
  };
  ai_explanation_en?: string;
  ai_explanation_hinglish?: string;
  report?: any;
  created_at: string;
}

export interface ReLabToolsStatus {
  ghidra: {
    installed: boolean;
    status: string;
    ghidra_home?: string;
    detail: string;
    setup_guide?: string;
  };
  yara: {
    native_installed: boolean;
    engine: string;
    status: string;
    detail: string;
  };
  sandbox: {
    host_execution: string;
    sandbox_isolation: string;
    default_mode: string;
    disclaimer: string;
  };
}

// =============================================================================
// REA (REVERSE ENGINEER ANYTHING) TYPES
// =============================================================================

export interface ReaStatus {
  installed: boolean;
  version: string;
  node_version: string;
  node_path: string;
  command_path: string;
  providers: Array<{
    id: string;
    name: string;
    version?: string | null;
    status: string;
    code?: string | null;
    reason?: string | null;
    selected?: boolean;
  }>;
  capabilities: {
    javascript_electron: boolean;
    dotnet_assemblies: boolean;
    sqlite_snapshots: boolean;
    model_artifacts: boolean;
    go_binaries: boolean;
    wasm_artifacts: boolean;
    native_disassembly: boolean;
  };
  supported_workflows: string[];
  zero_trust_status: string;
  sandbox_policy: string;
}

export interface ReaInvestigation {
  analysis_id: string;
  success: boolean;
  workflow: string;
  target_path: string;
  filename: string;
  file_size: number;
  hashes: {
    sha256: string;
    sha1: string;
    md5: string;
    size_bytes: number;
  };
  exit_code: number;
  summary: string;
  confidence: string;
  limitations: string[];
  evidence: any;
  stderr_diagnostics?: string;
  raw_result: any;
  amoja_briefing?: {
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
  };
}

export interface ReaAuthorizedTarget {
  id: string;
  name: string;
  kind: string;
  format: string;
  path: string;
  absolute_path: string;
  recommended_workflow: string;
  is_harmless_test_app: boolean;
  description: string;
  safety_posture: string;
  permission_required: string;
}

export interface ReaTargetValidation {
  valid: boolean;
  status: "AUTHORIZED" | "DENIED" | "NOT_FOUND";
  target_path: string;
  resolved_path: string;
  is_directory?: boolean;
  filename?: string;
  file_size?: number;
  recommended_workflow?: string;
  supported_workflows?: string[];
  safety_posture?: string;
  isolation?: string;
  permission_granted?: boolean;
  error?: string;
  code?: string;
}

export interface ReaForensicReport {
  report_id: string;
  analysis_id: string;
  filename: string;
  workflow: string;
  created_at: string;
  sha256: string;
  verdict: "COMPLETED" | "LIMITED";
  markdown_report: string;
  structured_data: {
    summary: string;
    observed_facts: string[];
    inferred_risks: string[];
    limitations: string[];
    hashes: Record<string, string>;
    exit_code: number;
  };
}

export interface AIChatRequestPayload {
  message: string;
  session_id?: string;
  mode?: "local" | "online" | "auto";
  provider?: "auto" | "local" | "gemini" | "openai" | "anthropic" | "heuristic";
  model?: string;
  system_prompt?: string;
  temperature?: number;
  max_tokens?: number;
  language?: string;
  allow_fallback?: boolean;
  conversation_history?: Array<{ role: string; content: string }>;
}

export interface OllamaHealthPayload {
  reachable: boolean;
  base_url: string;
  target_model: string;
  model_installed: boolean;
  installed_models: string[];
  active_loaded_model?: string | null;
  gpu_offload?: string | null;
  latency_ms: number;
  error?: string | null;
}

export interface AIStreamChunkPayload {
  token?: string;
  done?: boolean;
  error?: string;
  blocked?: boolean;
  model?: string;
  total_duration_ms?: number;
}

export interface AIChatResponsePayload {
  response: string;
  speech_text?: string;
  provider_used: string;
  model_used: string;
  ai_mode_used?: "local" | "online" | "auto" | string;
  is_local: boolean;
  fallback_occurred: boolean;
  fallback_reason?: string;
  execution_time_ms: number;
  session_id?: string;
  language_detected: string;
  created_at: string;
}

export interface AIHealthResponsePayload {
  status: "HEALTHY" | "DEGRADED" | "OFFLINE";
  local_runtime: {
    online: boolean;
    base_url: string;
    default_model: string;
    model_installed: boolean;
    installed_models: string[];
    models_count: number;
    error?: string | null;
  };
  cloud_providers: {
    gemini?: { configured: boolean; model: string };
    openai?: { configured: boolean; model: string };
    anthropic?: { configured: boolean; model: string };
  };
  active_default_provider: string;
  storage: {
    c_drive: { free_gb: number; total_gb: number; percent_used: number };
    e_drive?: { free_gb: number; total_gb: number; percent_used: number } | null;
    models_dir: string;
  };
  timestamp: string;
}

export interface AIProvidersResponsePayload {
  default_provider: string;
  configured_providers: Array<{
    id: string;
    name: string;
    type: string;
    model?: string;
    endpoint?: string;
    configured?: boolean;
    is_offline?: boolean;
    description: string;
  }>;
}

export interface AIInferenceTestResultPayload {
  model_type: "local" | "online";
  provider: string;
  model: string;
  status: "PASS" | "FAIL";
  latency_ms: number;
  test_prompt: string;
  response?: string | null;
  error?: string | null;
  tested_at: string;
}

export interface AIDualModelStatusPayload {
  current_mode: "local" | "online" | "auto";
  local_model: {
    name: string;
    runtime: string;
    endpoint: string;
    online: boolean;
    model_installed: boolean;
    installed_models: string[];
    last_test?: AIInferenceTestResultPayload | null;
    status: string;
  };
  online_model: {
    provider: string;
    model: string;
    configured: boolean;
    last_test?: AIInferenceTestResultPayload | null;
    status: string;
  };
  storage: {
    c_drive: { free_gb: number; total_gb: number; percent_used: number };
    e_drive?: { free_gb: number; total_gb: number; percent_used: number } | null;
    models_dir: string;
  };
  active_in_ui: string;
  both_working: boolean;
  timestamp: string;
}

// ============================================================================
// 3D CYBER NETWORK GLOBE & TARGETED SCANNER TYPES
// ============================================================================

export interface GlobeNode {
  id: string;
  ip_address: string;
  hostname: string;
  mac_address?: string | null;
  status: string;
  in_baseline: boolean;
  first_seen?: string;
  last_seen?: string;
  latency_ms?: number;
  is_private: boolean;
  geolocated: boolean;
  latitude?: number | null;
  longitude?: number | null;
  city?: string;
  country?: string;
  country_code?: string;
  isp?: string;
  location_confidence: string;
  display_location: string;
  open_ports: Array<{
    port: number;
    protocol: string;
    service_name: string;
    state?: string;
    banner?: string;
  }>;
  open_ports_count: number;
  alerts: Array<{
    id: number;
    severity: string;
    title: string;
    observed_fact: string;
    suspected_threat: string;
    created_at?: string;
  }>;
  indicator: "ONLINE_HEALTHY" | "ALERT_WARNING" | "ALERT_CRITICAL" | "OFFLINE";
  marker_color: string;
  size: number;
  virtual_role?: "GATEWAY" | "SERVER" | "WORKSTATION" | "IOT_DEVICE";
  virtual_x?: number;
  virtual_y?: number;
}

export interface GlobeArc {
  id: string;
  source_ip: string;
  target_ip: string;
  start_lat: number;
  start_lng: number;
  end_lat: number;
  end_lng: number;
  protocol: string;
  port: number;
  color: string;
  stroke: number;
  dash_length: number;
  dash_gap: number;
  dash_speed: number;
  telemetry_source: string;
  packets_observed?: number;
  bytes_transferred?: number;
}

export interface GlobeTelemetryResponse {
  status: string;
  mode: "live" | "demo";
  is_demo_mode: boolean;
  simulation_banner?: string;
  timestamp: string;
  nmap_installed: boolean;
  tshark_installed: boolean;
  summary: {
    total_hosts: number;
    online_hosts: number;
    offline_hosts: number;
    public_hosts_count: number;
    private_lan_hosts_count: number;
    total_open_ports: number;
    unbaselined_discrepancies: number;
    active_alerts_count: number;
  };
  globe_nodes: GlobeNode[];
  virtual_lan_nodes: GlobeNode[];
  connection_arcs: GlobeArc[];
  recent_alerts: any[];
  recent_jobs: any[];
}

export interface GlobeScanStatus {
  tool_status: {
    nmap_installed: boolean;
    nmap_path?: string | null;
    nmap_version?: string | null;
    supported_profiles: string[];
    native_engine_ready: boolean;
  };
  active_scan: {
    is_scanning: boolean;
    job_id?: string | null;
    target?: string | null;
    profile?: string | null;
    started_at?: string | null;
    progress_pct: number;
    status_message: string;
    discovered_hosts_count: number;
    tool_used: string;
    error?: string | null;
    supported_profiles: Array<{
      id: string;
      name: string;
      description: string;
      ports_count: number;
    }>;
  };
}

export interface DeviceDetailResponse {
  device: GlobeNode & {
    geolocation: {
      is_private: boolean;
      geolocated: boolean;
      city?: string;
      region?: string;
      country?: string;
      isp?: string;
      location_confidence: string;
      display_location: string;
      note?: string;
    };
    relevant_findings: Array<{
      severity: string;
      title: string;
      detail: string;
      recommendation: string;
    }>;
  };
}

export interface AIHostExplanation {
  analyst_verdict: "ALLOW" | "BLOCK" | "ASK_HUMAN";
  risk_score: number;
  confidence_level: "HIGH" | "MEDIUM" | "LOW";
  summary: string;
  evidence_chain: string[];
  contributing_factors: string[];
  recommended_defensive_actions: string[];
  uncertainty_label: string;
  target_ip: string;
  hostname: string;
  is_private: boolean;
  location_confidence: string;
  actual_observed_ports: string[];
  verified_evidence_statement: string;
}

export interface TrafficStreamResponse {
  packets: Array<{
    timestamp: string;
    src: string;
    dst: string;
    src_port?: number;
    dst_port?: number;
    protocol: string;
    length: number;
    info: string;
  }>;
  metrics: {
    tcp_stream_rate: string;
    udp_stream_rate: string;
    active_connections: number;
    tshark_installed: boolean;
  };
}

export type GlobalThreatMode = "local" | "global" | "combined";

export interface GlobalThreatIntelStatus {
  provider: string;
  reference_url: string;
  supported_integration_method: string;
  official_public_api_available: boolean;
  official_embed_code_available: boolean;
  data_scope: string;
  local_data_isolation: string;
  data_leakage_risk: string;
  embedding_technical_notes: string;
}

export interface GlobalThreatIntelExplanation {
  title: string;
  status: string;
  timestamp: string;
  global_threat_intel: {
    source: string;
    feed_type: string;
    data_interface_status: string;
    typical_attack_vectors: string[];
    threat_landscape_summary: string;
  };
  local_network_findings: {
    source: string;
    discovered_hosts_count: number;
    active_alerts_count: number;
    top_exposed_ports: string[];
    telemetry_egress_policy: string;
  };
  comparative_analysis: {
    data_merging_policy: string;
    key_distinction: string;
    posture_recommendation: string;
  };
  spoken_briefing: string;
  privacy_guarantee: string;
}
