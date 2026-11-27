export type PolicyMode = 'audit' | 'redact' | 'block';
export type PlanTier = 'free' | 'pro' | 'team';

export interface Detection {
  type: string;
  start: number;
  end: number;
  value: string;
}

export interface PolicyRule {
  id: number;
  rule_name: string;
  pattern_type: string;
  mode: PolicyMode;
}

export interface IncidentPayload {
  domain: string;
  threat_types: string[];
  action_taken: 'AUDITED' | 'REDACTED' | 'BLOCKED' | 'SANITIZED_FILE' | 'OCR_BLURRED';
  latency_ms: number;
}
