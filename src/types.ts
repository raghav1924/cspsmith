/**
 * CSPSmith Core Domain Types
 * Author: Jatin Sharma (https://jatinsh.netlify.app/)
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export interface SecurityHeadersBundle {
  name: string;
  csp: string;
  hsts?: string;
  xFrameOptions?: string;
  xContentTypeOptions?: string;
  permissionsPolicy?: string;
  referrerPolicy?: string;
}

export interface CspFinding {
  id: string;
  ruleId: string;
  severity: Severity;
  directive: string;
  title: string;
  description: string;
  remediation: string;
}

export interface AttackVectorResult {
  vectorId: string;
  name: string;
  payload: string;
  blocked: boolean;
  reason: string;
}

export interface CspAuditReport {
  bundleName: string;
  healthScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'F';
  directives: Record<string, string[]>;
  findings: CspFinding[];
  attackSimulation: AttackVectorResult[];
  hardenedCsp: string;
  hardenedNextConfig: string;
}
