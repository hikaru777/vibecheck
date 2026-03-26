export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  title: string;
  cwe: string;
  owasp: string;
  severity: Severity;
  location: {
    file: string;
    line: number;
  };
  scenario: string;
  poc: string;
  fix: string;
  fix_code: string;
}

export interface ScanResult {
  file: string;
  language: string;
  findings: Finding[];
  error?: string;
}

export interface Report {
  summary: {
    files_scanned: number;
    total_findings: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  results: ScanResult[];
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};
