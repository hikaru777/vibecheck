export interface AttackVector {
  id: string;
  name: string;
  cwe: string;
  owasp: string;
  description: string;
}

export const ATTACK_VECTORS: AttackVector[] = [
  // Injection
  { id: "sqli", name: "SQL Injection", cwe: "CWE-89", owasp: "A03:2021", description: "Unsanitized input in SQL queries" },
  { id: "xss", name: "Cross-Site Scripting", cwe: "CWE-79", owasp: "A03:2021", description: "Unsanitized output in HTML context" },
  { id: "cmdi", name: "Command Injection", cwe: "CWE-78", owasp: "A03:2021", description: "Unsanitized input in shell commands" },
  { id: "path", name: "Path Traversal", cwe: "CWE-22", owasp: "A01:2021", description: "Unsanitized file path input" },
  { id: "ssrf", name: "Server-Side Request Forgery", cwe: "CWE-918", owasp: "A10:2021", description: "Unsanitized URLs in server requests" },
  { id: "log-injection", name: "Log Injection", cwe: "CWE-117", owasp: "A09:2021", description: "Unsanitized data in log output" },

  // Authentication & Authorization
  { id: "auth-bypass", name: "Authentication Bypass", cwe: "CWE-287", owasp: "A07:2021", description: "Flawed authentication logic" },
  { id: "idor", name: "Insecure Direct Object Reference", cwe: "CWE-639", owasp: "A01:2021", description: "Missing authorization checks on resources" },
  { id: "jwt", name: "JWT Algorithm Confusion", cwe: "CWE-327", owasp: "A02:2021", description: "Missing algorithm validation in JWT" },
  { id: "session", name: "Session Fixation", cwe: "CWE-384", owasp: "A07:2021", description: "Session not regenerated after auth state change" },
  { id: "mass-assign", name: "Mass Assignment", cwe: "CWE-915", owasp: "A04:2021", description: "Unvalidated object property binding" },
  { id: "rate-limit", name: "Missing Rate Limiting", cwe: "CWE-307", owasp: "A07:2021", description: "No rate limiting on sensitive endpoints" },

  // Data Exposure
  { id: "secrets", name: "Hardcoded Secrets", cwe: "CWE-798", owasp: "A02:2021", description: "API keys, passwords, or tokens in source code" },
  { id: "data-exposure", name: "Sensitive Data Exposure", cwe: "CWE-200", owasp: "A02:2021", description: "Sensitive data in responses, logs, or errors" },
  { id: "insecure-storage", name: "Insecure Token Storage", cwe: "CWE-522", owasp: "A02:2021", description: "Secrets stored in insecure locations" },

  // Vibe Code Patterns (AI-generated specific)
  { id: "permissive-cors", name: "Overly Permissive CORS", cwe: "CWE-942", owasp: "A05:2021", description: "CORS set to allow all origins" },
  { id: "no-validation", name: "Missing Input Validation", cwe: "CWE-20", owasp: "A03:2021", description: "No input validation on user-facing endpoints" },
  { id: "insecure-defaults", name: "Insecure Defaults", cwe: "CWE-1188", owasp: "A05:2021", description: "Security-critical config left at insecure defaults" },
];

export function getVectorsByIds(ids: string[]): AttackVector[] {
  if (ids.length === 0) return ATTACK_VECTORS;
  return ATTACK_VECTORS.filter((v) => ids.includes(v.id));
}
