import Anthropic from "@anthropic-ai/sdk";
import { type SourceFile, chunkSource } from "../scanner/file-reader.js";
import type { Finding, ScanResult } from "./types.js";
import { ATTACK_VECTORS, type AttackVector } from "./vectors.js";

const SYSTEM_PROMPT = `You are an elite penetration tester conducting an authorized security review. Your task is to find exploitable vulnerabilities and demonstrate how an attacker would exploit them.

For each vulnerability:
1. Identify the vulnerability type (CWE ID + OWASP category)
2. Explain the attack scenario in plain language
3. Provide a working Proof of Concept (PoC) exploit code
4. Rate severity: critical / high / medium / low
5. Suggest a specific fix with code

Rules:
- Only report REAL, EXPLOITABLE vulnerabilities — not hypothetical ones
- PoC must be specific to this code, not generic boilerplate
- Include exact line numbers from the source
- If no vulnerabilities found, return empty findings array
- Focus on the most impactful vulnerabilities first
- Maximum 10 findings per file

You MUST respond with valid JSON only, no markdown, no explanation outside JSON.`;

function buildUserPrompt(source: SourceFile, vectors: AttackVector[]): string {
  const vectorList = vectors.map((v) => `- ${v.name} (${v.cwe}): ${v.description}`).join("\n");

  return `Analyze this ${source.language} file for security vulnerabilities.
File: ${source.path}

Focus on these attack vectors:
${vectorList}

Source code:
\`\`\`${source.language}
${source.content}
\`\`\`

Respond with this exact JSON structure:
{
  "findings": [
    {
      "title": "Short description",
      "cwe": "CWE-xxx",
      "owasp": "A0x:20xx",
      "severity": "critical|high|medium|low",
      "location": { "file": "${source.path}", "line": 42 },
      "scenario": "How an attacker would exploit this",
      "poc": "// Working exploit code",
      "fix": "What to change",
      "fix_code": "// Fixed version of the vulnerable code"
    }
  ]
}`;
}

function parseFindings(raw: string, filePath: string): Finding[] {
  try {
    // Strip markdown code fences if present
    let cleaned = raw.trim();
    if (cleaned.startsWith("```")) {
      cleaned = cleaned.replace(/^```(?:json)?\n?/, "").replace(/\n?```$/, "");
    }

    const parsed = JSON.parse(cleaned);
    const findings: Finding[] = (parsed.findings ?? []).map((f: Record<string, unknown>) => ({
      title: String(f.title ?? "Unknown"),
      cwe: String(f.cwe ?? ""),
      owasp: String(f.owasp ?? ""),
      severity: validateSeverity(String(f.severity ?? "medium")),
      location: {
        file: filePath,
        line: Number((f.location as Record<string, unknown>)?.line ?? 0),
      },
      scenario: String(f.scenario ?? ""),
      poc: String(f.poc ?? ""),
      fix: String(f.fix ?? ""),
      fix_code: String(f.fix_code ?? ""),
    }));

    return findings;
  } catch {
    return [];
  }
}

function validateSeverity(s: string): "critical" | "high" | "medium" | "low" {
  if (["critical", "high", "medium", "low"].includes(s)) {
    return s as "critical" | "high" | "medium" | "low";
  }
  return "medium";
}

export async function analyzeFile(
  client: Anthropic,
  source: SourceFile,
  vectors: AttackVector[],
  model: string,
): Promise<ScanResult> {
  const chunks = chunkSource(source);
  const allFindings: Finding[] = [];

  for (const chunk of chunks) {
    try {
      const response = await client.messages.create({
        model,
        max_tokens: 4096,
        system: SYSTEM_PROMPT,
        messages: [{ role: "user", content: buildUserPrompt(chunk, vectors) }],
      });

      const text = response.content
        .filter((block): block is Anthropic.TextBlock => block.type === "text")
        .map((block) => block.text)
        .join("");

      const findings = parseFindings(text, source.path);
      allFindings.push(...findings);
    } catch (error) {
      return {
        file: source.path,
        language: source.language,
        findings: [],
        error: error instanceof Error ? error.message : "Unknown error",
      };
    }
  }

  return {
    file: source.path,
    language: source.language,
    findings: allFindings,
  };
}
