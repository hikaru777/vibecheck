#!/usr/bin/env node

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { readSourceFile, readSourceDirectory } from "./scanner/file-reader.js";
import { ATTACK_VECTORS, getVectorsByIds } from "./analysis/vectors.js";

const server = new McpServer({
  name: "vibecheck",
  version: "0.1.0",
});

// Tool: scan_file — Read a source file with language detection
server.tool(
  "scan_file",
  "Read a source file and return its content with language detection for security review",
  {
    path: z.string().describe("Absolute path to the source file"),
  },
  async ({ path }) => {
    const source = readSourceFile(path);
    if (!source) {
      return {
        content: [{ type: "text" as const, text: `Error: Could not read or unsupported file: ${path}` }],
      };
    }
    return {
      content: [{
        type: "text" as const,
        text: JSON.stringify({
          file: source.path,
          language: source.language,
          lines: source.content.split("\n").length,
          content: source.content,
        }, null, 2),
      }],
    };
  },
);

// Tool: scan_directory — Scan a directory and list all source files
server.tool(
  "scan_directory",
  "Scan a directory for source files, returning paths and languages",
  {
    path: z.string().describe("Absolute path to the directory"),
  },
  async ({ path }) => {
    const sources = readSourceDirectory(path);
    const summary = sources.map((s) => ({
      file: s.path,
      language: s.language,
      lines: s.content.split("\n").length,
    }));
    return {
      content: [{
        type: "text" as const,
        text: JSON.stringify({ files_found: sources.length, files: summary }, null, 2),
      }],
    };
  },
);

// Tool: get_attack_vectors — Return attack vector definitions
server.tool(
  "get_attack_vectors",
  "Get attack vector definitions (OWASP/CWE) for security analysis. Use these to guide Red Team code review.",
  {
    vectors: z.string().optional().describe("Comma-separated vector IDs to filter (e.g. 'sqli,xss,auth-bypass'). Omit for all vectors."),
  },
  async ({ vectors }) => {
    const ids = vectors ? vectors.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const result = getVectorsByIds(ids);
    return {
      content: [{
        type: "text" as const,
        text: JSON.stringify({ count: result.length, vectors: result }, null, 2),
      }],
    };
  },
);

// Tool: red_team_review — Read file + provide Red Team prompt for Claude to analyze
server.tool(
  "red_team_review",
  "Read a source file and return it with a Red Team analysis prompt. Claude will perform the adversarial security review directly.",
  {
    path: z.string().describe("Absolute path to the source file to review"),
    vectors: z.string().optional().describe("Comma-separated vector IDs to focus on (omit for all)"),
  },
  async ({ path, vectors }) => {
    const source = readSourceFile(path);
    if (!source) {
      return {
        content: [{ type: "text" as const, text: `Error: Could not read or unsupported file: ${path}` }],
      };
    }

    const ids = vectors ? vectors.split(",").map((s) => s.trim()).filter(Boolean) : [];
    const attackVectors = getVectorsByIds(ids);
    const vectorList = attackVectors.map((v) => `- ${v.name} (${v.cwe}, ${v.owasp}): ${v.description}`).join("\n");

    const prompt = `## Red Team Security Review

Analyze this ${source.language} file as an elite penetration tester. Find exploitable vulnerabilities and demonstrate how an attacker would exploit them.

### File: ${source.path}

\`\`\`${source.language}
${source.content}
\`\`\`

### Attack Vectors to Check
${vectorList}

### For each vulnerability found, provide:
1. **Title** — Short description
2. **CWE / OWASP** — Classification
3. **Severity** — critical / high / medium / low
4. **Location** — File and line number
5. **Attack Scenario** — How an attacker exploits this
6. **Proof of Concept** — Working exploit code specific to this codebase
7. **Fix** — What to change, with corrected code

If no vulnerabilities are found, say so clearly.`;

    return {
      content: [{ type: "text" as const, text: prompt }],
    };
  },
);

// Start server
async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch(console.error);
