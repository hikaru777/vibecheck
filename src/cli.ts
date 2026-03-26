#!/usr/bin/env node

import { Command } from "commander";
import { statSync } from "node:fs";
import { resolve } from "node:path";
import Anthropic from "@anthropic-ai/sdk";
import { readSourceFile, readSourceDirectory } from "./scanner/file-reader.js";
import { analyzeFile } from "./analysis/red-team.js";
import { getVectorsByIds } from "./analysis/vectors.js";
import type { Report, ScanResult, Severity, Finding } from "./analysis/types.js";
import { SEVERITY_ORDER } from "./analysis/types.js";
import { formatText, formatJSON } from "./report/formatter.js";
import { loadConfig } from "./config/vibecheck.js";

const program = new Command();

program
  .name("vibecheck")
  .description("Adversarial AI code review — Red Team your code with attack PoCs")
  .version("0.1.0");

program
  .command("scan")
  .description("Scan files or directories for security vulnerabilities")
  .argument("<path>", "File or directory to scan")
  .option("-f, --format <format>", "Output format: text or json", "text")
  .option("-m, --model <model>", "AI model to use")
  .option("-v, --vectors <vectors>", "Comma-separated attack vectors (e.g. sqli,xss,auth-bypass)")
  .option("--fail-on <severity>", "Exit with error if findings at this severity or above (critical, high, medium, low)")
  .option("--api-key <key>", "Anthropic API key (or set ANTHROPIC_API_KEY env)")
  .action(async (targetPath: string, options: Record<string, string | undefined>) => {
    const absPath = resolve(targetPath);
    const config = loadConfig(process.cwd());

    // Resolve API key
    const apiKey = options["api-key"] ?? options.apiKey ?? process.env.ANTHROPIC_API_KEY;
    if (!apiKey) {
      console.error("Error: ANTHROPIC_API_KEY not set. Pass --api-key or set the environment variable.");
      process.exit(1);
    }

    const client = new Anthropic({ apiKey });
    const model = options.model ?? config.model;
    const vectorIds = (options.vectors ?? config.vectors.join(","))
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const vectors = getVectorsByIds(vectorIds);
    const failOn = (options["fail-on"] ?? options.failOn ?? config.fail_on) as Severity | null;
    const format = options.format ?? "text";

    // Collect source files
    let stat;
    try {
      stat = statSync(absPath);
    } catch {
      console.error(`Error: Path not found: ${absPath}`);
      process.exit(1);
    }

    const sources = stat.isDirectory() ? readSourceDirectory(absPath) : (() => {
      const s = readSourceFile(absPath);
      return s ? [s] : [];
    })();

    if (sources.length === 0) {
      console.error("No supported source files found.");
      process.exit(1);
    }

    // Analyze
    if (format === "text") {
      console.log(`Scanning ${sources.length} file(s) with ${vectors.length} attack vectors...\n`);
    }

    const results: ScanResult[] = [];
    for (const source of sources) {
      if (format === "text") {
        process.stdout.write(`  Analyzing ${source.path}...`);
      }
      const result = await analyzeFile(client, source, vectors, model);
      results.push(result);
      if (format === "text") {
        const count = result.findings.length;
        const suffix = result.error ? ` (error: ${result.error})` : count > 0 ? ` ${count} finding(s)` : " clean";
        console.log(suffix);
      }
    }

    // Build report
    const allFindings = results.flatMap((r) => r.findings);
    const report: Report = {
      summary: {
        files_scanned: sources.length,
        total_findings: allFindings.length,
        critical: allFindings.filter((f) => f.severity === "critical").length,
        high: allFindings.filter((f) => f.severity === "high").length,
        medium: allFindings.filter((f) => f.severity === "medium").length,
        low: allFindings.filter((f) => f.severity === "low").length,
      },
      results,
    };

    // Output
    console.log("");
    if (format === "json") {
      console.log(formatJSON(report));
    } else {
      console.log(formatText(report));
    }

    // CI gate
    if (failOn) {
      const threshold = SEVERITY_ORDER[failOn];
      const hasFailure = allFindings.some((f) => SEVERITY_ORDER[f.severity] >= threshold);
      if (hasFailure) {
        if (format === "text") {
          console.log(`\nFailed: findings at severity '${failOn}' or above detected.`);
        }
        process.exit(1);
      }
    }
  });

program.parse();
