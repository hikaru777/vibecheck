import chalk from "chalk";
import type { Report, Finding, Severity } from "../analysis/types.js";

function severityColor(severity: Severity): (text: string) => string {
  switch (severity) {
    case "critical": return chalk.bgRed.white.bold;
    case "high": return chalk.red.bold;
    case "medium": return chalk.yellow;
    case "low": return chalk.blue;
  }
}

function severityTag(severity: Severity): string {
  return severityColor(severity)(`[${severity.toUpperCase()}]`);
}

export function formatText(report: Report): string {
  const lines: string[] = [];

  lines.push(chalk.bold("=".repeat(50)));
  lines.push(chalk.bold(`  VibeCheck Report`));
  lines.push(chalk.bold(`  ${report.summary.files_scanned} file(s) scanned, ${report.summary.total_findings} finding(s)`));

  if (report.summary.critical > 0) lines.push(chalk.bgRed.white.bold(`  CRITICAL: ${report.summary.critical}`));
  if (report.summary.high > 0) lines.push(chalk.red.bold(`  HIGH: ${report.summary.high}`));
  if (report.summary.medium > 0) lines.push(chalk.yellow(`  MEDIUM: ${report.summary.medium}`));
  if (report.summary.low > 0) lines.push(chalk.blue(`  LOW: ${report.summary.low}`));

  lines.push(chalk.bold("=".repeat(50)));

  if (report.summary.total_findings === 0) {
    lines.push("");
    lines.push(chalk.green("No vulnerabilities found. Your code looks clean!"));
    return lines.join("\n");
  }

  for (const result of report.results) {
    if (result.error) {
      lines.push("");
      lines.push(chalk.red(`Error analyzing ${result.file}: ${result.error}`));
      continue;
    }

    for (const finding of result.findings) {
      lines.push("");
      lines.push(`${severityTag(finding.severity)} ${chalk.bold(finding.title)}`);
      lines.push(chalk.dim(`  ${finding.location.file}:${finding.location.line}`));
      lines.push(chalk.dim(`  ${finding.cwe} | ${finding.owasp}`));
      lines.push("");
      lines.push(chalk.white(`  Attack Scenario:`));
      lines.push(`  ${finding.scenario}`);

      if (finding.poc) {
        lines.push("");
        lines.push(chalk.red(`  Proof of Concept:`));
        for (const pocLine of finding.poc.split("\n")) {
          lines.push(chalk.dim(`  ${pocLine}`));
        }
      }

      if (finding.fix) {
        lines.push("");
        lines.push(chalk.green(`  Fix:`));
        lines.push(`  ${finding.fix}`);
      }

      if (finding.fix_code) {
        lines.push("");
        lines.push(chalk.green(`  Fixed Code:`));
        for (const fixLine of finding.fix_code.split("\n")) {
          lines.push(chalk.dim(`  ${fixLine}`));
        }
      }

      lines.push(chalk.dim("  " + "-".repeat(46)));
    }
  }

  return lines.join("\n");
}

export function formatJSON(report: Report): string {
  return JSON.stringify(report, null, 2);
}
