# VibeCheck

Adversarial AI code review — Red Team your code with attack PoCs.

Available as a **standalone CLI** and an **MCP Server** for Claude Code / Cursor / Windsurf integration.

## Install

```bash
npm install -g vibecheck-cli
```

## MCP Server (Recommended)

Add to your Claude Code config (`~/.claude/claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "vibecheck": {
      "command": "vibecheck-mcp"
    }
  }
}
```

Then in Claude Code, just say:

> "Red team review my auth.ts file"

### MCP Tools

| Tool | Description |
|------|-------------|
| `red_team_review` | Read a file + generate Red Team analysis prompt with attack vectors |
| `scan_file` | Read a source file with language detection |
| `scan_directory` | List all source files in a directory |
| `get_attack_vectors` | Get OWASP/CWE attack vector definitions |

No API key needed — your existing Claude subscription does the analysis.

## Standalone CLI

```bash
export ANTHROPIC_API_KEY=sk-ant-...

# Scan a file
vibecheck scan src/auth.ts

# Scan a directory
vibecheck scan ./src

# CI/CD: fail on high+ severity
vibecheck scan ./src --fail-on high

# JSON output
vibecheck scan ./src --format json

# Focus on specific vectors
vibecheck scan ./src --vectors sqli,xss,auth-bypass
```

## Attack Vectors (18 built-in)

| Category | Vectors |
|----------|---------|
| Injection | SQL Injection, XSS, Command Injection, Path Traversal, SSRF, Log Injection |
| Auth | Auth Bypass, IDOR, JWT Confusion, Session Fixation, Mass Assignment, Rate Limiting |
| Data | Hardcoded Secrets, Data Exposure, Insecure Storage |
| Vibe Code | Permissive CORS, Missing Validation, Insecure Defaults |

## Supported Languages

TypeScript, JavaScript, Python, Swift, Go, Rust, Java, Ruby, PHP, C#, Kotlin, Solidity

## Configuration

Create `.vibecheckrc` in your project root:

```json
{
  "vectors": ["sqli", "xss", "auth-bypass"],
  "exclude": ["test/", "fixtures/"],
  "fail_on": "high"
}
```

## License

MIT
