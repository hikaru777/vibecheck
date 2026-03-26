import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

export interface VibeCheckConfig {
  model: string;
  vectors: string[];
  exclude: string[];
  fail_on: string | null;
}

const DEFAULT_CONFIG: VibeCheckConfig = {
  model: "claude-sonnet-4-20250514",
  vectors: [],
  exclude: [],
  fail_on: null,
};

const CONFIG_FILES = [".vibecheckrc", ".vibecheckrc.json", "vibecheck.config.json"];

export function loadConfig(dir: string): VibeCheckConfig {
  for (const name of CONFIG_FILES) {
    const path = join(dir, name);
    if (existsSync(path)) {
      try {
        const content = readFileSync(path, "utf-8");
        const parsed = JSON.parse(content);
        return { ...DEFAULT_CONFIG, ...parsed };
      } catch {
        // Invalid config, use defaults
      }
    }
  }
  return DEFAULT_CONFIG;
}
