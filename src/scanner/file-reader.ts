import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, extname, resolve } from "node:path";

export interface SourceFile {
  path: string;
  content: string;
  language: string;
}

const LANGUAGE_MAP: Record<string, string> = {
  ".ts": "typescript",
  ".tsx": "typescript",
  ".js": "javascript",
  ".jsx": "javascript",
  ".py": "python",
  ".swift": "swift",
  ".go": "go",
  ".rs": "rust",
  ".java": "java",
  ".rb": "ruby",
  ".php": "php",
  ".cs": "csharp",
  ".kt": "kotlin",
  ".sol": "solidity",
};

const IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  ".build",
  "dist",
  "build",
  "__pycache__",
  ".next",
  "vendor",
  "Pods",
  "DerivedData",
]);

export function detectLanguage(filePath: string): string | null {
  const ext = extname(filePath).toLowerCase();
  return LANGUAGE_MAP[ext] ?? null;
}

export function readSourceFile(filePath: string): SourceFile | null {
  const language = detectLanguage(filePath);
  if (!language) return null;

  const content = readFileSync(resolve(filePath), "utf-8");
  return { path: resolve(filePath), content, language };
}

export function readSourceDirectory(dirPath: string): SourceFile[] {
  const files: SourceFile[] = [];
  walkDir(resolve(dirPath), files);
  return files;
}

function walkDir(dir: string, files: SourceFile[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    const fullPath = join(dir, entry.name);

    if (entry.isDirectory()) {
      if (!IGNORE_DIRS.has(entry.name)) {
        walkDir(fullPath, files);
      }
    } else {
      const source = readSourceFile(fullPath);
      if (source) files.push(source);
    }
  }
}

const MAX_CHUNK_CHARS = 12_000;

export function chunkSource(source: SourceFile): SourceFile[] {
  if (source.content.length <= MAX_CHUNK_CHARS) return [source];

  const lines = source.content.split("\n");
  const chunks: SourceFile[] = [];
  let current = "";
  let chunkIndex = 0;

  for (const line of lines) {
    if (current.length + line.length + 1 > MAX_CHUNK_CHARS && current.length > 0) {
      chunks.push({
        path: `${source.path}#chunk${chunkIndex}`,
        content: current,
        language: source.language,
      });
      current = "";
      chunkIndex++;
    }
    current += line + "\n";
  }

  if (current.trim().length > 0) {
    chunks.push({
      path: `${source.path}#chunk${chunkIndex}`,
      content: current,
      language: source.language,
    });
  }

  return chunks;
}
