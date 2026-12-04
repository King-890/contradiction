import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createConnection,
  DiagnosticSeverity,
  TextDocuments,
  TextDocumentSyncKind,
  type Diagnostic,
  type InitializeParams,
  type InitializeResult
} from "vscode-languageserver/node";
import { TextDocument } from "vscode-languageserver-textdocument";
import { analyzeFileWithTreeSitter } from "../core/ast-engine.js";
import { toPosixRel } from "../core/config.js";
import { inspectFileFastPatterns } from "../core/diff-contradictor.js";
import { evaluateInvariantsOnFile, loadInvariants } from "../core/invariants.js";
import { isRuleOrSettingsFile, scanInstructionContent } from "../core/rule-security.js";
import { applyTelemetryFilters } from "../core/telemetry.js";
import { inspectTestIntegrity } from "../core/test-integrity.js";
import type { ContradictionFinding, Severity } from "../core/types.js";

function mapSeverity(sev: Severity): DiagnosticSeverity {
  switch (sev) {
    case "BLOCKER":
    case "HIGH":
      return DiagnosticSeverity.Error;
    case "MEDIUM":
      return DiagnosticSeverity.Warning;
    case "INFO":
      return DiagnosticSeverity.Information;
  }
}

function uriToFsPath(uri: string): string {
  if (uri.startsWith("file://")) {
    try {
      return fileURLToPath(uri);
    } catch {
      return uri;
    }
  }
  return uri;
}

function findWorkspaceRoot(filePath: string, fallbackRoot: string): string {
  let dir = path.dirname(path.resolve(filePath));
  while (true) {
    if (
      fs.existsSync(path.join(dir, ".git")) ||
      fs.existsSync(path.join(dir, ".contradiction")) ||
      fs.existsSync(path.join(dir, "package.json"))
    ) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return fallbackRoot;
}

export async function validateDocumentText(
  uri: string,
  text: string,
  defaultRoot = process.cwd()
): Promise<Diagnostic[]> {
  const fsPath = uriToFsPath(uri);
  const workspaceRoot = findWorkspaceRoot(fsPath, defaultRoot);
  const relPath = toPosixRel(workspaceRoot, fsPath);
  const lines = text.split(/\r?\n/).map((lineText, idx) => ({ line: idx + 1, text: lineText }));

  const raw: ContradictionFinding[] = [];
  if (isRuleOrSettingsFile(relPath)) {
    raw.push(...scanInstructionContent(text, relPath));
  }
  raw.push(...evaluateInvariantsOnFile(workspaceRoot, fsPath, loadInvariants(workspaceRoot)));
  const fastFindings = inspectFileFastPatterns(relPath, lines, text);
  const astFindings = await analyzeFileWithTreeSitter(relPath, text);
  const astCatchLines = new Set(
    astFindings
      .filter((a) => a.id === "AST_EMPTY_CATCH" || a.id === "AST_EMPTY_EXCEPT_PASS")
      .map((a) => a.line)
  );
  raw.push(
    ...fastFindings.filter((f) => !(f.id === "DIFF_SWALLOWED_ERROR" && astCatchLines.has(f.line))),
    ...astFindings,
    ...inspectTestIntegrity({ relPath, content: text })
  );

  const { active } = applyTelemetryFilters(raw, workspaceRoot);
  return active.map((f) => {
    const lineIdx = Math.max(0, (f.line ?? 1) - 1);
    const colIdx = Math.max(0, (f.column ?? 1) - 1);
    const fixHint = f.suggestedFix ? ` | Fix: ${f.suggestedFix.description}` : "";
    return {
      severity: mapSeverity(f.severity),
      range: {
        start: { line: lineIdx, character: colIdx },
        end: { line: lineIdx, character: colIdx + 80 }
      },
      source: "contradiction",
      code: f.id,
      message: `[${f.verdict}] ${f.evidence}${fixHint}`
    };
  });
}

export function startLspServer(): void {
  const connection = createConnection(process.stdin, process.stdout);
  const documents = new TextDocuments(TextDocument);
  let rootFolder = process.cwd();
  const timers = new Map<string, ReturnType<typeof setTimeout>>();

  connection.onInitialize((params: InitializeParams): InitializeResult => {
    if (params.workspaceFolders?.[0]?.uri) {
      rootFolder = uriToFsPath(params.workspaceFolders[0].uri);
    } else if (params.rootUri) {
      rootFolder = uriToFsPath(params.rootUri);
    }
    return {
      capabilities: {
        textDocumentSync: TextDocumentSyncKind.Full
      }
    };
  });

  const scheduleValidate = (doc: TextDocument): void => {
    const prev = timers.get(doc.uri);
    if (prev) clearTimeout(prev);
    const t = setTimeout(async () => {
      try {
        const diagnostics = await validateDocumentText(doc.uri, doc.getText(), rootFolder);
        connection.sendDiagnostics({ uri: doc.uri, diagnostics });
      } catch {
        // Keep LSP responsive even on malformed edits
      }
    }, 180);
    timers.set(doc.uri, t);
  };

  documents.onDidOpen((e) => scheduleValidate(e.document));
  documents.onDidChangeContent((e) => scheduleValidate(e.document));
  documents.onDidSave((e) => scheduleValidate(e.document));
  documents.onDidClose((e) => {
    connection.sendDiagnostics({ uri: e.document.uri, diagnostics: [] });
  });

  documents.listen(connection);
  connection.listen();
}

if (process.argv[1] && /lsp-server\.(?:mjs|ts|js)$/.test(process.argv[1])) {
  startLspServer();
}
