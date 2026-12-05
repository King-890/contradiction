import * as esbuild from "esbuild";
import * as fs from "node:fs";
import * as path from "node:path";

const distDir = path.resolve("dist");
fs.mkdirSync(distDir, { recursive: true });

const banner = {
  js: `import { createRequire as __createRequire } from "node:module"; const require = __createRequire(import.meta.url);`
};

const common = {
  bundle: true,
  platform: "node",
  target: "node20",
  format: "esm",
  sourcemap: false,
  logLevel: "info",
  external: ["typescript", "web-tree-sitter"],
  banner
};

const appBundle = await esbuild.build({
  entryPoints: ["src/mcp/dashboard-client.ts"],
  bundle: true,
  write: false,
  platform: "browser",
  target: "es2022",
  format: "esm",
  minify: true
});

const appJs = appBundle.outputFiles[0]?.text ?? "";
const dashboardHtml = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Contradiction Dashboard</title>
<style>
  :root { color-scheme: light dark; }
  body {
    margin: 0; padding: 14px;
    background: var(--color-background-primary, #0f172a);
    color: var(--color-text-primary, #f8fafc);
    font-family: var(--font-sans, system-ui, -apple-system, sans-serif);
    font-size: 13px;
  }
  .header { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
  .header h2 { margin: 0 0 4px 0; font-size: 16px; }
  .meta { color: var(--color-text-secondary, #94a3b8); font-size: 12px; }
  .header-right { display: flex; align-items: center; gap: 8px; }
  .badge { padding: 4px 10px; border-radius: 999px; font-weight: 600; font-size: 11px; }
  .badge.ok { background: var(--color-background-success, #065f46); color: var(--color-text-success, #a7f3d0); }
  .badge.err { background: var(--color-background-danger, #7f1d1d); color: var(--color-text-danger, #fecaca); }
  .summary-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 12px; }
  .stat { padding: 8px 10px; border-radius: 8px; background: var(--color-background-secondary, #1e293b); border: 1px solid var(--color-border-primary, #334155); }
  .stat span { display: block; font-size: 10px; color: var(--color-text-secondary, #94a3b8); }
  .stat strong { font-size: 18px; }
  .card { padding: 10px; border-radius: 8px; background: var(--color-background-secondary, #1e293b); border: 1px solid var(--color-border-primary, #334155); margin-bottom: 8px; }
  .card-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 6px; }
  .sev { padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; }
  .sev-blocker, .sev-high { background: #991b1b; color: #fee2e2; }
  .sev-medium { background: #92400e; color: #fef3c7; }
  .sev-info { background: #1e3a8a; color: #dbeafe; }
  .verdict { font-size: 11px; color: var(--color-text-secondary, #94a3b8); }
  .loc { font-size: 11px; opacity: 0.9; }
  .claim, .evidence, .fix { margin: 3px 0; line-height: 1.4; }
  .actions { margin-top: 8px; }
  button { cursor: pointer; border-radius: 6px; padding: 5px 10px; font-size: 12px; border: 1px solid var(--color-border-primary, #475569); }
  .btn-primary { background: #0284c7; color: #fff; border-color: #0284c7; }
  .btn-secondary { background: transparent; color: inherit; }
  .empty { padding: 16px; border-radius: 8px; background: var(--color-background-secondary, #1e293b); text-align: center; }
</style>
</head>
<body>
<div id="app"><div class="empty">Connecting Contradiction Dashboard...</div></div>
<script type="module">${appJs}</script>
</body>
</html>`;

fs.writeFileSync(path.join(distDir, "dashboard.html"), dashboardHtml, "utf8");

await Promise.all([
  esbuild.build({
    ...common,
    entryPoints: ["src/hooks/dispatch.ts"],
    outfile: "dist/hooks-dispatch.mjs"
  }),
  esbuild.build({
    ...common,
    entryPoints: ["src/hooks/claude-dispatch.ts"],
    outfile: "dist/claude-dispatch.mjs"
  }),
  esbuild.build({
    ...common,
    entryPoints: ["src/hooks/cursor-dispatch.ts"],
    outfile: "dist/cursor-dispatch.mjs"
  }),
  esbuild.build({
    ...common,
    entryPoints: ["src/mcp/server.ts"],
    outfile: "dist/mcp-server.mjs",
    banner: {
      js: `#!/usr/bin/env node\n${banner.js}`
    }
  }),
  esbuild.build({
    ...common,
    entryPoints: ["src/lsp/lsp-server.ts"],
    outfile: "dist/lsp-server.mjs"
  }),
  esbuild.build({
    ...common,
    entryPoints: ["src/index.ts"],
    outfile: "dist/index.mjs"
  }),
  esbuild.build({
    ...common,
    entryPoints: ["src/cli/cli.ts"],
    outfile: "dist/cli.mjs",
    banner: {
      js: `#!/usr/bin/env node\n${banner.js}`
    }
  })
]);
