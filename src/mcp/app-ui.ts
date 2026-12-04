import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export const DASHBOARD_URI = "ui://contradiction/dashboard.html";

export function loadDashboardHtml(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, "dashboard.html"),
    path.resolve(process.cwd(), "dist", "dashboard.html")
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) {
      return fs.readFileSync(c, "utf8");
    }
  }
  return `<!doctype html><html><body><div id="app">Contradiction Dashboard bundle missing. Run npm run build.</div></body></html>`;
}
