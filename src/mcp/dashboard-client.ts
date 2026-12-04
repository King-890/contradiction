import {
  App,
  applyDocumentTheme,
  applyHostStyleVariables
} from "@modelcontextprotocol/ext-apps";

interface DashboardFinding {
  id: string;
  fingerprint: string;
  verdict: string;
  severity: string;
  claim: string;
  evidence: string;
  file?: string;
  line?: number;
  suggestedFix?: { description: string };
}

interface DashboardPayload {
  workspaceRoot: string;
  verdict: string;
  mode: string;
  stacks: string[];
  verifyCommand?: string;
  counts: Record<string, number>;
  findings: DashboardFinding[];
}

const app = new App({ name: "Contradiction", version: "1.0.0" }, {});
let currentPayload: DashboardPayload | null = null;

function esc(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function render(payload: DashboardPayload): void {
  currentPayload = payload;
  const root = document.getElementById("app");
  if (!root) return;

  const badgeClass =
    payload.verdict === "VERIFIED" ? "badge ok" : "badge err";

  const cards = payload.findings.length
    ? payload.findings
        .map(
          (f) => `
      <div class="card">
        <div class="card-head">
          <span class="sev sev-${esc(f.severity.toLowerCase())}">${esc(f.severity)}</span>
          <strong>${esc(f.id)}</strong>
          <span class="verdict">${esc(f.verdict)}</span>
          ${f.file ? `<code class="loc">${esc(f.file)}:${f.line ?? 1}</code>` : ""}
        </div>
        <div class="claim"><strong>Claim:</strong> ${esc(f.claim)}</div>
        <div class="evidence"><strong>Evidence:</strong> ${esc(f.evidence)}</div>
        ${f.suggestedFix ? `<div class="fix"><strong>Fix:</strong> ${esc(f.suggestedFix.description)}</div>` : ""}
        <div class="actions">
          <button class="btn-secondary" data-fp="${esc(f.fingerprint)}" data-rule="${esc(f.id)}">
            Mark Not Useful
          </button>
        </div>
      </div>`
        )
        .join("")
    : `<div class="empty">VERIFIED: 0 active contradiction findings.</div>`;

  root.innerHTML = `
    <div class="header">
      <div>
        <h2>Contradiction Dashboard</h2>
        <div class="meta">Workspace: <code>${esc(payload.workspaceRoot)}</code> · Mode: <strong>${esc(payload.mode)}</strong> · Stacks: ${esc(payload.stacks.join(", ") || "generic")}</div>
      </div>
      <div class="header-right">
        <span class="${badgeClass}">${esc(payload.verdict)}</span>
        <button id="refresh-btn" class="btn-primary">Re-Audit</button>
      </div>
    </div>
    <div class="summary-grid">
      <div class="stat"><span>BLOCKER</span><strong>${payload.counts.BLOCKER ?? 0}</strong></div>
      <div class="stat"><span>HIGH</span><strong>${payload.counts.HIGH ?? 0}</strong></div>
      <div class="stat"><span>MEDIUM</span><strong>${payload.counts.MEDIUM ?? 0}</strong></div>
      <div class="stat"><span>INFO</span><strong>${payload.counts.INFO ?? 0}</strong></div>
    </div>
    <div class="list">${cards}</div>
  `;

  document.getElementById("refresh-btn")?.addEventListener("click", async () => {
    const res = await app.callServerTool({
      name: "contradict_open_dashboard",
      arguments: { workspaceRoot: currentPayload?.workspaceRoot }
    });
    if (res.structuredContent) {
      render(res.structuredContent as unknown as DashboardPayload);
    }
  });

  root.querySelectorAll<HTMLButtonElement>("button[data-fp]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const fp = btn.dataset.fp;
      const ruleId = btn.dataset.rule;
      btn.disabled = true;
      btn.textContent = "Suppressing...";
      await app.callServerTool({
        name: "contradict_feedback",
        arguments: {
          workspaceRoot: currentPayload?.workspaceRoot,
          fingerprint: fp,
          ruleId,
          reason: "Marked not useful from Contradiction Dashboard",
          notUseful: true,
          scope: "project"
        }
      });
      const res = await app.callServerTool({
        name: "contradict_open_dashboard",
        arguments: { workspaceRoot: currentPayload?.workspaceRoot }
      });
      if (res.structuredContent) {
        render(res.structuredContent as unknown as DashboardPayload);
      }
    });
  });
}

app.ontoolinput = () => {
  const root = document.getElementById("app");
  if (root && !currentPayload) {
    root.innerHTML = `<div class="empty">Running adversarial audit...</div>`;
  }
};

app.ontoolresult = (result) => {
  if (result.structuredContent) {
    render(result.structuredContent as unknown as DashboardPayload);
  }
};

app.onhostcontextchanged = (ctx) => {
  if (ctx.theme) applyDocumentTheme(ctx.theme);
  if (ctx.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
};

await app.connect();
const ctx = app.getHostContext();
if (ctx?.theme) applyDocumentTheme(ctx.theme);
if (ctx?.styles?.variables) applyHostStyleVariables(ctx.styles.variables);
