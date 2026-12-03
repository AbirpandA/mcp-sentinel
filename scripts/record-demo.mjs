// Records the backup demo video by driving the real Control Room through the
// demo beats (run scan, identity hop, session hijack, real SDK, rug pull,
// apply fix, history), with captions so it works without audio.
//
//   scripts/demo.sh start && scripts/demo.sh check
//   cd scripts && npm install && npm run record      -> ../.demo/backup-demo.webm
//
// Uses the installed Google Chrome (override with CHROME=/path/to/chrome).
import { chromium } from "playwright-core";
import { mkdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", ".demo");
const TMP = join(OUT, "video-tmp");
const CHROME = process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const SIZE = { width: 1600, height: 900 };
rmSync(TMP, { recursive: true, force: true }); // no leftovers from an aborted run
mkdirSync(TMP, { recursive: true });

const browser = await chromium.launch({ executablePath: CHROME });
const context = await browser.newContext({ viewport: SIZE, recordVideo: { dir: TMP, size: SIZE } });
const page = await context.newPage();
const pause = (ms) => page.waitForTimeout(ms);

// Caption bar at the bottom of the screen (or a full card for off-screen beats).
async function caption(text, ms = 3500, card = false) {
  await page.evaluate(([t, isCard]) => {
    let el = document.getElementById("demo-caption");
    if (!el) {
      el = document.createElement("div");
      el.id = "demo-caption";
      document.body.appendChild(el);
    }
    el.style.pointerEvents = "none";
    el.style.cssText = isCard
      ? "position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:80px;background:rgba(19,26,35,.96);color:#d9e0e8;font:500 30px/1.45 'IBM Plex Sans',sans-serif;white-space:pre-line;z-index:9999;text-align:left;pointer-events:none"
      : "position:fixed;left:50%;top:18px;transform:translateX(-50%);max-width:1100px;padding:14px 22px;border-radius:10px;background:rgba(10,14,20,.92);border:1px solid #2a3544;color:#d9e0e8;font:500 22px/1.4 'IBM Plex Sans',sans-serif;z-index:9999;text-align:center;pointer-events:none";
    el.textContent = t;
  }, [text, card]);
  await pause(ms);
}
const clearCaption = () => page.evaluate(() => document.getElementById("demo-caption")?.remove());
const row = (name) => page.locator("tr", { has: page.getByRole("rowheader", { name }) });
const finished = () => page.getByRole("status").filter({ hasText: "Scan finished" }).waitFor({ timeout: 30000 });

await page.goto("http://localhost:3000/", { waitUntil: "networkidle" });
await caption("MCP servers add a hop: AI agent → MCP server → your API.\nDoes each user's identity survive it?", 4500);

await caption("Run a scan: every test user, through the API and through the MCP server.", 2500);
await page.getByRole("button", { name: "Run scan" }).click();
await finished();
await caption("Every check is a status code plus what the policy expects. Red = failed.", 3000);

await row(/^rest-list-invoices/).evaluate((el) => { el.scrollIntoView({ block: "start" }); window.scrollBy(0, -140); });
await row(/^rest-list-invoices/).evaluate((el) => (el.style.outline = "2px solid #6fa8e6"));
await row(/^mcp-list-invoices/).evaluate((el) => (el.style.outline = "2px solid #f0525a"));
await caption("Same data, two doors: the REST list is green, its MCP twin is red.", 4000);

await page.locator('[aria-label="Identity hop"]').evaluate((el) => el.scrollIntoView({ block: "center" }));
await caption("Alice called the tool as Alice. The backend authorized it as svc-mcp, and she got Globex invoices. Every call returned 200.", 5500);

await row(/^probe-session-binding/).getByRole("button", { name: /^user_b:/ }).click();
await page.locator('[aria-label="Identity hop"]').evaluate((el) => el.scrollIntoView({ block: "center" }));
await caption("Sessions too: Bob replays Alice's session id with his own token and becomes Alice.", 4500);

await caption(
  "On real code: the official MCP Python SDK, unmodified\n\n" +
  "mcp==1.27.1 (CVE-2026-52869)\n  SESSION-HIJACK: bob's token + alice's session → served as u-alice\n\n" +
  "mcp==1.27.2\n  replay rejected with 404 → 100/100",
  7000, true);
await clearCaption();

await page.evaluate(() => window.scrollTo(0, 0));
await page.getByRole("button", { name: "Trigger rug pull" }).click();
await finished();
await page.getByRole("button", { name: /changed after pinning/ }).first().click();
await page.getByText("What changed in the tool").evaluate((el) => el.scrollIntoView({ block: "center" }));
await caption("Tool definitions are pinned with SHA-256. A rug pull shows up as a field-by-field diff.", 5000);

await page.evaluate(() => window.scrollTo(0, 0));
await page.getByRole("button", { name: "Apply fix and re-scan" }).click();
await finished();
await page.locator('[aria-label="Posture score"]').getByText("100", { exact: true }).waitFor();
await caption("Apply the fixes and re-scan: 100/100. Every finding came with a fix to paste.", 4000);

await page.getByRole("link", { name: "History" }).click();
await page.getByText("Posture score per scan").waitFor();
await caption("Every scan is saved. Deterministic, offline, CI-ready. MCP Sentinel.", 4500);

const video = page.video();
await context.close(); // finishes writing this recording
await video.saveAs(join(OUT, "backup-demo.webm"));
await browser.close();
rmSync(TMP, { recursive: true, force: true });
console.log("saved", join(OUT, "backup-demo.webm"));
