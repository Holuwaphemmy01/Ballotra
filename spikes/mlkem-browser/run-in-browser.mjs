// Starts the Vite dev server, opens the spike page in a real headless browser
// (the locally installed Microsoft Edge or Chrome, via playwright-core), and prints the result.
import { createServer } from "vite";
import { chromium } from "playwright-core";

const server = await createServer({ server: { port: 5199, strictPort: true }, logLevel: "error" });
await server.listen();
const url = "http://localhost:5199/";

let browser;
for (const channel of ["msedge", "chrome"]) {
  try { browser = await chromium.launch({ channel, headless: true }); console.log(`browser: ${channel}`); break; } catch { /* try next */ }
}
if (!browser) { console.error("No Edge or Chrome found"); process.exit(2); }

try {
  const page = await browser.newPage();
  page.on("pageerror", (e) => console.error("pageerror:", e.message));
  await page.goto(url);
  await page.waitForFunction(() => window.__SPIKE_RESULT__ !== undefined, null, { timeout: 120_000 });
  const result = await page.evaluate(() => window.__SPIKE_RESULT__);
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = result.allPass ? 0 : 1;
} finally {
  await browser.close();
  await server.close();
}
