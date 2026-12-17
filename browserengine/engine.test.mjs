import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { createServer as createHTTPSServer } from "node:https";
import { access, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

const enginePath = fileURLToPath(new URL("./engine.mjs", import.meta.url));
const stderr = [];

function waitFor(events, predicate, timeout = 15_000) {
  const existing = events.find(predicate);
  if (existing) return Promise.resolve(existing);
  return new Promise((resolve, reject) => {
    const started = Date.now();
    const timer = setInterval(() => {
      const event = events.find(predicate);
      if (event) {
        clearInterval(timer);
        resolve(event);
      } else if (Date.now() - started > timeout) {
        clearInterval(timer);
        reject(new Error(`timed out waiting for browser event; saw ${[...new Set(events.map((item) => item.type))].join(", ")}; recent=${JSON.stringify(events.filter((item) => item.type !== "frame").slice(-12))}; console=${JSON.stringify(events.filter((item) => item.type === "console" || item.type === "page_error"))}; stderr=${stderr.join("")}`));
      }
    }, 25);
  });
}

async function closeChild(child) {
  if (child.exitCode !== null) return;
  child.stdin.end();
  const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
  await new Promise((resolve) => child.once("exit", resolve));
  clearTimeout(timer);
}

test("Playwright worker discovers, streams, enforces scope, records evidence and switches mode", { timeout: 120_000 }, async (t) => {
  let crossOriginUpgrades = 0;
  let crossOriginRequests = 0;
  const crossOriginServer = createServer((_req, res) => {
    crossOriginRequests += 1;
    res.end("outside scope");
  });
  crossOriginServer.on("upgrade", (_req, socket) => {
    crossOriginUpgrades += 1;
    socket.destroy();
  });
  await new Promise((resolve) => crossOriginServer.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => crossOriginServer.close(resolve)));
  const crossOriginPort = crossOriginServer.address().port;
  let sameOriginUpgrades = 0;
  let serviceWorkerRequests = 0;
  let targetRequests = 0;
  const server = createServer((req, res) => {
    targetRequests += 1;
    res.setHeader("Content-Type", "text/html");
    res.setHeader("X-Content-Type-Options", "nosniff");
    if (req.url === "/sw.js") {
      serviceWorkerRequests += 1;
      res.setHeader("Content-Type", "text/javascript");
      res.end("self.addEventListener('install', () => self.skipWaiting());");
      return;
    }
    if (req.url === "/same-redirect") {
      res.writeHead(302, { Location: "/next" });
      res.end();
      return;
    }
    if (req.url === "/cross-redirect") {
      res.writeHead(302, { Location: `http://127.0.0.1:${crossOriginPort}/redirected` });
      res.end();
      return;
    }
    if (req.url === "/popup-target") {
      res.end(`<!doctype html><title>Popup</title><script>location.href='http://127.0.0.1:${crossOriginPort}/popup-target';</script>`);
      return;
    }
    if (req.url === "/next") {
      res.end("<!doctype html><title>Next page</title><h1>Next</h1>");
      return;
    }
    res.end(`<!doctype html><title>Authorized target</title><h1>Browser test</h1><a href="/next">Next</a><form method="post"><input name="q"><button>Send</button></form><script>
      navigator.serviceWorker?.register('/sw.js').catch(() => {});
      const same = new WebSocket('ws://' + location.host + '/socket');
      same.onopen = () => { console.error('same websocket open'); same.close(); };
      same.onerror = () => console.error('same websocket error', same.readyState);
      const cross = new WebSocket('ws://127.0.0.1:${crossOriginPort}/socket');
      cross.onerror = () => console.error('cross websocket error', cross.readyState);
      window.open('/popup-target');
    </script>`);
  });
  server.on("upgrade", (req, socket) => {
    if (req.url !== "/socket") {
      socket.destroy();
      return;
    }
    sameOriginUpgrades += 1;
    const accept = createHash("sha1")
      .update(`${req.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`, () => socket.end());
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;
  const artifactDir = await mkdtemp(join(tmpdir(), "devnox-browser-test-"));
  t.after(() => rm(artifactDir, { recursive: true, force: true }));
  const env = {
    ...process.env,
    ARTEX_PLAYWRIGHT_MODULE: process.env.ARTEX_PLAYWRIGHT_MODULE || "playwright",
  };
  const child = spawn(process.execPath, [enginePath], { env, stdio: ["pipe", "pipe", "pipe"] });
  t.after(() => closeChild(child));
  const events = [];
  child.stderr.on("data", (chunk) => stderr.push(chunk.toString()));
  const rl = readline.createInterface({ input: child.stdout });
  rl.on("line", (line) => events.push(JSON.parse(line)));
  child.stdin.write(`${JSON.stringify({
    type: "start",
    config: {
      targetUrl: `http://127.0.0.1:${port}/`,
      mode: "headless",
      maxPages: 2,
      maxActions: 6,
      maxMinutes: 1,
      actionDelayMs: 5000,
      artifactDir,
      checks: ["headers", "cookies", "forms"],
    },
  })}\n`);

  await waitFor(events, (event) => event.type === "ready");
  await waitFor(events, (event) => event.type === "frame");
  await waitFor(events, () => sameOriginUpgrades > 0);
  await waitFor(events, (event) => event.type === "scope_blocked" && event.reason === "cross_origin_websocket");
  await waitFor(events, (event) => event.type === "scope_blocked" && event.reason === "cross_origin_navigation" && event.url.includes("/popup-target"));
  assert.equal(events.filter((event) => event.type === "popup_opened").length, 1, "main page was reported as a popup or popup telemetry was duplicated");
  assert.ok(events.filter((event) => event.type === "page").every((event) => event.url.startsWith(`http://127.0.0.1:${port}/`)), "popup navigation changed the campaign page");

  const hasXvfb = spawnSync("sh", ["-c", "command -v Xvfb"], { stdio: "ignore" }).status === 0;
  if (hasXvfb && process.env.ARTEX_BROWSER_TEST_VISIBLE === "1") {
    child.stdin.write(`${JSON.stringify({ type: "mode", mode: "visible" })}\n`);
    const visible = await waitFor(events, (event) => event.type === "mode_changed" && event.mode === "visible" && event.changed === true);
    assert.equal(visible.mode, "visible");
    assert.ok(!events.some((event) => event.type === "campaign_completed"), "visible switch waited for campaign completion");
    child.stdin.write(`${JSON.stringify({ type: "mode", mode: "headless" })}\n`);
    const headless = await waitFor(events, (event) => event.type === "mode_changed" && event.mode === "headless" && event.changed === true);
    assert.equal(headless.mode, "headless");
    assert.ok(!events.some((event) => event.type === "campaign_completed"), "headless switch waited for campaign completion");
  }

  await waitFor(events, (event) => event.type === "campaign_completed");
  assert.equal(events.filter((event) => event.type === "campaign_completed").length, 1, "mode switching restarted the logical campaign");
  assert.ok(events.some((event) => event.type === "page" && event.url.includes(`:${port}`)));
  assert.ok(events.some((event) => event.type === "finding" && event.category === "csrf"));
  assert.ok(targetRequests > 0, "target traffic must pass through the worker");
  assert.equal(crossOriginUpgrades, 0, "cross-origin WebSocket reached the second server");
  assert.equal(crossOriginRequests, 0, "cross-origin popup reached the second server");
  assert.equal(serviceWorkerRequests, 0, "service worker script was fetched");

  child.stdin.write(`${JSON.stringify({ type: "action", action: { kind: "navigate", url: "https://example.invalid/" } })}\n`);
  const blocked = await waitFor(events, (event) => event.type === "command_error" && /outside authorized origin/.test(event.message));
  assert.match(blocked.message, /outside authorized origin/);

  child.stdin.write(`${JSON.stringify({ type: "action", action: { kind: "navigate", url: `http://127.0.0.1:${port}/same-redirect` } })}\n`);
  await waitFor(events, (event) => event.type === "command_ok" && event.command === "action");
  await waitFor(events, (event) => event.type === "page" && event.url.endsWith("/next"));

  child.stdin.write(`${JSON.stringify({ type: "action", action: { kind: "navigate", url: `http://127.0.0.1:${port}/cross-redirect` } })}\n`);
  await waitFor(events, (event) => event.type === "command_error" && event.command === "action" && /outside authorized origin|ERR_BLOCKED_BY_CLIENT/.test(event.message));
  await waitFor(events, (event) => event.type === "scope_blocked" && event.reason === "outside_authorized_origin" && event.url.includes(`:${crossOriginPort}`));
  assert.equal(crossOriginRequests, 0, "cross-origin redirect reached the second server");
  assert.ok(events.filter((event) => event.type === "navigation_completed").every((event) => event.url.startsWith(`http://127.0.0.1:${port}/`)), "blocked redirect was reported as completed navigation");

  const artifact = await waitFor(events, (event) => event.type === "artifact");
  await access(join(artifactDir, artifact.name));
  const bytes = await readFile(join(artifactDir, artifact.name));
  assert.ok(bytes.length > 1000, "screenshot should contain image data");

  child.stdin.write(`${JSON.stringify({ type: "stop", reason: "test" })}\n`);
  await waitFor(events, (event) => event.type === "finished");
  assert.deepEqual(stderr, []);
});

test("HTTPS CONNECT tunneling preserves origin and private-network confinement", { timeout: 120_000 }, async (t) => {
  const fixtureDir = await mkdtemp(join(tmpdir(), "devnox-browser-https-test-"));
  t.after(() => rm(fixtureDir, { recursive: true, force: true }));
  const keyPath = join(fixtureDir, "key.pem");
  const certPath = join(fixtureDir, "cert.pem");
  const generated = spawnSync("openssl", [
    "req", "-x509", "-newkey", "rsa:2048", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "1",
    "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
  ], { stdio: "ignore" });
  assert.equal(generated.status, 0, "openssl is required to create the local TLS fixture");

  let crossOriginRequests = 0;
  const crossOriginServer = createHTTPSServer({ key: await readFile(keyPath), cert: await readFile(certPath) }, (_req, res) => {
    crossOriginRequests += 1;
    res.end("outside scope");
  });
  await new Promise((resolve) => crossOriginServer.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => crossOriginServer.close(resolve)));
  const crossOriginPort = crossOriginServer.address().port;

  const server = createHTTPSServer({ key: await readFile(keyPath), cert: await readFile(certPath) }, (req, res) => {
    res.setHeader("Content-Type", "text/html");
    res.setHeader("Strict-Transport-Security", "max-age=60");
    if (req.url === "/cross-redirect") {
      res.writeHead(302, { Location: `https://127.0.0.1:${crossOriginPort}/redirected` });
      res.end();
      return;
    }
    res.end(`<!doctype html><title>HTTPS target</title><h1>Tunneled</h1><img src="https://127.0.0.1:${crossOriginPort}/pixel">`);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;
  const artifactDir = join(fixtureDir, "artifacts");
  const env = {
    ...process.env,
    ARTEX_PLAYWRIGHT_MODULE: process.env.ARTEX_PLAYWRIGHT_MODULE || "playwright",
  };
  const child = spawn(process.execPath, [enginePath], { env, stdio: ["pipe", "pipe", "pipe"] });
  t.after(() => closeChild(child));
  const events = [];
  const stderrStart = stderr.length;
  child.stderr.on("data", (chunk) => stderr.push(chunk.toString()));
  const rl = readline.createInterface({ input: child.stdout });
  rl.on("line", (line) => events.push(JSON.parse(line)));
  child.stdin.write(`${JSON.stringify({
    type: "start",
    config: {
      targetUrl: `https://127.0.0.1:${port}/`,
      mode: "headless",
      maxPages: 1,
      maxActions: 2,
      maxMinutes: 1,
      actionDelayMs: 0,
      artifactDir,
      checks: ["headers"],
      ignoreHTTPSErrors: true,
    },
  })}\n`);

  await waitFor(events, (event) => event.type === "ready");
  await waitFor(events, (event) => event.type === "navigation_completed" && event.status === 200 && event.url.startsWith(`https://127.0.0.1:${port}/`));
  await waitFor(events, (event) => event.type === "scope_blocked" && event.reason === "private_network_subresource" && event.url.includes(`:${crossOriginPort}/pixel`));
  await waitFor(events, (event) => event.type === "campaign_completed");
  assert.equal(crossOriginRequests, 0, "private cross-origin HTTPS subresource reached the second server");

  child.stdin.write(`${JSON.stringify({ type: "action", action: { kind: "navigate", url: `https://127.0.0.1:${port}/cross-redirect` } })}\n`);
  await waitFor(events, (event) => event.type === "command_error" && event.command === "action" && /ERR_BLOCKED_BY_CLIENT|ERR_TUNNEL_CONNECTION_FAILED|outside authorized origin/.test(event.message));
  await waitFor(events, (event) => event.type === "scope_blocked" && ["outside_authorized_origin", "cross_origin_navigation"].includes(event.reason) && event.url.includes(`:${crossOriginPort}`));
  assert.equal(crossOriginRequests, 0, "same-host different-port HTTPS redirect escaped the origin");
  assert.ok(events.filter((event) => event.type === "navigation_completed").every((event) => event.url.startsWith(`https://127.0.0.1:${port}/`)), "blocked HTTPS redirect was reported as completed navigation");

  child.stdin.write(`${JSON.stringify({ type: "stop", reason: "test" })}\n`);
  await waitFor(events, (event) => event.type === "finished");
  assert.deepEqual(stderr.slice(stderrStart), []);
});
