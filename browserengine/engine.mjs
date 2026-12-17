import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import { mkdir, writeFile } from "node:fs/promises";
import net from "node:net";
import { createRequire } from "node:module";
import readline from "node:readline";

const require = createRequire(import.meta.url);
const playwrightPath = process.env.ARTEX_PLAYWRIGHT_MODULE || "playwright";
const { chromium } = require(playwrightPath);

const defaults = {
  maxPages: 20,
  maxActions: 100,
  maxMinutes: 10,
  actionDelayMs: 100,
  viewport: { width: 1280, height: 800 },
};

let config = null;
let browser = null;
let context = null;
let page = null;
let cdp = null;
let xvfb = null;
let display = null;
let sequence = 0;
let pageCount = 0;
let actionCount = 0;
let findingCount = 0;
let currentPhase = "initializing";
let currentUrl = "";
let currentTitle = "";
let stopped = false;
let intentionalClose = false;
let idleTimer = null;
let pageLock = Promise.resolve();
let commandQueue = Promise.resolve();
let campaignController = null;
let networkBroker = null;
const brokerSockets = new Set();
const visited = new Set();
const candidates = [];
const seenChecks = new Set();

function emit(type, data = {}, level = "info") {
  if (stopped && type !== "finished") return;
  process.stdout.write(`${JSON.stringify({
    type,
    seq: ++sequence,
    ts: new Date().toISOString(),
    phase: currentPhase,
    ...data,
    level,
  })}\n`);
}

function truncate(value, limit = 2000) {
  const text = String(value ?? "");
  return text.length > limit ? `${text.slice(0, limit)}…` : text;
}

function sanitizeHeaders(headers = {}) {
  const blocked = new Set(["authorization", "cookie", "set-cookie", "proxy-authorization"]);
  return Object.fromEntries(Object.entries(headers)
    .filter(([key]) => !blocked.has(key.toLowerCase()))
    .map(([key, value]) => [key, truncate(value, 500)]));
}

function resetIdleTimer() {
  clearTimeout(idleTimer);
  const timeout = Math.max(60_000, Math.min(30 * 60_000, (config?.idleTimeoutMs ?? 600_000)));
  idleTimer = setTimeout(() => {
    void shutdown("idle_timeout");
  }, timeout);
  idleTimer.unref?.();
}

function withPageLock(work) {
  const result = pageLock.then(work, work);
  pageLock = result.catch(() => {});
  return result;
}

const nonPublicNetworks = new net.BlockList();
for (const [address, prefix, family] of [
  ["0.0.0.0", 8, "ipv4"], ["10.0.0.0", 8, "ipv4"], ["100.64.0.0", 10, "ipv4"],
  ["127.0.0.0", 8, "ipv4"], ["169.254.0.0", 16, "ipv4"], ["172.16.0.0", 12, "ipv4"],
  ["192.0.0.0", 24, "ipv4"], ["192.0.2.0", 24, "ipv4"], ["192.168.0.0", 16, "ipv4"],
  ["198.18.0.0", 15, "ipv4"], ["198.51.100.0", 24, "ipv4"], ["203.0.113.0", 24, "ipv4"],
  ["224.0.0.0", 4, "ipv4"], ["240.0.0.0", 4, "ipv4"],
  ["::", 128, "ipv6"], ["::1", 128, "ipv6"], ["::ffff:0:0", 96, "ipv6"],
  ["64:ff9b::", 96, "ipv6"], ["64:ff9b:1::", 48, "ipv6"], ["100::", 64, "ipv6"],
  ["2001::", 23, "ipv6"], ["2001:db8::", 32, "ipv6"], ["2002::", 16, "ipv6"],
  ["fc00::", 7, "ipv6"], ["fe80::", 10, "ipv6"], ["fec0::", 10, "ipv6"], ["ff00::", 8, "ipv6"],
]) nonPublicNetworks.addSubnet(address, prefix, family);

function isPrivateAddress(address) {
  const family = net.isIP(address);
  return family === 0 || nonPublicNetworks.check(address, family === 4 ? "ipv4" : "ipv6");
}

async function resolveAddresses(hostname) {
  const normalized = hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname;
  const records = await dns.lookup(normalized, { all: true, verbatim: true });
  if (records.length === 0) throw new Error("hostname has no addresses");
  return records.map((record) => record.address);
}

function targetOrigin() {
  return new URL(config.targetUrl).origin;
}

function targetHostname() {
  return new URL(config.targetUrl).hostname;
}

async function assertNavigationAllowed(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl, currentUrl || config.targetUrl);
  } catch {
    throw new Error("invalid browser URL");
  }
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error("only http and https navigation is allowed");
  if (url.username || url.password) throw new Error("URL credentials are not allowed");
  if (url.origin !== targetOrigin()) throw new Error(`navigation outside authorized origin ${targetOrigin()} is blocked`);
  return url;
}

async function guardRequest(route, request) {
  let url;
  try {
    url = new URL(request.url());
  } catch {
    await route.continue();
    return;
  }
  if (url.protocol === "ws:" || url.protocol === "wss:") {
    await route.continue();
    return;
  }
  if (!['http:', 'https:'].includes(url.protocol)) {
    await route.abort("blockedbyclient");
    return;
  }
  if (url.origin === targetOrigin()) {
    await route.continue();
    return;
  }
  if (request.isNavigationRequest()) {
    emit("scope_blocked", { url: url.toString(), reason: "cross_origin_navigation" }, "warning");
    await route.abort("blockedbyclient");
    return;
  }
  try {
    const addresses = await resolveAddresses(url.hostname);
    if (addresses.some(isPrivateAddress)) {
      emit("scope_blocked", { url: url.toString(), reason: "private_network_subresource" }, "warning");
      await route.abort("blockedbyclient");
    } else {
      await route.continue();
    }
  } catch {
    emit("scope_blocked", { url: url.toString(), reason: "dns_resolution_failed" }, "warning");
    await route.abort("blockedbyclient");
  }
}

function targetWebSocketOrigin() {
  const target = new URL(config.targetUrl);
  return `${target.protocol === "https:" ? "wss:" : "ws:"}//${target.host}`;
}

async function guardWebSocket(webSocket) {
  let url;
  try {
    url = new URL(webSocket.url());
  } catch {
    await webSocket.close({ code: 1008, reason: "invalid websocket URL" });
    return;
  }
  if (url.origin !== targetWebSocketOrigin() || url.username || url.password) {
    emit("scope_blocked", { url: url.toString(), reason: "cross_origin_websocket" }, "warning");
    await webSocket.close({ code: 1008, reason: "outside authorized origin" });
    return;
  }
  await webSocket.connectToServer();
}

function effectivePort(url) {
  return Number(url.port || (url.protocol === "https:" || url.protocol === "wss:" ? 443 : 80));
}

async function brokerDestination(rawUrl, tunnel = false) {
  let url;
  try {
    url = new URL(tunnel ? `http://${rawUrl}` : rawUrl);
  } catch {
    return { error: "invalid URL" };
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) {
    return { error: "unsupported destination" };
  }
  const port = effectivePort(url);
  const target = new URL(config.targetUrl);
  const sameOrigin = url.hostname === target.hostname && port === effectivePort(target) && (tunnel || url.protocol === target.protocol);
  const hostname = url.hostname.startsWith("[") && url.hostname.endsWith("]") ? url.hostname.slice(1, -1) : url.hostname;
  if (!sameOrigin) {
    emit("scope_blocked", { url: url.toString(), reason: "outside_authorized_origin" }, "warning");
    return { error: "destination is outside the authorized origin" };
  }
  let addresses;
  try {
    addresses = await resolveAddresses(hostname);
  } catch {
    return { error: "DNS resolution failed" };
  }
  if (stopped) return { error: "browser session is stopping" };
  return { url, hostname, address: addresses[0], port };
}

function trackBrokerSocket(socket) {
  brokerSockets.add(socket);
  socket.on("close", () => brokerSockets.delete(socket));
  socket.on("error", () => brokerSockets.delete(socket));
}

function refuseProxyRequest(req, res, message) {
  if (res.headersSent) {
    res.destroy();
    return;
  }
  res.writeHead(403, { "Content-Type": "text/plain", "Cache-Control": "no-store", Connection: "close" });
  res.end(message);
}

async function startNetworkBroker() {
  if (networkBroker) return networkBroker.address().port;
  const server = http.createServer((req, res) => {
    void (async () => {
      const destination = await brokerDestination(req.url || "");
      if (destination.error) {
        refuseProxyRequest(req, res, destination.error);
        return;
      }
      const headers = { ...req.headers };
      delete headers["proxy-authorization"];
      delete headers["proxy-connection"];
      delete headers.host;
      delete headers.connection;
      headers.host = destination.url.host;
      headers.connection = "close";
      const upstream = http.request({
        hostname: destination.hostname,
        port: destination.port,
        path: `${destination.url.pathname}${destination.url.search}`,
        method: req.method,
        headers,
        lookup: (_hostname, _options, callback) => callback(null, destination.address, net.isIP(destination.address)),
        agent: false,
      }, (response) => {
        res.writeHead(response.statusCode || 502, response.headers);
        response.pipe(res);
      });
      upstream.on("error", () => {
        if (!res.writableEnded && !res.headersSent) refuseProxyRequest(req, res, "destination request failed");
        else if (!res.writableEnded) res.destroy();
      });
      req.pipe(upstream);
    })().catch(() => refuseProxyRequest(req, res, "destination request failed"));
  });
  server.on("connection", trackBrokerSocket);
  server.on("connect", (req, clientSocket, head) => {
    void (async () => {
      const destination = await brokerDestination(req.url || "", true);
      if (destination.error) {
        clientSocket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
      }
      const upstream = net.connect({ host: destination.address, port: destination.port });
      trackBrokerSocket(clientSocket);
      trackBrokerSocket(upstream);
      upstream.on("connect", () => {
        clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        upstream.pipe(clientSocket);
        clientSocket.pipe(upstream);
      });
      upstream.on("error", () => clientSocket.destroy());
      clientSocket.on("error", () => upstream.destroy());
    })().catch(() => clientSocket.destroy());
  });
  server.on("upgrade", (req, socket, head) => {
    void (async () => {
      const destination = await brokerDestination(req.url || "");
      if (destination.error) {
        socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
        return;
      }
      const headers = { ...req.headers };
      delete headers["proxy-authorization"];
      delete headers["proxy-connection"];
      delete headers.host;
      delete headers.connection;
      headers.host = destination.url.host;
      headers.connection = "Upgrade";
      const requestHead = [
        `${req.method} ${destination.url.pathname}${destination.url.search} HTTP/1.1`,
        ...Object.entries(headers).map(([name, value]) => `${name}: ${value}`),
        "",
        "",
      ].join("\r\n");
      const upstream = net.connect({ host: destination.address, port: destination.port });
      trackBrokerSocket(socket);
      trackBrokerSocket(upstream);
      upstream.on("connect", () => {
        upstream.write(requestHead);
        if (head.length) upstream.write(head);
        upstream.pipe(socket);
        socket.pipe(upstream);
      });
      upstream.on("error", () => socket.destroy());
      socket.on("error", () => upstream.destroy());
    })().catch(() => socket.destroy());
  });
  server.headersTimeout = 10_000;
  server.requestTimeout = 120_000;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  networkBroker = server;
  return server.address().port;
}

async function stopNetworkBroker() {
  for (const socket of brokerSockets) socket.destroy();
  brokerSockets.clear();
  const server = networkBroker;
  networkBroker = null;
  if (!server) return;
  await new Promise((resolve) => server.close(resolve));
}

async function startDisplay() {
  if (display) return;
  const number = Number(process.env.ARTEX_BROWSER_DISPLAY || 99);
  if (!Number.isInteger(number) || number < 1 || number > 999) throw new Error("invalid Xvfb display number");
  const name = `:${number}`;
  xvfb = spawn("Xvfb", [name, "-screen", "0", "1280x800x24", "-nolisten", "tcp"], {
    stdio: "ignore",
  });
  display = name;
  process.env.DISPLAY = name;
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Xvfb did not become ready")), 5000);
    xvfb.once("error", (error) => {
      clearTimeout(timer);
      reject(new Error(`unable to start Xvfb: ${error.message}`));
    });
    xvfb.once("spawn", () => {
      setTimeout(() => {
        clearTimeout(timer);
        resolve();
      }, 300);
    });
  });
}

async function stopDisplay() {
  if (xvfb) {
    xvfb.kill("SIGTERM");
    xvfb = null;
  }
  display = null;
  delete process.env.DISPLAY;
}

async function launchBrowser(mode, storageState = null, restoreUrl = "") {
  if (mode === "visible") await startDisplay();
  else await stopDisplay();
  const proxyPort = await startNetworkBroker();
  const launchOptions = {
    headless: mode === "headless",
    chromiumSandbox: false,
    args: [
      `--proxy-server=http://127.0.0.1:${proxyPort}`,
      "--proxy-bypass-list=<-loopback>",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-default-apps",
      "--disable-sync",
      "--disable-dns-prefetch",
      "--disable-async-dns-networking",
      "--disable-webrtc",
      "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
      "--no-first-run",
    ],
  };
  const executablePath = config.executablePath || process.env.ARTEX_BROWSER_EXECUTABLE;
  if (executablePath) launchOptions.executablePath = executablePath;
  browser = await chromium.launch(launchOptions);
  context = await browser.newContext({
    viewport: config.viewport,
    userAgent: config.userAgent || undefined,
    storageState: storageState || undefined,
    ignoreHTTPSErrors: config.ignoreHTTPSErrors === true,
    acceptDownloads: false,
    serviceWorkers: "block",
  });
  await installInteractionTelemetry(context);
  await context.route("**/*", guardRequest);
  await context.routeWebSocket("**/*", guardWebSocket);
  page = await context.newPage();
  page.setDefaultTimeout(10_000);
  page.setDefaultNavigationTimeout(30_000);
  attachPageEvents(page);
  context.on("page", (openedPage) => {
    if (openedPage === page) return;
    emit("popup_opened", { url: truncate(openedPage.url(), 4000) });
    attachPageEvents(openedPage);
  });
  if (restoreUrl) await page.goto(restoreUrl, { waitUntil: "domcontentloaded", timeout: 30_000 });
  currentUrl = page.url();
  currentTitle = await safeTitle();
  await startScreencast();
  emit("browser_launched", { mode, url: currentUrl, title: currentTitle });
}

async function safeTitle() {
  try {
    return truncate(await page.title(), 500);
  } catch {
    return "";
  }
}

async function installInteractionTelemetry(activeContext) {
  await activeContext.exposeFunction("__devnoxInteraction", (data) => {
    const element = data?.element && typeof data.element === "object" ? data.element : {};
    emit("interaction", {
      kind: ["click", "input", "change", "submit"].includes(data?.kind) ? data.kind : "unknown",
      source: "page",
      valueRecorded: false,
      element: {
        tag: truncate(element.tag, 60),
        id: truncate(element.id, 120),
        name: truncate(element.name, 120),
        type: truncate(element.type, 60),
        label: truncate(element.label, 160),
      },
    });
  });
  await activeContext.addInitScript(() => {
    const describe = (element) => {
      if (!(element instanceof Element)) return { tag: "unknown" };
      return {
        tag: element.tagName.toLowerCase(),
        id: String(element.id || "").slice(0, 120),
        name: String(element.getAttribute("name") || "").slice(0, 120),
        type: String(element.getAttribute("type") || "").slice(0, 60),
        label: String(element.getAttribute("aria-label") || element.textContent || "").trim().slice(0, 160),
      };
    };
    for (const kind of ["click", "input", "change", "submit"]) {
      document.addEventListener(kind, (event) => {
        const target = event.target;
        void window.__devnoxInteraction?.({
          kind,
          element: describe(target),
          valueRecorded: false,
        });
      }, true);
    }
  });
}

function attachPageEvents(activePage) {
  activePage.on("framenavigated", (frame) => {
    if (activePage !== page || frame !== activePage.mainFrame()) return;
    let navigatedUrl;
    try {
      navigatedUrl = new URL(frame.url());
    } catch {
      return;
    }
    if (navigatedUrl.origin !== targetOrigin()) return;
    currentUrl = navigatedUrl.toString();
    void activePage.title().then((title) => {
      currentTitle = truncate(title, 500);
      emit("page", { url: currentUrl, title: currentTitle });
    }).catch(() => {});
  });
  activePage.on("console", (message) => {
    if (!["warning", "error"].includes(message.type())) return;
    emit("console", { kind: message.type(), text: truncate(message.text(), 1500) }, message.type());
  });
  activePage.on("pageerror", (error) => {
    emit("page_error", { message: truncate(error.message, 1500) }, "error");
  });
  activePage.on("requestfailed", (request) => {
    if (activePage !== page || !request.isNavigationRequest() || request.frame() !== activePage.mainFrame()) return;
    emit("navigation_failed", { url: truncate(request.url(), 4000), error: request.failure()?.errorText || "request failed" }, "warning");
  });
  activePage.on("dialog", (dialog) => {
    emit("dialog", { kind: dialog.type(), message: truncate(dialog.message(), 500) }, "warning");
    void dialog.dismiss().catch(() => {});
  });
  activePage.on("download", (download) => {
    emit("download_blocked", { filename: truncate(download.suggestedFilename(), 200) }, "warning");
    void download.cancel().catch(() => {});
  });
  activePage.on("close", () => {
    if (!stopped && !intentionalClose) emit("page_closed", {}, "warning");
  });
  activePage.on("request", (request) => {
    if (activePage !== page || !request.isNavigationRequest() || request.frame() !== activePage.mainFrame()) return;
    emit("navigation_started", { url: truncate(request.url(), 4000) });
  });
  activePage.on("response", (response) => {
    if (activePage !== page || !response.request().isNavigationRequest() || response.request().frame() !== activePage.mainFrame()) return;
    let responseUrl;
    try {
      responseUrl = new URL(response.url());
    } catch {
      return;
    }
    if (responseUrl.origin !== targetOrigin()) return;
    lastResponseHeaders = Object.fromEntries(Object.entries(response.headers()).map(([key, value]) => [key.toLowerCase(), value]));
    emit("navigation_completed", {
      url: truncate(response.url(), 4000),
      status: response.status(),
      headers: sanitizeHeaders(response.headers()),
    });
  });
}

async function startScreencast() {
  cdp = await context.newCDPSession(page);
  await cdp.send("Page.startScreencast", {
    format: "jpeg",
    quality: 55,
    maxWidth: 960,
    maxHeight: 600,
    everyNthFrame: 1,
  });
  cdp.on("Page.screencastFrame", async (event) => {
    emit("frame", { data: event.data, width: event.metadata?.deviceWidth ?? null, height: event.metadata?.deviceHeight ?? null });
    await cdp.send("Page.screencastFrameAck", { sessionId: event.sessionId }).catch(() => {});
  });
}

async function captureArtifact(label, fullPage = false) {
  await mkdir(config.artifactDir, { recursive: true, mode: 0o700 });
  const safeLabel = label.replace(/[^a-z0-9_-]+/gi, "-").slice(0, 60) || "capture";
  const filename = `${String(sequence + 1).padStart(5, "0")}-${safeLabel}.jpg`;
  const path = `${config.artifactDir}/${filename}`;
  const buffer = await page.screenshot({ path, type: "jpeg", quality: 70, fullPage });
  const sha256 = createHash("sha256").update(buffer).digest("hex");
  emit("artifact", { kind: "screenshot", label, name: filename, sha256, bytes: buffer.length });
  return { path, sha256, bytes: buffer.length };
}

function recordCheck(category, key, status, severity, title, evidence, confidence = "verified") {
  const dedupe = `${category}:${currentUrl}:${key}`;
  if (seenChecks.has(dedupe)) return;
  seenChecks.add(dedupe);
  const result = {
    category,
    key,
    status,
    severity,
    title,
    evidence,
    confidence,
    url: currentUrl,
  };
  emit("check", result, status === "fail" ? "warning" : "info");
  if (status === "fail") {
    findingCount += 1;
    candidates.push(result);
    emit("finding", { ...result, state: confidence === "verified" ? "verified_observation" : "candidate" },
      severity === "high" || severity === "critical" ? "error" : "warning");
  }
}

async function inspectPage() {
  return page.evaluate(() => {
    const links = Array.from(document.querySelectorAll("a[href]")).map((anchor) => ({
      href: anchor.href,
      text: (anchor.textContent || anchor.getAttribute("aria-label") || "").trim().slice(0, 160),
      download: anchor.hasAttribute("download"),
    }));
    const forms = Array.from(document.querySelectorAll("form")).map((form) => {
      const controls = Array.from(form.querySelectorAll("input,textarea,select"));
      return {
        method: (form.getAttribute("method") || "get").toLowerCase(),
        action: form.action,
        hasCsrfToken: controls.some((control) => /csrf|xsrf|token|nonce/i.test(`${control.name} ${control.id}`)),
        hasPassword: controls.some((control) => control.type === "password"),
        fieldCount: controls.length,
      };
    });
    const inputs = Array.from(document.querySelectorAll("input,textarea,select")).map((control) => ({
      tag: control.tagName.toLowerCase(),
      type: control.type || "",
      name: control.name || "",
      id: control.id || "",
      autocomplete: control.autocomplete || "",
    }));
    return {
      title: document.title,
      links: links.slice(0, 500),
      forms,
      inputs: inputs.slice(0, 300),
      textLength: document.body?.innerText.length ?? 0,
    };
  });
}

async function runChecks(snapshot) {
  const observed = lastResponseHeaders;
  if (config.checks?.includes("headers")) {
    const expectedHeaders = [
      ["strict-transport-security", "Strict-Transport-Security", "low"],
      ["content-security-policy", "Content-Security-Policy", "medium"],
      ["x-content-type-options", "X-Content-Type-Options", "low"],
      ["referrer-policy", "Referrer-Policy", "info"],
      ["permissions-policy", "Permissions-Policy", "info"],
    ];
    for (const [key, label, severity] of expectedHeaders) {
      if (key === "strict-transport-security" && !currentUrl.startsWith("https:")) continue;
      if (!observed[key]) {
        recordCheck("security_headers", key, "fail", severity, `${label} is missing`, {
          header: label,
          recommendation: "Configure the header according to application requirements.",
        });
      }
    }
    if (!observed["content-security-policy"] && !observed["x-frame-options"] && !observed["content-security-policy-report-only"]) {
      recordCheck("clickjacking", "frame-options", "fail", "low", "No framing protection detected", {
        checked: ["Content-Security-Policy frame-ancestors", "X-Frame-Options"],
      });
    }
  }
  if (config.checks?.includes("cookies")) {
    const cookies = await context.cookies(currentUrl);
    for (const cookie of cookies) {
      const issues = [];
      if (currentUrl.startsWith("https:") && !cookie.secure) issues.push("Secure");
      if (!cookie.httpOnly) issues.push("HttpOnly");
      if (!cookie.sameSite || cookie.sameSite === "None") issues.push("SameSite=Lax/Strict");
      if (issues.length) {
        recordCheck("cookies", cookie.name, "fail", "low", `Cookie ${cookie.name} lacks ${issues.join(", ")}`, {
          cookie: cookie.name,
          missing: issues,
          secure: cookie.secure,
          httpOnly: cookie.httpOnly,
          sameSite: cookie.sameSite,
        });
      }
    }
  }
  if (config.checks?.includes("forms")) {
    for (const [index, form] of snapshot.forms.entries()) {
      if (form.action.startsWith("http:")) {
        recordCheck("transport", `form-${index}`, "fail", "high", "Form submits over plaintext HTTP", {
          method: form.method,
          action: form.action,
        });
      }
      if (form.method === "post" && !form.hasCsrfToken) {
        recordCheck("csrf", `form-${index}`, "fail", "medium", "POST form has no visible anti-CSRF field", {
          method: form.method,
          action: form.action,
          note: "Framework header tokens or SameSite cookies may still provide protection; review before reporting.",
        }, "candidate");
      }
    }
  }
}

let lastResponseHeaders = {};

async function navigate(rawUrl, reason = "operator") {
  return withPageLock(async () => {
    const url = await assertNavigationAllowed(rawUrl);
    currentPhase = reason === "discovery" ? "discovering" : "navigating";
    emit("navigation_started", { url: url.toString(), reason });
    const response = await page.goto(url.toString(), { waitUntil: "domcontentloaded", timeout: 30_000 });
    const finalUrl = await assertNavigationAllowed(page.url());
    lastResponseHeaders = Object.fromEntries(Object.entries(response?.headers() ?? {}).map(([key, value]) => [key.toLowerCase(), value]));
    currentUrl = finalUrl.toString();
    currentTitle = await safeTitle();
    actionCount += 1;
    emit("navigation_completed", { url: currentUrl, status: response?.status() ?? null, reason });
    const snapshot = await inspectPage();
    emit("page", { url: currentUrl, title: currentTitle, links: snapshot.links.length, forms: snapshot.forms.length, inputs: snapshot.inputs.length });
    await runChecks(snapshot);
    if (config.checks?.includes("reflection")) await checkReflection();
    if (reason === "discovery" || reason === "operator") await captureArtifact("page");
    resetIdleTimer();
    return snapshot;
  });
}

async function checkReflection() {
  const originalUrl = currentUrl;
  const url = new URL(originalUrl);
  const params = Array.from(url.searchParams.keys());
  if (!params.length) return;
  const key = params[0];
  const original = url.searchParams.get(key) || "";
  const marker = `devnox-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  url.searchParams.set(key, `${original}${marker}`);
  await page.goto(url.toString(), { waitUntil: "domcontentloaded", timeout: 30_000 });
  const tested = await page.content();
  const reflected = tested.includes(marker);
  recordCheck("reflection", key, reflected ? "fail" : "pass", reflected ? "medium" : "info",
    reflected ? "Input marker is reflected into the HTML response" : "Input marker was not reflected",
    {
      parameter: key,
      marker,
      reflected,
      note: "Reflection is a candidate only; HTML context and executable sink must be validated before reporting an XSS vulnerability.",
    }, reflected ? "candidate" : "verified");
  await page.goto(originalUrl, { waitUntil: "domcontentloaded", timeout: 30_000 }).catch(() => {});
}

async function clickDiscoveryLink(link) {
  const href = new URL(link.href);
  if (href.origin !== targetOrigin() || link.download) return false;
  if (/logout|log-out|signout|sign-out|delete|remove|unsubscribe/i.test(`${link.text} ${href.pathname}`)) return false;
  const selector = `a[href="${cssEscape(link.href)}"]`;
  try {
    const locator = page.locator(selector).first();
    if (await locator.count() === 0) return false;
    await locator.click({ timeout: 5000, noWaitAfter: true });
    actionCount += 1;
    emit("interaction", { kind: "click", selector, text: truncate(link.text, 160), url: href.toString() });
    await page.waitForLoadState("domcontentloaded", { timeout: 10_000 }).catch(() => {});
    await assertNavigationAllowed(page.url());
    currentUrl = page.url();
    currentTitle = await safeTitle();
    return true;
  } catch {
    return false;
  }
}

function cssEscape(value) {
  return value.replace(/["\\]/g, "\\$&");
}

async function runCampaign() {
  campaignController = new AbortController();
  const started = Date.now();
  const queue = [config.targetUrl];
  try {
    while (queue.length && pageCount < config.maxPages && actionCount < config.maxActions && !stopped) {
      if (Date.now() - started > config.maxMinutes * 60_000) {
        emit("budget_exhausted", { reason: "time_limit" }, "warning");
        break;
      }
      const next = queue.shift();
      if (visited.has(next)) continue;
      visited.add(next);
      pageCount += 1;
      emit("status", { state: "running", phase: "discovering", page: pageCount, queued: queue.length, actions: actionCount });
      let snapshot;
      try {
        snapshot = await navigate(next, "discovery");
      } catch (error) {
        emit("page_failed", { url: next, message: truncate(error.message, 1500) }, "warning");
        continue;
      }
      for (const link of snapshot.links) {
        if (queue.length >= config.maxPages * 3) break;
        try {
          const url = await assertNavigationAllowed(link.href);
          const normalized = url.toString();
          if (!visited.has(normalized) && !queue.includes(normalized) && !url.hash) queue.push(normalized);
        } catch {
          continue;
        }
      }
      const nextLink = snapshot.links.find((link) => {
        try {
          const url = new URL(link.href);
          return url.origin === targetOrigin() && !url.hash && !visited.has(url.toString()) && !link.download &&
            !/logout|log-out|signout|sign-out|delete|remove|unsubscribe/i.test(`${link.text} ${url.pathname}`);
        } catch {
          return false;
        }
      });
      if (nextLink && actionCount < config.maxActions) {
        await withPageLock(async () => {
          if (!await clickDiscoveryLink(nextLink)) return;
          if (!visited.has(page.url())) {
            visited.add(page.url());
            pageCount += 1;
            const clickedSnapshot = await inspectPage();
            await runChecks(clickedSnapshot);
            await captureArtifact("interaction");
            for (const link of clickedSnapshot.links) {
              try {
                const url = await assertNavigationAllowed(link.href);
                if (!visited.has(url.toString()) && !queue.includes(url.toString()) && !url.hash) queue.push(url.toString());
              } catch {
                continue;
              }
            }
          }
        });
      }
      if (config.actionDelayMs) await new Promise((resolve) => setTimeout(resolve, config.actionDelayMs));
    }
    currentPhase = "completed";
    emit("campaign_completed", {
      pages: pageCount,
      actions: actionCount,
      candidates: candidates.length,
      verifiedObservations: candidates.filter((item) => item.confidence === "verified").length,
      durationMs: Date.now() - started,
    });
    resetIdleTimer();
  } catch (error) {
    currentPhase = "failed";
    emit("campaign_failed", { message: truncate(error.message, 2000) }, "error");
    resetIdleTimer();
  }
}

async function switchMode(mode) {
  if (!['headless', 'visible'].includes(mode)) throw new Error("mode must be headless or visible");
  await withPageLock(async () => {
    if (!page || mode === config.mode) {
      emit("mode_changed", { mode: config.mode, changed: false });
      return;
    }
    const storageState = await context.storageState();
    const restoreUrl = currentUrl || config.targetUrl;
    currentPhase = "switching_mode";
    intentionalClose = true;
    emit("mode_switch_started", { from: config.mode, to: mode, url: restoreUrl });
    await context.close();
    await browser.close();
    intentionalClose = false;
    context = null;
    browser = null;
    page = null;
    cdp = null;
    config.mode = mode;
    await launchBrowser(mode, storageState, restoreUrl);
    intentionalClose = false;
    currentPhase = "running";
    emit("mode_changed", { mode, changed: true, url: currentUrl });
    resetIdleTimer();
  });
}

async function operatorAction(action) {
  if (action.kind === "navigate") {
    await navigate(action.url, "operator");
    return;
  }
  await withPageLock(async () => {
    switch (action.kind) {
      case "click": {
        if (!action.selector) throw new Error("selector is required");
        emit("interaction", { kind: "click", selector: truncate(action.selector, 500) });
        await page.locator(action.selector).first().click({ timeout: 10_000 });
        actionCount += 1;
        await page.waitForLoadState("domcontentloaded", { timeout: 10_000 }).catch(() => {});
        await assertNavigationAllowed(page.url());
        currentUrl = page.url();
        currentTitle = await safeTitle();
        emit("page", { url: currentUrl, title: currentTitle });
        break;
      }
      case "fill": {
        if (!action.selector || typeof action.value !== "string") throw new Error("selector and value are required");
        await page.locator(action.selector).first().fill(action.value, { timeout: 10_000 });
        actionCount += 1;
        emit("interaction", { kind: "fill", selector: truncate(action.selector, 500), valueRecorded: false });
        break;
      }
      case "reload":
        await page.reload({ waitUntil: "domcontentloaded", timeout: 30_000 });
        actionCount += 1;
        emit("interaction", { kind: "reload" });
        break;
      case "screenshot":
        await captureArtifact(action.label || "operator");
        break;
      default:
        throw new Error(`unsupported browser action: ${action.kind}`);
    }
    resetIdleTimer();
  });
}

function normalizeConfig(input) {
  const target = new URL(input.targetUrl);
  if (!['http:', 'https:'].includes(target.protocol)) throw new Error("target URL must use http or https");
  if (target.username || target.password) throw new Error("target URL credentials are not allowed");
  const mode = input.mode || "headless";
  if (!['headless', 'visible'].includes(mode)) throw new Error("mode must be headless or visible");
  const maxPages = Math.max(1, Math.min(100, Number(input.maxPages) || defaults.maxPages));
  const maxActions = Math.max(1, Math.min(1000, Number(input.maxActions) || defaults.maxActions));
  const maxMinutes = Math.max(1, Math.min(120, Number(input.maxMinutes) || defaults.maxMinutes));
  return {
    ...defaults,
    ...input,
    targetUrl: target.toString(),
    mode,
    maxPages,
    maxActions,
    maxMinutes,
    viewport: {
      width: Math.max(320, Math.min(1920, Number(input.viewportWidth ?? input.viewport?.width) || defaults.viewport.width)),
      height: Math.max(240, Math.min(1080, Number(input.viewportHeight ?? input.viewport?.height) || defaults.viewport.height)),
    },
    checks: Array.isArray(input.checks) ? input.checks.filter((item) => ["headers", "cookies", "forms", "reflection"].includes(item)) : ["headers", "cookies", "forms", "reflection"],
    actionDelayMs: Math.max(0, Math.min(5000, Number(input.actionDelayMs) || 0)),
    artifactDir: input.artifactDir,
  };
}

async function handleCommand(command) {
  resetIdleTimer();
  switch (command.type) {
    case "start": {
      config = normalizeConfig(command.config || {});
      currentUrl = config.targetUrl;
      await mkdir(config.artifactDir, { recursive: true, mode: 0o700 });
      currentPhase = "launching";
      emit("status", { state: "running", phase: currentPhase, mode: config.mode });
      await launchBrowser(config.mode);
      emit("ready", { mode: config.mode, url: config.targetUrl });
      emit("command_ok", { command: "start", commandId: command.id });
      void runCampaign();
      break;
    }
    case "mode":
      await switchMode(command.mode);
      emit("command_ok", { command: "mode", commandId: command.id, mode: config.mode });
      break;
    case "action":
      await operatorAction(command.action || {});
      emit("action_completed", { kind: command.action?.kind });
      emit("command_ok", {
        command: "action",
        commandId: command.id,
        kind: command.action?.kind,
        url: currentUrl,
        title: currentTitle,
      });
      break;
    case "stop":
      await shutdown(command.reason || "operator");
      break;
    default:
      throw new Error(`unsupported browser command: ${command.type}`);
  }
}

async function shutdown(reason) {
  if (stopped) return;
  stopped = true;
  clearTimeout(idleTimer);
  campaignController?.abort();
  currentPhase = "stopped";
  try {
    if (context) await context.close();
  } catch {}
  try {
    if (browser) await browser.close();
  } catch {}
  await stopDisplay();
  await stopNetworkBroker();
  emit("finished", { reason, pages: pageCount, actions: actionCount, candidates: candidates.length });
  setTimeout(() => process.exit(0), 50);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  let command;
  try {
    command = JSON.parse(line);
  } catch {
    emit("protocol_error", { message: "invalid JSON command" }, "error");
    return;
  }
  commandQueue = commandQueue.then(() => handleCommand(command)).catch((error) => {
    let message = truncate(error.message, 2000);
    const value = command.action?.value;
    if (typeof value === "string" && value.length >= 4) message = message.split(value).join("[REDACTED]");
    emit("command_error", {
      command: command.type,
      commandId: command.id,
      message,
    }, "error");
  });
});

process.on("SIGTERM", () => void shutdown("sigterm"));
process.on("SIGINT", () => void shutdown("sigint"));
process.stdin.on("end", () => void shutdown("stdin_closed"));
