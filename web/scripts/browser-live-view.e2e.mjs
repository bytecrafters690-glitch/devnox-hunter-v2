import assert from "node:assert/strict";

const { chromium } = await import(process.env.ARTEX_PLAYWRIGHT_MODULE ?? "playwright");

const baseURL = process.env.DEVNOX_BROWSER_UI_URL ?? "http://127.0.0.1:3010";
const taskId = "task-browser-e2e";
const sessionId = "browser-session-e2e";
const targetURL = "https://example.test/";
const now = new Date().toISOString();
const executablePath = process.env.ARTEX_BROWSER_EXECUTABLE;

const capabilities = {
  enabled: true,
  available: true,
  headless_default: true,
  visible_supported: true,
  live_frames: true,
  mode_switching: true,
  max_sessions: 2,
};

function session(overrides = {}) {
  return {
    id: sessionId,
    task_id: taskId,
    target_url: targetURL,
    mode: "headless",
    status: "running",
    phase: "testing",
    current_url: `${targetURL}login`,
    current_title: "Authorized target",
    config: {
      target_url: targetURL,
      mode: "headless",
      max_pages: 20,
      max_actions: 100,
      max_minutes: 10,
      action_delay_ms: 250,
      idle_timeout_ms: 15000,
      viewport_width: 1440,
      viewport_height: 900,
      checks: ["headers", "reflection"],
      ignore_https_errors: false,
    },
    summary: { pages: 1, actions: 0, candidates: 0, verified_observations: 0, artifacts: 0 },
    created_at: now,
    updated_at: now,
    started_at: now,
    finished_at: null,
    ...overrides,
  };
}

function event(seq, type, data = {}, overrides = {}) {
  return {
    id: seq,
    session_id: sessionId,
    seq,
    type,
    level: "info",
    phase: "testing",
    created_at: now,
    data,
    ...overrides,
  };
}

function command(seq, type, data = {}) {
  return {
    id: `command-${seq}`,
    type,
    ok: true,
    event: event(seq, "interaction", { kind: type, ...data }),
  };
}

function json(route, body, status = 200) {
  return route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(body),
    headers: { "cache-control": "no-store" },
  });
}

async function waitFor(check, message, timeout = 15000) {
  const deadline = Date.now() + timeout;
  let lastError;
  while (Date.now() < deadline) {
    try {
      await check();
      return;
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw new Error(`${message}: ${lastError?.message ?? "timed out"}`);
}

const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });
const context = await browser.newContext({
  baseURL,
  viewport: { width: 1920, height: 1200 },
  locale: "en-US",
  timezoneId: "UTC",
  acceptDownloads: true,
});
await context.addCookies([{ name: "artex_token", value: "e2e-token", url: baseURL }]);
await context.addInitScript(() => {
  localStorage.setItem("artex_token", "e2e-token");
  localStorage.setItem("artex.locale", "en");
});

const fixturePage = await context.newPage();
await fixturePage.setContent(
  "<!doctype html><title>Frame fixture</title><style>body{font:28px sans-serif;background:#eef4ff;color:#16243a;padding:40px}</style><h1>Live browser fixture</h1><p>Authorized same-origin page</p>",
);
const jpeg = await fixturePage.screenshot({ type: "jpeg", quality: 65, fullPage: true });
await fixturePage.close();
const jpegBase64 = jpeg.toString("base64");

const task = {
  id: taskId,
  name: "Browser engine E2E",
  description: "Authorized browser workflow validation",
  goal: "Verify the complete Live Browser View workflow",
  status: "running",
  created_at: now,
  completed_at: "",
  paused: false,
  queued: false,
  engine_mode: "exploring",
  llm_profile_ids: [],
};

function commonAPI(route) {
  const path = new URL(route.request().url()).pathname;
  if (path === `/api/tasks/${taskId}`) return json(route, task);
  if (path === `/api/tasks/${taskId}/stats` || path === "/api/stats")
    return json(route, { active_task: null, engine_mode: "exploring" });
  if (path === "/api/llm/profiles") return json(route, { profiles: [] });
  if (path === "/api/intercept/pending") return json(route, { pending: [] });
  if (path === `/api/intercept/task/${taskId}`) return json(route, { items: [] });
  if (path === "/api/me") return json(route, { id: "1", role: "admin", llm_ready: true });
  if (path === "/api/health") return json(route, { ok: true, service: "devnox", version: "e2e" });
  return null;
}

async function newMockedPage({ initialState = "running" } = {}) {
  const page = await context.newPage();
  const errors = [];
  const requests = [];
  const sockets = [];
  let current = initialState === "running" ? session() : null;
  let events =
    initialState === "running"
      ? [event(1, "navigation_completed", { url: `${targetURL}login`, title: "Authorized target", status: 200 })]
      : [];
  let seq = 20;
  let ticketAttempts = 0;
  let disconnectMode = false;
  let statusFailures = initialState === "error" ? 2 : 0;
  let nextPollFailure = false;
  let frameBlobRequests = 0;
  let eventCatchUpRequests = 0;
  let unavailable = initialState === "unavailable";

  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error" && !message.text().startsWith("Failed to load resource:")) {
      errors.push(`${message.text()} ${message.location().url}`);
    }
  });

  await page.route("**/api/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    const body = method === "POST" ? request.postDataJSON() : undefined;
    requests.push({ method, path, query: Object.fromEntries(url.searchParams), body });

    const shared = commonAPI(route);
    if (shared) return shared;

    if (path === `/api/tasks/${taskId}/browser` && method === "GET") {
      if (statusFailures > 0) {
        statusFailures -= 1;
        return json(route, { error: "Browser status temporarily unavailable" }, 503);
      }
      if (nextPollFailure) {
        nextPollFailure = false;
        return json(route, { error: "Browser status temporarily unavailable" }, 503);
      }
      return json(route, {
        capabilities: { ...capabilities, available: !unavailable, visible_supported: !unavailable },
        sessions: current ? [current] : [],
        session: current,
      });
    }

    if (path === `/api/tasks/${taskId}/browser/events` && method === "GET") {
      const after = Number(url.searchParams.get("after") || 0);
      if (after > 0) eventCatchUpRequests += 1;
      return json(route, { events: events.filter((item) => item.id > after).slice(-300) });
    }

    if (path === `/api/tasks/${taskId}/browser/stream-ticket` && method === "POST") {
      ticketAttempts += 1;
      if (disconnectMode && ticketAttempts % 2 === 0) {
        return json(route, { error: "Stream ticket temporarily unavailable" }, 503);
      }
      return json(route, {
        ticket: `ticket-${ticketAttempts}`,
        expires_in: 30,
        stream_url: `ws://127.0.0.1:8787/api/tasks/${taskId}/browser/stream?ticket=ticket-${ticketAttempts}`,
      });
    }

    if (path === `/api/tasks/${taskId}/browser/frame` && method === "GET") {
      frameBlobRequests += 1;
      return route.fulfill({ status: 200, contentType: "image/jpeg", body: jpeg });
    }

    if (path === `/api/tasks/${taskId}/browser/start` && method === "POST") {
      current = session({ id: "browser-session-started", phase: "starting", config: { ...session().config, ...body } });
      events = [];
      seq = 20;
      return json(route, current, 201);
    }

    if (path === `/api/tasks/${taskId}/browser/mode` && method === "POST") {
      current.mode = body.mode;
      current.config.mode = body.mode;
      current.phase = "running";
      current.updated_at = new Date().toISOString();
      return json(route, command(++seq, "mode", { mode: body.mode }));
    }

    if (path === `/api/tasks/${taskId}/browser/actions` && method === "POST") {
      const kind = body.kind;
      if (kind === "navigate") {
        current.current_url = body.url;
        current.current_title = "Operator navigation";
      }
      if (kind === "screenshot") {
        current.summary.artifacts += 1;
        const artifactEvent = event(++seq, "artifact", {
          name: "operator-shot.jpg",
          label: "Operator screenshot",
          sha256: "e2e",
        });
        events.push(artifactEvent);
        for (const socket of sockets) socket.send(JSON.stringify({ type: "event", event: artifactEvent }));
      } else {
        current.summary.actions += 1;
      }
      return json(route, command(++seq, kind, { selector: body.selector, kind }));
    }

    if (path === `/api/tasks/${taskId}/browser/stop` && method === "POST") {
      current.status = "cancelled";
      current.phase = "cancelled";
      current.finished_at = new Date().toISOString();
      return json(route, { id: current.id, status: "cancelled" });
    }

    if (path.startsWith(`/api/tasks/${taskId}/browser/artifacts/`) && method === "GET") {
      return route.fulfill({
        status: 200,
        contentType: "image/jpeg",
        headers: { "content-disposition": 'attachment; filename="operator-shot.jpg"' },
        body: jpeg,
      });
    }

    return json(route, { error: `Unhandled E2E route: ${method} ${path}` }, 404);
  });

  await page.routeWebSocket(/\/api\/tasks\/task-browser-e2e\/browser\/stream/, (socket) => {
    sockets.push(socket);
    socket.send(JSON.stringify({ type: "hello", session: current ?? session() }));
    socket.send(JSON.stringify({ type: "frame", data: jpegBase64 }));
  });

  return {
    page,
    errors,
    requests,
    sockets,
    get current() {
      return current;
    },
    get events() {
      return events;
    },
    get ticketAttempts() {
      return ticketAttempts;
    },
    get frameBlobRequests() {
      return frameBlobRequests;
    },
    get eventCatchUpRequests() {
      return eventCatchUpRequests;
    },
    pushEvent(item) {
      events.push(item);
    },
    setNextPollFailure() {
      nextPollFailure = true;
    },
    startDisconnectMode() {
      disconnectMode = true;
    },
    setUnavailable(value) {
      unavailable = value;
    },
  };
}

const results = [];
async function test(name, callback) {
  const started = Date.now();
  await callback();
  results.push({ name, ok: true, duration_ms: Date.now() - started });
  console.log(`PASS ${name}`);
}

try {
  await test("running session renders live frame, activity, evidence, and controls", async () => {
    const mock = await newMockedPage();
    const { page } = mock;
    await page.goto(`/function/tasks/detail?id=${taskId}&tab=browser&session=${sessionId}`);
    await page.getByRole("heading", { name: "Live Browser View", exact: true }).waitFor();
    await page.getByText("Authorized target", { exact: true }).first().waitFor();
    await waitFor(() => page.getByText("Live", { exact: true }).waitFor(), "live badge did not appear");
    await waitFor(
      async () => assert.equal(await page.getByRole("img", { name: "Live Chromium page" }).count(), 1),
      "live frame was not rendered",
    );
    assert.equal(await page.getByText("Campaign active", { exact: true }).count(), 1);
    assert.equal(await page.getByRole("button", { name: "Stop session", exact: true }).count(), 1);
    assert.equal(
      await page.getByRole("button", { name: "A campaign is already active", exact: true }).isDisabled(),
      true,
    );
    assert.equal(await page.getByRole("textbox", { name: "Same-origin URL" }).inputValue(), `${targetURL}login`);
    assert.ok(mock.ticketAttempts >= 1);
    assert.deepEqual(mock.errors, []);
    await page.close();
  });

  await test("authorization, URL validation, limits, and headless start are enforced", async () => {
    const mock = await newMockedPage({ initialState: "empty" });
    const { page } = mock;
    await page.goto(`/function/tasks/detail?id=${taskId}&tab=browser`);
    await page.getByText("No browser session has been recorded for this task.", { exact: true }).waitFor();
    await page.getByText("No browser activity yet.", { exact: true }).waitFor();
    await page.getByText("No screenshots captured yet.", { exact: true }).waitFor();
    const target = page.getByRole("textbox", { name: "Target URL" });
    const submit = page.getByRole("button", { name: "Start browser campaign", exact: true });
    await target.fill("ftp://example.test/");
    await submit.click();
    await page.getByText("Enter an absolute HTTP(S) URL without credentials", { exact: true }).last().waitFor();
    await target.fill("https://user:password@example.test/");
    await submit.click();
    await page.getByText("Enter an absolute HTTP(S) URL without credentials", { exact: true }).last().waitFor();
    await target.fill(targetURL);
    await submit.click();
    await page.getByText("Confirm authorization before starting browser testing", { exact: true }).waitFor();
    assert.equal(mock.requests.filter((item) => item.path.endsWith("/browser/start")).length, 0);
    await page.getByText("Campaign limits", { exact: true }).click();
    await page.locator("#browser-pages").fill("7");
    await page.locator("#browser-actions").fill("31");
    await page.locator("#browser-minutes").fill("4");
    await page.locator("#browser-authorize").check();
    await submit.click();
    await page.getByText("Campaign active", { exact: true }).waitFor();
    const start = mock.requests.find((item) => item.path.endsWith("/browser/start"));
    assert.deepEqual(start.body, {
      target_url: targetURL,
      authorize: true,
      mode: "headless",
      max_pages: 7,
      max_actions: 31,
      max_minutes: 4,
    });
    assert.equal(await page.locator("#browser-authorize").isChecked(), false);
    assert.deepEqual(mock.errors, []);
    await page.close();
  });

  await test("runtime controls, navigation, click, fill, screenshot, artifact download, and stop work", async () => {
    const mock = await newMockedPage();
    const { page } = mock;
    await page.goto(`/function/tasks/detail?id=${taskId}&tab=browser&session=${sessionId}`);
    await page.getByRole("heading", { name: "Live Browser View", exact: true }).waitFor();
    await waitFor(() => page.getByText("Live", { exact: true }).waitFor(), "live badge did not appear");

    await page.getByRole("button", { name: "Visible", exact: true }).first().click();
    await waitFor(async () => assert.equal(mock.current.mode, "visible"), "visible mode request was not sent");
    await waitFor(
      async () => assert.equal((await page.getByText("visible", { exact: true }).count()) > 0, true),
      "visible mode was not rendered",
    );
    const modeRequest = mock.requests.find((item) => item.path.endsWith("/browser/mode"));
    assert.deepEqual(modeRequest.body, { mode: "visible" });
    assert.equal(modeRequest.query.session, sessionId);

    await page.getByRole("button", { name: "Headless", exact: true }).first().click();
    await waitFor(async () => assert.equal(mock.current.mode, "headless"), "headless mode request was not sent");

    const navigate = page.getByRole("textbox", { name: "Same-origin URL" });
    await navigate.fill(`${targetURL}account`);
    await page.getByRole("button", { name: "Go", exact: true }).click();
    await waitFor(
      async () => assert.equal(mock.current.current_url, `${targetURL}account`),
      "navigation request was not sent",
    );
    await page.getByRole("button", { name: "Reload", exact: true }).click();
    await page.getByRole("button", { name: "Screenshot", exact: true }).click();
    await page.getByRole("button", { name: "Operator screenshot", exact: true }).waitFor();

    const selectors = page.getByRole("textbox", { name: "CSS selector" });
    await selectors.first().fill("#submit");
    await page.getByRole("button", { name: "Click", exact: true }).click();
    await selectors.nth(1).fill("#username");
    await page.getByLabel("Input value", { exact: true }).fill("operator-secret-value");
    await page.getByRole("button", { name: "Fill", exact: true }).click();
    const actionRequests = mock.requests.filter((item) => item.path.endsWith("/browser/actions"));
    assert.ok(actionRequests.some((item) => item.body.kind === "navigate" && item.body.url === `${targetURL}account`));
    assert.ok(actionRequests.some((item) => item.body.kind === "reload"));
    assert.ok(actionRequests.some((item) => item.body.kind === "screenshot" && item.body.label === "operator"));
    assert.ok(actionRequests.some((item) => item.body.kind === "click" && item.body.selector === "#submit"));
    assert.ok(
      actionRequests.some(
        (item) =>
          item.body.kind === "fill" &&
          item.body.selector === "#username" &&
          item.body.value === "operator-secret-value",
      ),
    );
    assert.equal(await page.getByText("operator-secret-value", { exact: true }).count(), 0);

    const downloadPromise = page.waitForEvent("download");
    await page.getByRole("button", { name: "Operator screenshot", exact: true }).click();
    const download = await downloadPromise;
    assert.equal(download.suggestedFilename(), "operator-shot.jpg");

    await page.getByRole("button", { name: "Stop session", exact: true }).click();
    await page.getByText("No active campaign", { exact: true }).waitFor();
    assert.equal(await page.getByRole("button", { name: "Go", exact: true }).isDisabled(), true);
    assert.deepEqual(mock.errors, []);
    await page.close();
  });

  await test("WebSocket events, reconnect, REST event catch-up, and frame fallback work", async () => {
    const mock = await newMockedPage();
    const { page } = mock;
    await page.goto(`/function/tasks/detail?id=${taskId}&tab=browser&session=${sessionId}`);
    await waitFor(() => page.getByText("Live", { exact: true }).waitFor(), "initial stream did not connect");
    const socket = mock.sockets[0];
    const liveEvents = [
      event(2, "interaction", { kind: "click", selector: "#login" }),
      event(3, "check", { status: "pass", title: "Security headers present" }),
      event(4, "finding", { state: "candidate", title: "Reflected input candidate" }),
      event(5, "finding", { state: "verified_observation", title: "Deterministic observation" }),
      event(6, "popup_opened", { url: `${targetURL}popup` }),
      event(7, "scope_blocked", { reason: "outside_authorized_origin" }, { level: "warning" }),
      event(8, "dialog", { kind: "alert" }),
      event(9, "download_blocked", { filename: "blocked.exe" }),
      event(10, "mode_changed", { mode: "visible" }),
    ];
    for (const item of liveEvents) socket.send(JSON.stringify({ type: "event", event: item }));
    await page.getByText("#login", { exact: true }).waitFor();
    await page.getByText("Passed: Security headers present", { exact: true }).waitFor();
    await page.getByText("Candidate: Reflected input candidate", { exact: true }).waitFor();
    await page.getByText("Verified observation: Deterministic observation", { exact: true }).waitFor();
    await page.getByText("Popup opened: https://example.test/popup", { exact: true }).waitFor();
    await page.getByText("Blocked outside authorized scope: outside_authorized_origin", { exact: true }).waitFor();
    await page.getByText("Dialog dismissed: alert", { exact: true }).waitFor();
    await page.getByText("Download blocked: blocked.exe", { exact: true }).waitFor();
    await page.getByText("Browser mode changed to visible", { exact: true }).waitFor();

    mock.startDisconnectMode();
    socket.close({ code: 1012, reason: "E2E reconnect" });
    await page.getByText("Live stream disconnected; reconnecting", { exact: true }).waitFor();
    mock.pushEvent(
      event(11, "navigation_completed", { title: "REST catch-up navigation", url: `${targetURL}catch-up` }),
    );
    await waitFor(async () => assert.ok(mock.eventCatchUpRequests > 0), "REST event catch-up did not run");
    await page.getByText("REST catch-up navigation", { exact: true }).waitFor({ timeout: 10000 });
    await waitFor(async () => assert.ok(mock.frameBlobRequests > 0), "REST frame fallback did not run");
    await waitFor(async () => assert.ok(mock.ticketAttempts >= 3), "stream reconnect did not retry");
    await waitFor(() => page.getByText("Live", { exact: true }).waitFor(), "stream did not reconnect");
    assert.equal(
      await page.getByText("REST catch-up navigation", { exact: true }).count(),
      1,
      "catch-up event was duplicated",
    );
    assert.deepEqual(mock.errors, []);
    await page.close();
  });

  await test("pause/resume, terminal stream closure, and stale status states are handled", async () => {
    const mock = await newMockedPage();
    const { page } = mock;
    await page.goto(`/function/tasks/detail?id=${taskId}&tab=browser&session=${sessionId}`);
    await waitFor(() => page.getByText("Live", { exact: true }).waitFor(), "initial stream did not connect");
    await page.getByRole("button", { name: "Pause live view", exact: true }).click();
    await page.getByRole("button", { name: "Resume live view", exact: true }).waitFor();
    await waitFor(
      async () => assert.equal(await page.getByText("Live", { exact: true }).count(), 0),
      "pausing left the live badge active",
    );
    await page.getByRole("button", { name: "Resume live view", exact: true }).click();
    await waitFor(() => page.getByText("Live", { exact: true }).waitFor(), "live view did not resume");
    mock.sockets.at(-1).send(JSON.stringify({ type: "stream_closed", message: "Campaign stream closed" }));
    await page.getByText("Campaign stream closed", { exact: true }).waitFor();
    const ticketCount = mock.ticketAttempts;
    await waitFor(async () => assert.ok(mock.frameBlobRequests > 0), "terminal closure did not enable frame fallback");
    await new Promise((resolve) => setTimeout(resolve, 1300));
    assert.equal(mock.ticketAttempts, ticketCount, "terminal stream closure triggered a reconnect");

    mock.setNextPollFailure();
    await page
      .getByText("Showing saved browser state; live refresh is temporarily unavailable.", { exact: true })
      .waitFor();
    await waitFor(
      async () =>
        assert.equal(
          await page
            .getByText("Showing saved browser state; live refresh is temporarily unavailable.", { exact: true })
            .count(),
          0,
        ),
      "saved state did not recover on the next poll",
    );
    assert.deepEqual(mock.errors, []);
    await page.close();
  });

  await test("initial errors recover and unavailable runtimes disable unsafe controls", async () => {
    const errorMock = await newMockedPage({ initialState: "error" });
    const errorPage = errorMock.page;
    await errorPage.goto(`/function/tasks/detail?id=${taskId}&tab=browser`);
    await errorPage.getByText("Browser status temporarily unavailable", { exact: true }).waitFor();
    await waitFor(
      async () =>
        assert.equal(await errorPage.getByText("Browser status temporarily unavailable", { exact: true }).count(), 0),
      "initial browser status error did not recover",
    );
    assert.deepEqual(errorMock.errors, []);
    await errorPage.close();

    const unavailableMock = await newMockedPage({ initialState: "unavailable" });
    const unavailablePage = unavailableMock.page;
    await unavailablePage.goto(`/function/tasks/detail?id=${taskId}&tab=browser`);
    await unavailablePage.getByText("Browser runtime is not ready", { exact: true }).waitFor();
    assert.equal(
      await unavailablePage.getByRole("button", { name: "Start browser campaign", exact: true }).isDisabled(),
      true,
    );
    assert.equal(await unavailablePage.getByRole("button", { name: "Visible", exact: true }).isDisabled(), true);
    await unavailablePage.getByText("No browser session has been recorded for this task.", { exact: true }).waitFor();
    assert.deepEqual(unavailableMock.errors, []);
    await unavailablePage.close();
  });

  await pageScreenshot();
  async function pageScreenshot() {
    const mock = await newMockedPage();
    await mock.page.goto(`/function/tasks/detail?id=${taskId}&tab=browser&session=${sessionId}`);
    await mock.page.getByRole("heading", { name: "Live Browser View", exact: true }).waitFor();
    await waitFor(() => mock.page.getByText("Live", { exact: true }).waitFor(), "screenshot stream did not connect");
    await mock.page.screenshot({ path: "/tmp/devnox-browser-live-e2e.png", fullPage: true });
    await mock.page.close();
  }

  console.log(JSON.stringify({ ok: true, tests: results, screenshot: "/tmp/devnox-browser-live-e2e.png" }, null, 2));
} finally {
  await context.close();
  await browser.close();
}
