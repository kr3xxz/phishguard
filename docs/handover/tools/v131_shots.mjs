// Looks at the local web page of v1.3.1 in a real browser (headless Chrome, driven over its
// debugging port on 127.0.0.1) and takes screenshots. A check tool for the redesign, not part of
// the package: it needs Node 22+ and an installed Chrome.
//
// The browser gets its own profile folder inside the project, is told to resolve no host name at
// all, and is only ever sent to the address of the local page. Every request it makes is recorded
// and the run fails if one goes anywhere else.
//
// Usage: node v131_shots.mjs <chrome.exe> <profile folder> <output folder> <address of the page> [only]
//   only: a part of a scenario name, to run just those scenarios; "docs" takes the pictures of the README

import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [chromePath, profileDir, outDir, base, only = ""] = process.argv.slice(2);
if (!base) {
  console.error("usage: node v131_shots.mjs <chrome.exe> <profile folder> <output folder> <address of the page> [only]");
  process.exit(2);
}
const PORT = 9333;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
mkdirSync(outDir, { recursive: true });

const chrome = spawn(
  chromePath,
  [
    "--headless=new",
    "--disable-gpu",
    `--remote-debugging-port=${PORT}`,
    `--user-data-dir=${profileDir}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-sync",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-domain-reliability",
    "--metrics-recording-only",
    "--disable-features=Translate,OptimizationHints,MediaRouter",
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    "--hide-scrollbars",
    "--window-size=1280,900",
    "about:blank",
  ],
  { stdio: "ignore" },
);

async function waitForBrowser() {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try {
      return await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json();
    } catch {
      await sleep(250);
    }
  }
  throw new Error("the browser did not open its debugging port");
}

class Session {
  constructor(socket) {
    this.socket = socket;
    this.next = 1;
    this.waiting = new Map();
    this.listeners = [];
    socket.addEventListener("message", (event) => {
      const message = JSON.parse(event.data);
      if (message.id && this.waiting.has(message.id)) {
        const { resolve, reject } = this.waiting.get(message.id);
        this.waiting.delete(message.id);
        if (message.error) reject(new Error(`${message.error.message}`));
        else resolve(message.result);
      } else if (message.method) {
        for (const listener of [...this.listeners]) listener(message);
      }
    });
  }

  static async open(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener("open", resolve, { once: true });
      socket.addEventListener("error", () => reject(new Error(`cannot connect to ${url}`)), { once: true });
    });
    return new Session(socket);
  }

  send(method, params = {}) {
    const id = this.next;
    this.next += 1;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }

  on(listener) {
    this.listeners.push(listener);
  }

  once(method, timeout = 15000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no ${method} within ${timeout} ms`)), timeout);
      const listener = (message) => {
        if (message.method === method) {
          clearTimeout(timer);
          this.listeners.splice(this.listeners.indexOf(listener), 1);
          resolve(message.params);
        }
      };
      this.listeners.push(listener);
    });
  }
}

const report = { scenarios: [], requests: [], problems: [] };
let page;

async function evaluate(expression) {
  const { result, exceptionDetails } = await page.send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  if (exceptionDetails) throw new Error(`in the page: ${exceptionDetails.text} ${exceptionDetails.exception?.description ?? ""}`);
  return result.value;
}

async function shot(name, { full = false } = {}) {
  const params = { format: "png" };
  if (full) {
    const { cssContentSize } = await page.send("Page.getLayoutMetrics");
    params.captureBeyondViewport = true;
    params.clip = { x: 0, y: 0, width: cssContentSize.width, height: cssContentSize.height, scale: 1 };
  }
  const { data } = await page.send("Page.captureScreenshot", params);
  writeFileSync(join(outDir, `${name}.png`), Buffer.from(data, "base64"));
}

async function load(url) {
  const loaded = page.once("Page.loadEventFired");
  await page.send("Page.navigate", { url });
  await loaded;
}

async function typeAndEnter(text) {
  await evaluate("document.getElementById('url').focus(); document.getElementById('url').select();");
  await page.send("Input.insertText", { text });
  const loaded = page.once("Page.loadEventFired");
  const key = { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 };
  await page.send("Input.dispatchKeyEvent", { type: "keyDown", text: "\r", ...key });
  await page.send("Input.dispatchKeyEvent", { type: "keyUp", ...key });
  await loaded;
}

async function clickExample(key) {
  const box = await evaluate(`(() => { const b = document.querySelector('button[name="example"][value="${key}"]'); b.scrollIntoView({ block: "center" }); const r = b.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
  const loaded = page.once("Page.loadEventFired");
  await page.send("Input.dispatchMouseEvent", { type: "mousePressed", x: box.x, y: box.y, button: "left", clickCount: 1 });
  await page.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: box.x, y: box.y, button: "left", clickCount: 1 });
  await loaded;
}

// What the page looks like to a script: used to compare with what the server was asked to draw.
const INSPECT = `(() => {
  const box = (el) => { const r = el.getBoundingClientRect(); return { x: +r.x.toFixed(1), y: +r.y.toFixed(1), w: +r.width.toFixed(1), h: +r.height.toFixed(1) }; };
  const overlap = (a, b) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
  const out = {
    title: document.title,
    active: document.activeElement ? (document.activeElement.id || document.activeElement.tagName) : null,
    scrollY: Math.round(scrollY),
    viewport: [innerWidth, innerHeight],
    pageWidth: document.documentElement.scrollWidth,
    animations: document.getAnimations().length,
    hidden: [...document.querySelectorAll("main *, header *, footer *")].filter((el) => getComputedStyle(el).opacity !== "1").length,
  };
  const card = document.getElementById("result");
  if (card) {
    out.card = { ...box(card), level: card.className };
    out.verdict = { ...box(document.getElementById("verdict")), outline: getComputedStyle(document.getElementById("verdict")).outlineStyle };
    out.heroShown = document.querySelector(".hero").getBoundingClientRect().height > 2;
    const code = card.querySelector("code");
    if (code) out.address = { text: code.textContent.slice(0, 60), length: code.textContent.length, ...box(code), scrolls: code.scrollHeight > code.clientHeight + 1 };
  }
  const gauge = document.querySelector(".gauge");
  if (gauge) {
    const track = box(gauge.querySelector(".gauge-track")), fill = box(gauge.querySelector(".gauge-fill")), marker = box(gauge.querySelector(".gauge-marker"));
    const labels = [...gauge.querySelectorAll("text")].map((el) => ({ text: el.textContent, ...box(el) }));
    const clashes = [];
    for (let i = 0; i < labels.length; i += 1) for (let j = i + 1; j < labels.length; j += 1) if (overlap(labels[i], labels[j])) clashes.push(labels[i].text + " / " + labels[j].text);
    out.gauge = {
      value: document.querySelector(".stat-value").textContent,
      filled: +(100 * fill.w / track.w).toFixed(1),
      marker: +(100 * (marker.x + marker.w / 2 - track.x) / track.w).toFixed(1),
      cuts: [...gauge.querySelectorAll(".gauge-cut")].map((el) => +(100 * (box(el).x + box(el).w / 2 - track.x) / track.w).toFixed(1)),
      labels: labels.map((l) => l.text),
      active: [...gauge.querySelectorAll(".zone-name.is-active")].map((el) => el.textContent),
      clashes,
      outside: labels.filter((l) => l.x < 0 || l.x + l.w > innerWidth).map((l) => l.text),
    };
  }
  out.reasons = [...document.querySelectorAll(".reason")].map((li) => {
    const svg = box(li.querySelector(".strength")), bar = box(li.querySelector(".strength-fill"));
    const middle = svg.x + svg.w / 2; // where the line stands that the bars start from (drawn by the list on a wide page, by the bar on a narrow one)
    return {
      direction: li.classList.contains("increases") ? "increases" : "decreases",
      side: bar.x + bar.w / 2 > middle ? "right" : "left",
      length: +(100 * bar.w / (svg.w / 2)).toFixed(0),
      touches: Math.abs((bar.x + bar.w / 2 > middle ? bar.x : bar.x + bar.w) - middle) < 1.5,
    };
  });
  out.examples = [...document.querySelectorAll('button[name="example"]')].map((b) => ({ key: b.value, current: b.getAttribute("aria-current") === "true" }));
  // how the page uses the window
  const one = (selector) => { const el = document.querySelector(selector); return el ? box(el) : null; };
  const list = out.reasons.length ? box(document.querySelector(".reasons")) : null;
  out.layout = {
    main: one("main"), start: one(".start"), how: one(".how"), summary: one(".summary"), why: one(".why"), note: one(".note"), field: one(".field"), foot: one(".foot"),
    used: +(100 * one("main").w / innerWidth).toFixed(1),
    pageHeight: document.documentElement.scrollHeight,
    type: parseFloat(getComputedStyle(document.documentElement).fontSize),
    longestLine: Math.max(...[...document.querySelectorAll(".lead, .disclaimer, .reason-text, .steps p, .why-note, .note, .message")].map((el) => Math.round(el.getBoundingClientRect().width / parseFloat(getComputedStyle(el).fontSize)))),
    axis: list ? +(list.x + list.w - 5.1 * parseFloat(getComputedStyle(document.documentElement).fontSize) - 0.5).toFixed(1) : null,
    firstBarMiddle: out.reasons.length ? +(box(document.querySelector(".strength")).x + box(document.querySelector(".strength")).w / 2).toFixed(1) : null,
  };
  const pair = (a, b) => (a && b ? overlap(a, b) : false);
  out.layout.clash = [pair(out.layout.start, out.layout.how) && "start/how", pair(out.layout.summary, out.layout.why) && "summary/why", pair(out.layout.note, out.layout.why) && "note/why", pair(out.layout.summary, out.layout.note) && "summary/note"].filter(Boolean);
  return out;
})()`;

const WIDE = { width: 1280, height: 900 };
const PHONE = { width: 375, height: 812 };
const IP = "http://192.168.1.10/paypal/login.php";
const LONG = "https://example.com/" + "a-very-long-path-segment/".repeat(79);

// name, size, theme, what to do, extra emulation, when to look (ms after the page has loaded)
const SCENARIOS = [
  { name: "empty-light", size: WIDE, theme: "light", act: null, frames: [120, 450, 3500] },
  { name: "high-light", size: WIDE, theme: "light", act: { type: IP }, frames: [200, 650, 1100, 3500] },
  { name: "medium-light", size: WIDE, theme: "light", act: { example: "blog" } },
  { name: "low-light", size: WIDE, theme: "light", act: { example: "signin" } },
  { name: "lookalike-light", size: WIDE, theme: "light", act: { example: "lookalike" } },
  { name: "error-light", size: WIDE, theme: "light", act: { type: "not a url at all" } },
  { name: "long-light", size: WIDE, theme: "light", act: { type: LONG } },
  { name: "empty-dark", size: WIDE, theme: "dark", act: null },
  { name: "high-dark", size: WIDE, theme: "dark", act: { example: "ip" } },
  { name: "medium-dark", size: WIDE, theme: "dark", act: { example: "blog" } },
  { name: "low-dark", size: WIDE, theme: "dark", act: { example: "signin" } },
  { name: "empty-light-phone", size: PHONE, theme: "light", act: null },
  { name: "high-light-phone", size: PHONE, theme: "light", act: { type: IP } },
  { name: "medium-dark-phone", size: PHONE, theme: "dark", act: { example: "blog" } },
  { name: "lookalike-dark-phone", size: PHONE, theme: "dark", act: { example: "lookalike" } },
  { name: "high-still", size: WIDE, theme: "light", act: { example: "ip" }, still: true, frames: [60] },
  { name: "empty-still", size: WIDE, theme: "light", act: null, still: true, frames: [60] },
  { name: "high-forced", size: WIDE, theme: "light", act: { example: "ip" }, forced: true },
  { name: "high-print", size: WIDE, theme: "light", act: { example: "ip" }, print: true },
  // wide windows (1.3.2): a full-HD screen, the window of the picture the user sent, a very wide screen,
  // and the two widths on either side of the place where the layout changes (68rem, 1088 pixels)
  { name: "full-empty", size: { width: 1920, height: 1080 }, theme: "dark", act: null, frames: [300, 3500] },
  { name: "full-high", size: { width: 1920, height: 1080 }, theme: "dark", act: { type: IP }, frames: [650, 3500] },
  { name: "full-medium", size: { width: 1920, height: 1080 }, theme: "light", act: { example: "blog" } },
  { name: "full-lookalike", size: { width: 1920, height: 1080 }, theme: "light", act: { example: "lookalike" } },
  { name: "full-low", size: { width: 1920, height: 1080 }, theme: "light", act: { example: "signin" } },
  { name: "full-error", size: { width: 1920, height: 1080 }, theme: "light", act: { type: "not a url at all" } },
  { name: "full-long", size: { width: 1920, height: 1080 }, theme: "light", act: { type: LONG } },
  { name: "window-empty", size: { width: 2000, height: 966 }, theme: "dark", act: null },
  { name: "window-high", size: { width: 2000, height: 966 }, theme: "dark", act: { example: "ip" } },
  { name: "ultra-empty", size: { width: 3440, height: 1440 }, theme: "dark", act: null },
  { name: "ultra-high", size: { width: 3440, height: 1440 }, theme: "light", act: { example: "ip" } },
  { name: "edge-empty", size: { width: 1100, height: 800 }, theme: "light", act: null },
  { name: "edge-high", size: { width: 1100, height: 800 }, theme: "light", act: { example: "ip" } },
  { name: "under-empty", size: { width: 1080, height: 800 }, theme: "light", act: null },
  { name: "under-high", size: { width: 1080, height: 800 }, theme: "light", act: { example: "ip" } },
  { name: "full-still", size: { width: 1920, height: 1080 }, theme: "light", act: { example: "ip" }, still: true, frames: [60] },
  { name: "full-forced", size: { width: 1920, height: 1080 }, theme: "light", act: { example: "ip" }, forced: true },
];

// where the boxes of the page stand at sizes that a change of the wide layout must not touch: to compare before and after
const BOX_SIZES = [{ width: 375, height: 812 }, { width: 800, height: 900 }, { width: 1000, height: 800 }, { width: 1080, height: 800 }];
const BOX_STATES = [["first", null], ["high", { example: "ip" }], ["medium", { example: "blog" }], ["error", { type: "not a url at all" }]];
const BOX_SELECTORS = [".top", ".brand", ".badge", ".hero", "h1", ".lead", ".check", ".field", "#url", ".primary", ".examples", ".chip", ".how", ".steps li", ".step-icon", ".steps h3", ".steps p", "#result", ".verdict", ".verdict-icon", "#verdict", ".level", ".address", ".address code", ".probability", ".stat-value", ".gauge", ".gauge-fill", ".gauge-marker", ".gauge text", ".why", ".why-head", ".why-key", ".reason", ".direction", ".reason-text", ".strength", ".strength-fill", ".why-note", ".note", ".message", ".foot", ".disclaimer"];

// the pictures of the README: the whole page, one and a half times as sharp
const NARROW = { width: 800, height: 600 };
const DOCS = [
  { name: "web_v131_first_visit", size: NARROW, theme: "light", act: null, sharp: 1.5 },
  { name: "web_v131_high_risk", size: NARROW, theme: "light", act: { example: "ip" }, sharp: 1.5 },
  { name: "web_v131_medium_risk_dark", size: NARROW, theme: "dark", act: { example: "blog" }, sharp: 1.5 },
  // the wide page of 1.3.2, on a full-HD screen (sharp: 1 is one picture point for one point of the screen)
  { name: "web_v132_wide_first_visit", size: { width: 1920, height: 1080 }, theme: "dark", act: null, sharp: 1 },
  { name: "web_v132_wide_result", size: { width: 1920, height: 1080 }, theme: "light", act: { example: "blog" }, sharp: 1 },
];

try {
  const version = await waitForBrowser();
  const target = await (await fetch(`http://127.0.0.1:${PORT}/json/new?about:blank`, { method: "PUT" })).json();
  page = await Session.open(target.webSocketDebuggerUrl);
  await Promise.all([page.send("Page.enable"), page.send("Runtime.enable"), page.send("Log.enable"), page.send("Network.enable"), page.send("Audits.enable")]);
  page.on((message) => {
    if (message.method === "Network.requestWillBeSent") report.requests.push(`${message.params.request.method} ${message.params.request.url}`);
    // a warning or an error of the browser is a problem; what it only mentions is kept as a note (it says so, for
    // one, when this script puts the cursor into the field before the browser has done it by itself)
    if (message.method === "Log.entryAdded") (["warning", "error"].includes(message.params.entry.level) ? report.problems : (report.notes ??= [])).push(`log ${message.params.entry.level}: ${message.params.entry.text}`);
    if (message.method === "Runtime.exceptionThrown") report.problems.push(`exception: ${message.params.exceptionDetails.text}`);
    if (message.method === "Runtime.consoleAPICalled" && message.params.type === "error") report.problems.push("console error");
    if (message.method === "Audits.issueAdded") report.problems.push(`issue: ${message.params.issue.code} ${JSON.stringify(message.params.issue.details).slice(0, 300)}`);
    if (message.method === "Network.loadingFailed") report.problems.push(`request failed: ${message.params.errorText}`);
  });
  report.browser = version.Browser;

  if (only === "boxes") {
    const label = process.argv[7] ?? "now";
    const boxes = {};
    for (const size of BOX_SIZES) {
      for (const [state, act] of BOX_STATES) {
        await page.send("Emulation.setDeviceMetricsOverride", { ...size, deviceScaleFactor: 1, mobile: size.width < 500 });
        await page.send("Emulation.setEmulatedMedia", { media: "", features: [{ name: "prefers-color-scheme", value: "light" }, { name: "prefers-reduced-motion", value: "reduce" }] });
        await load(base);
        if (act?.type) await typeAndEnter(act.type);
        if (act?.example) await clickExample(act.example);
        await sleep(250);
        boxes[`${size.width}x${size.height} ${state}`] = await evaluate(`(() => { const out = {}; for (const selector of ${JSON.stringify(BOX_SELECTORS)}) out[selector] = [...document.querySelectorAll(selector)].map((el) => { const r = el.getBoundingClientRect(); return [r.x, r.y + scrollY, r.width, r.height].map((v) => Math.round(v * 10) / 10); }); out.page = [[document.documentElement.scrollWidth, document.documentElement.scrollHeight, parseFloat(getComputedStyle(document.documentElement).fontSize)]]; return out; })()`);
      }
    }
    writeFileSync(join(outDir, `boxes-${label}.json`), JSON.stringify(boxes, null, 1));
    console.log(`the boxes of ${Object.keys(boxes).length} pages are in boxes-${label}.json`);
  }

  for (const scenario of only === "docs" ? DOCS : only === "boxes" ? [] : SCENARIOS.filter((item) => item.name.includes(only))) {
    await page.send("Emulation.setDeviceMetricsOverride", { ...scenario.size, deviceScaleFactor: scenario.sharp ?? 1, mobile: scenario.size === PHONE });
    const features = [
      { name: "prefers-color-scheme", value: scenario.theme },
      { name: "prefers-reduced-motion", value: scenario.still ? "reduce" : "no-preference" },
      { name: "forced-colors", value: scenario.forced ? "active" : "none" },
    ];
    await page.send("Emulation.setEmulatedMedia", { media: "", features });
    await load(base);
    const began = Date.now();
    if (scenario.act?.type) await typeAndEnter(scenario.act.type);
    if (scenario.act?.example) await clickExample(scenario.act.example);
    const loadedAt = Date.now();
    if (scenario.print) await page.send("Emulation.setEmulatedMedia", { media: "print", features });
    const entry = { name: scenario.name, frames: [] };
    for (const [index, at] of (scenario.frames ?? [3500]).entries()) {
      await sleep(Math.max(0, at - (Date.now() - loadedAt)));
      const last = index === (scenario.frames ?? [3500]).length - 1;
      const state = await evaluate(INSPECT);
      entry.frames.push({ at: Date.now() - loadedAt, animations: state.animations, hidden: state.hidden, filled: state.gauge?.filled, marker: state.gauge?.marker, bars: state.reasons.map((r) => r.length) });
      if (!scenario.sharp) await shot(last ? scenario.name : `${scenario.name}-${at}ms`);
      if (last) {
        entry.state = state;
        await shot(scenario.sharp ? scenario.name : `${scenario.name}-full`, { full: true });
      }
    }
    entry.took = loadedAt - began;
    report.scenarios.push(entry);
  }

  // the keyboard: after a check, two steps back from the card reach the field again
  await page.send("Emulation.setDeviceMetricsOverride", { ...WIDE, deviceScaleFactor: 1, mobile: false });
  await page.send("Emulation.setEmulatedMedia", { media: "", features: [{ name: "prefers-color-scheme", value: "light" }] });
  await load(base);
  report.keyboard = { fresh: await evaluate("document.activeElement.id") };
  await typeAndEnter(IP);
  await sleep(400);
  const steps = [await evaluate("document.activeElement.id || document.activeElement.tagName")];
  for (let step = 0; step < 2; step += 1) {
    await page.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9, modifiers: 8 });
    await page.send("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9, modifiers: 8 });
    steps.push(await evaluate("document.activeElement.id || document.activeElement.className || document.activeElement.tagName"));
  }
  report.keyboard.afterCheck = steps;

  // the mouse: what is under it answers (the page shows the High result here)
  report.hover = {};
  for (const [name, selector] of [["hover-check", ".primary"], ["hover-example", ".chip"], ["hover-zone", ".zone-medium"], ["hover-reason", ".reason"]]) {
    const look = `(() => { const el = document.querySelector('${selector}'); const s = getComputedStyle(el); return { hover: el.matches(':hover'), background: s.backgroundColor, fill: s.fill, border: s.borderTopColor, transform: s.transform }; })()`;
    await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: 2, y: 2 });
    await sleep(350);
    const before = await evaluate(look);
    const box = await evaluate(`(() => { const el = document.querySelector('${selector}'); el.scrollIntoView({ block: "center" }); const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })()`);
    await page.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: box.x, y: box.y });
    await sleep(450);
    report.hover[name] = { before, under: await evaluate(look) };
    await shot(name);
  }

  const elsewhere = report.requests.filter((line) => !line.includes(` ${base}`) && !line.includes(" about:blank"));
  report.requestsElsewhere = elsewhere;
  report.requestCount = report.requests.length;
  report.requestKinds = [...new Set(report.requests.map((line) => line.replace(base, "/")))];
  delete report.requests;
  writeFileSync(join(outDir, "report.json"), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ browser: report.browser, scenarios: report.scenarios.length, problems: report.problems, requestsElsewhere: elsewhere, requestKinds: report.requestKinds, keyboard: report.keyboard, hover: report.hover }, null, 2));
  process.exitCode = report.problems.length || elsewhere.length ? 1 : 0;
} catch (error) {
  console.error(`FAILED: ${error.stack ?? error}`);
  process.exitCode = 1;
} finally {
  try {
    const { webSocketDebuggerUrl } = await (await fetch(`http://127.0.0.1:${PORT}/json/version`)).json();
    const browser = await Session.open(webSocketDebuggerUrl);
    await browser.send("Browser.close");
  } catch {
    chrome.kill();
  }
  await sleep(500);
  if (chrome.exitCode === null) chrome.kill();
}
