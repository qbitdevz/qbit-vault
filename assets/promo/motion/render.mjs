#!/usr/bin/env node
// Renders the motion graphics of one video (language x format) as a lossless
// RGBA video with an alpha channel, by stepping index.html frame by frame in a
// headless Chrome (Chrome DevTools Protocol; no npm packages). Needs Node 22+
// and Google Chrome or Chromium (CHROME=/path/to/chrome to choose one).
//
//   node render.mjs --lang en --fmt 916 --tl timeline.json --out gfx.mkv [--fps 30] [--only 12.5] [--shot out.png]
//
// timeline.json: {"hook":[0,2.2], ..., "outro":[a,b], "end":59.6, "cap":{...}}
import { spawn, spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const args = Object.fromEntries(process.argv.slice(2).reduce((a, x, i, all) => (x.startsWith('--') ? [...a, [x.slice(2), all[i + 1]]] : a), []));
const here = dirname(fileURLToPath(import.meta.url));
const lang = args.lang || 'en', fmt = args.fmt || '916', fps = Number(args.fps || 30);
const layout = JSON.parse(readFileSync(join(here, 'layout.json'), 'utf8'))[fmt];
const [W, H] = layout.canvas;
const TL = JSON.parse(readFileSync(args.tl, 'utf8'));
const end = TL.end;

const chromeBin = process.env.CHROME || ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser'].find((b) => {
  // spawnSync reports a missing binary as r.error (ENOENT) instead of an
  // asynchronous 'error' event that would crash the process.
  const r = spawnSync(b, ['--version'], { stdio: 'ignore' });
  return !r.error && r.status === 0;
});
if (!chromeBin) { console.error('no Chrome/Chromium found; set CHROME'); process.exit(2); }

const profile = mkdtempSync(join(tmpdir(), 'qbv-promo-chrome-'));
const chrome = spawn(chromeBin, [
  '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--hide-scrollbars', '--force-device-scale-factor=1',
  `--window-size=${W},${H}`, '--disable-gpu', '--allow-file-access-from-files', '--no-first-run', '--no-default-browser-check',
  ...(process.getuid && process.getuid() === 0 ? ['--no-sandbox'] : []), 'about:blank',
], { stdio: ['ignore', 'ignore', 'pipe'] });

const wsUrl = await new Promise((res, rej) => {
  let buf = '';
  chrome.stderr.on('data', (d) => { buf += d; const m = buf.match(/DevTools listening on (ws:\/\/\S+)/); if (m) res(m[1]); });
  chrome.on('exit', () => rej(new Error('chrome exited early: ' + buf)));
});
const port = new URL(wsUrl).port;
const targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
const page = targets.find((t) => t.type === 'page');
const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let id = 0; const pending = new Map();
ws.addEventListener('message', (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { const { res, rej } = pending.get(d.id); pending.delete(d.id); d.error ? rej(new Error(JSON.stringify(d.error))) : res(d.result); } });
const send = (method, params = {}) => new Promise((res, rej) => { const i = ++id; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); });
const evalJs = async (expression, awaitPromise = false) => {
  const r = await send('Runtime.evaluate', { expression, awaitPromise, returnByValue: true });
  if (r.exceptionDetails) throw new Error('page error: ' + JSON.stringify(r.exceptionDetails).slice(0, 500));
  return r.result.value;
};

await send('Page.enable');
await send('Emulation.setDeviceMetricsOverride', { width: W, height: H, deviceScaleFactor: 1, mobile: false });
await send('Emulation.setDefaultBackgroundColorOverride', { color: { r: 0, g: 0, b: 0, a: 0 } });
const url = pathToFileURL(join(here, 'index.html')).href + `?lang=${lang}&fmt=${fmt}`;
const loaded = new Promise((r) => { const h = (m) => { if (JSON.parse(m.data).method === 'Page.loadEventFired') { ws.removeEventListener('message', h); r(); } }; ws.addEventListener('message', h); });
await send('Page.navigate', { url });
await loaded;

const iso = readFileSync(resolve(here, '../brand/logo/qbitdev-isotipo-dark.svg'), 'utf8');
const qpath = iso.match(/<path d="([^"]+)"/)[1];
await evalJs(`window.QPATH=${JSON.stringify(qpath)}; window.TL=${JSON.stringify(TL)}; true`);
await evalJs('init()', true);
await evalJs('document.fonts.ready.then(()=>true)', true);
await evalJs('Promise.all([...document.images].map(i=>i.decode().catch(()=>0))).then(()=>true)', true);

// What `done` reports when ffmpeg has no exit code (a real exit code is >= 0).
const FFMPEG_NOT_STARTED = -1;   // the spawn itself failed ('error' event), or no code and no signal
const FFMPEG_KILLED = -2;        // ffmpeg was ended by a signal
let ffStatus = 0;
if (args.shot) { // one still frame, for checks
  await evalJs(`render(${Number(args.only)})`);
  const r = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(args.shot, Buffer.from(r.data, 'base64'));
} else {
  const ff = spawn('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'image2pipe', '-framerate', String(fps), '-c:v', 'png', '-i', '-', '-c:v', 'ffv1', '-pix_fmt', 'bgra', args.out], { stdio: ['pipe', 'inherit', 'inherit'] });
  // ffmpeg's exit status decides the render: a dead encoder (bad pipe, disk full) is an error.
  const done = new Promise((r) => { ff.on('error', () => r(FFMPEG_NOT_STARTED)); ff.on('close', (code, sig) => r(code ?? (sig ? FFMPEG_KILLED : FFMPEG_NOT_STARTED))); });
  ff.stdin.on('error', () => {}); // EPIPE when ffmpeg died: its exit code is reported below
  const n = Math.ceil(end * fps);
  for (let f = 0; f < n; f++) {
    if (ff.exitCode !== null) break; // ffmpeg already ended: stop feeding it
    await evalJs(`render(${(f / fps).toFixed(4)})`);
    const r = await send('Page.captureScreenshot', { format: 'png', optimizeForSpeed: true });
    if (!ff.stdin.write(Buffer.from(r.data, 'base64'))) await Promise.race([new Promise((r2) => ff.stdin.once('drain', r2)), done]);
    if (f % 150 === 0) process.stderr.write(`  ${lang}-${fmt}: frame ${f}/${n}\n`);
  }
  ff.stdin.end();
  ffStatus = await done;
}
ws.close();
chrome.kill();
if (ffStatus !== 0) { console.error(`render.mjs: ffmpeg failed (exit ${ffStatus}) while writing ${args.out}`); process.exit(1); }
process.exit(0);
