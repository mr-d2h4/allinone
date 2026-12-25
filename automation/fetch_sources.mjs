#!/usr/bin/env node
// Refresh the 86-source snapshot from the URLs in SOURCES.md.
// seq119 is the local User allowlist and is copied from automation/seq-119.handover-derived.txt.
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SNAP = process.env.RULES_SNAPSHOT || path.join(ROOT, '_snapshot');
const PRE = path.join(SNAP, 'pre_adp_rebuild_20261225');
const RAW = path.join(PRE, 'work/fetch/raw');
const UA = 'allinone-rules-updater/1.0 (+https://github.com/mr-d2h4/allinone)';

const sourcesText = fs.readFileSync(path.join(ROOT, 'SOURCES.md'), 'utf8');
const sources = [];
for (const line of sourcesText.split(/\r?\n/)) {
  const seqMatch = /^\|\s*(\d+)\s*\|/.exec(line);
  if (!seqMatch) continue;
  const seq = Number(seqMatch[1]);
  const urlMatch = line.match(/<(https?:\/\/[^>]+)>/);
  sources.push({ seq, url: urlMatch ? urlMatch[1] : null });
}
if (sources.length !== 86) throw new Error(`Expected 86 entries in SOURCES.md, got ${sources.length}`);
const remote = sources.filter((s) => s.url);
if (remote.length !== 85 || sources.find((s) => s.seq === 119)?.url) {
  throw new Error(`Unexpected source split: remote=${remote.length}, seq119 has URL=${Boolean(sources.find((s) => s.seq === 119)?.url)}`);
}
fs.mkdirSync(RAW, { recursive: true });

const fileName = (seq) => seq === 119 ? 'seq-119.handover-derived.txt' : `seq-${String(seq).padStart(3, '0')}.txt`;

async function download(item) {
  const dst = path.join(RAW, fileName(item.seq));
  let lastError;
  for (let attempt = 1; attempt <= 7; attempt++) {
    try {
      const res = await fetch(item.url, {
        redirect: 'follow',
        headers: { 'User-Agent': UA, Accept: 'text/plain, text/*;q=0.9, */*;q=0.5', 'Accept-Encoding': 'identity' },
        signal: AbortSignal.timeout(180_000),
      });
      if (!res.ok) {
        const err = new Error(`HTTP ${res.status}`);
        err.retryAfter = Number(res.headers.get('retry-after')) || 0;
        throw err;
      }
      const bytes = Buffer.from(await res.arrayBuffer());
      if (!bytes.length) throw new Error('empty response');
      // A tiny HTML error page is not a filter list. Allow lists whose legitimate content is HTML-like only by size sanity.
      const head = bytes.subarray(0, 400).toString('utf8').trimStart().toLowerCase();
      if (head.startsWith('<!doctype html') && bytes.length < 5000) throw new Error('suspicious tiny HTML response');
      fs.writeFileSync(dst + '.tmp', bytes);
      fs.renameSync(dst + '.tmp', dst);
      const old = item.oldBytes;
      console.log(`OK seq${item.seq}: ${bytes.length} bytes${old === bytes.length ? ' (size unchanged)' : ''}`);
      return { seq: item.seq, bytes: bytes.length };
    } catch (e) {
      lastError = e;
      const why = String(e?.message || e).replace(/[\r\n]+/g, ' ').slice(0, 200);
      console.log(`RETRY seq${item.seq} attempt ${attempt}: ${why}`);
      if (attempt < 7) {
        const backoff = Math.max(1000 * 2 ** (attempt - 1), (lastError?.retryAfter || 0) * 1000);
        await sleep(Math.min(60000, backoff) + Math.floor(Math.random() * 500));
      }
    }
  }
  throw new Error(`Failed to fetch seq${item.seq} ${item.url}: ${lastError?.message || lastError}`);
}

// Local User source.
const local = path.join(ROOT, 'automation/seq-119.handover-derived.txt');
const localTarget = path.join(RAW, fileName(119));
fs.copyFileSync(local, localTarget);

let cursor = 0;
let done = 0;
const workers = Array.from({ length: 3 }, async () => {
  while (cursor < remote.length) {
    const item = remote[cursor++];
    await download(item);
    done++;
  }
});
await Promise.all(workers);
const names = fs.readdirSync(RAW).filter((n) => /^seq-\d+(?:\.handover-derived)?\.txt$/.test(n));
if (names.length !== 86) throw new Error(`Snapshot has ${names.length} raw source files, expected 86`);
console.log(`Snapshot refreshed: ${done} remote + 1 local = ${names.length} sources in ${RAW}`);
