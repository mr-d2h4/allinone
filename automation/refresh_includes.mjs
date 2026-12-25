#!/usr/bin/env node
// Refresh the archived include-target snapshots listed in include_targets_manifest.csv.
// New include lines added upstream are detected by build_split (it fails on an unmapped active include),
// so the manifest may need review when a source starts including a new file.
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const SNAP = process.env.RULES_SNAPSHOT || path.join(ROOT, '_snapshot');
const PRE = path.join(SNAP, 'pre_adp_rebuild_20261225');
const MANIFEST = path.join(PRE, 'work/includes/include_targets_manifest.csv');
const UA = 'allinone-rules-updater/1.0 (+https://github.com/mr-d2h4/allinone)';

function parseCsv(text) {
  const rows = []; let row = [], cell = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n') { row.push(cell.replace(/\r$/, '')); rows.push(row); row = []; cell = ''; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell.replace(/\r$/, '')); rows.push(row); }
  return rows;
}
const rows = parseCsv(fs.readFileSync(MANIFEST, 'utf8').replace(/^\uFEFF/, ''));
const h = rows.shift();
const ix = Object.fromEntries(h.map((name, i) => [name, i]));
const targets = rows.filter((r) => r[ix.fetch_action] === 'FETCHED' && r[ix.raw_file] && r[ix.fetch_url]);
console.log(`include targets to refresh: ${targets.length}`);
if (!targets.length) throw new Error('No fetched include targets found in manifest');

async function download(item) {
  let lastError;
  for (let attempt = 1; attempt <= 6; attempt++) {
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
      const dst = path.join(PRE, item.file);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.writeFileSync(dst + '.tmp', bytes);
      fs.renameSync(dst + '.tmp', dst);
      console.log(`OK ${item.id}: ${bytes.length} bytes`);
      return;
    } catch (e) {
      lastError = e;
      console.log(`RETRY ${item.id} attempt ${attempt}: ${String(e?.message || e).slice(0, 200)}`);
      if (attempt < 6) {
        const backoff = Math.max(1000 * 2 ** (attempt - 1), (lastError?.retryAfter || 0) * 1000);
        await sleep(Math.min(60000, backoff) + Math.floor(Math.random() * 500));
      }
    }
  }
  throw new Error(`Failed include target ${item.id} ${item.url}: ${lastError?.message || lastError}`);
}

let cursor = 0;
const workers = Array.from({ length: 3 }, async () => {
  while (cursor < targets.length) {
    const r = targets[cursor++];
    await download({ id: r[ix.target_id], file: r[ix.raw_file], url: r[ix.fetch_url] });
  }
});
await Promise.all(workers);
console.log('Include snapshots refreshed');
