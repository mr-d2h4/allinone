#!/usr/bin/env node
// Download the latest stable gorhill/uBlock source and expose its official
// static-filtering parser to the splitter and independent validator.
// No release tag is pinned here: it is resolved from GitHub's latest release.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const DEST = path.join(ROOT, '_ubo_src');
const META = path.join(ROOT, 'automation', 'ubo-parser.json');
const TAR = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe') : 'tar';
const HEADERS = {
  'User-Agent': 'allinone-rules-updater/1.0 (+https://github.com/mr-d2h4/allinone)',
  Accept: 'application/vnd.github+json',
  ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
};

async function get(url, accept) {
  const res = await fetch(url, { redirect: 'follow', headers: { ...HEADERS, ...(accept ? { Accept: accept } : {}) } });
  if (!res.ok) throw new Error(`GET ${url}: HTTP ${res.status}`);
  return res;
}

const release = await (await get('https://api.github.com/repos/gorhill/uBlock/releases/latest')).json();
if (release.draft || release.prerelease) throw new Error('GitHub latest release unexpectedly returned draft/prerelease metadata');
const tag = String(release.tag_name || '');
if (!/^[0-9A-Za-z._-]+$/.test(tag)) throw new Error(`Unexpected uBO release tag: ${tag}`);
const archiveUrl = `https://github.com/gorhill/uBlock/archive/refs/tags/${encodeURIComponent(tag)}.zip`;

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'allinone-ubo-'));
try {
  const zip = path.join(work, `uBlock-${tag}.zip`);
  const bytes = Buffer.from(await (await get(archiveUrl, 'application/octet-stream')).arrayBuffer());
  fs.writeFileSync(zip, bytes);
  const extractDir = path.join(work, 'extract');
  fs.mkdirSync(extractDir);
  const extract = spawnSync(TAR, ['-xf', zip, '-C', extractDir], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
  if (extract.status !== 0) throw new Error(`uBO source extraction failed: ${extract.stderr || extract.stdout}`);
  const roots = fs.readdirSync(extractDir, { withFileTypes: true }).filter((x) => x.isDirectory()).map((x) => x.name);
  if (roots.length !== 1) throw new Error(`Unexpected uBO archive layout: ${roots.join(', ')}`);
  const source = path.join(extractDir, roots[0]);
  const parser = path.join(source, 'src', 'js', 'static-filtering-parser.js');
  if (!fs.existsSync(parser)) throw new Error(`uBO parser missing from release ${tag}`);
  fs.rmSync(DEST, { recursive: true, force: true });
  fs.cpSync(source, DEST, { recursive: true });
  fs.mkdirSync(path.dirname(META), { recursive: true });
  fs.writeFileSync(META, JSON.stringify({
    release_tag: tag,
    published_at: release.published_at || null,
    release_url: release.html_url || null,
    archive_url: archiveUrl,
  }, null, 2) + '\n', 'utf8');
  console.log(JSON.stringify({ release_tag: tag, parser: path.relative(ROOT, path.join(DEST, 'src/js/static-filtering-parser.js')), metadata: path.relative(ROOT, META) }, null, 2));
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}
