#!/usr/bin/env node
// Validate the uBO split file with uBlock Origin's own static-filtering parser.
// UBO_SRC must point at an official uBlock Origin source checkout (gorhill/uBlock).
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const UBO_SRC = process.env.UBO_SRC || path.join(ROOT, '_ubo_src');
const parserPath = path.join(UBO_SRC, 'src/js/static-filtering-parser.js');
if (!fs.existsSync(parserPath)) throw new Error(`UBO_SRC parser not found: ${parserPath}`);
const sfp = await import(pathToFileURL(parserPath).href);
const manifestVersion = (() => {
  try { return JSON.parse(fs.readFileSync(path.join(UBO_SRC, 'platform/firefox/manifest.json'), 'utf8')).version; } catch { return 'unknown'; }
})();
const metadataPath = path.join(ROOT, 'automation/ubo-parser.json');
if (!fs.existsSync(metadataPath)) throw new Error(`uBO release metadata not found: ${metadataPath}; run automation/prepare_ubo_parser.mjs`);
const version = JSON.parse(fs.readFileSync(metadataPath, 'utf8')).release_tag;

const file = process.argv[2] || path.join(ROOT, 'split-rules/ubo.txt');
const rawLines = fs.readFileSync(file, 'utf8').split(/\r?\n/);
const common = [], firefoxOnly = [], chromiumOnly = [];
let block = null;
for (const line of rawLines) {
  if (!line) continue;
  if (line === '!#if env_firefox') { block = 'firefox'; continue; }
  if (line === '!#if env_chromium') { block = 'chromium'; continue; }
  if (line === '!#endif') { block = null; continue; }
  if (line.startsWith('!')) continue;
  if (block === 'firefox') firefoxOnly.push(line);
  else if (block === 'chromium') chromiumOnly.push(line);
  else common.push(line);
}

const ERR = new Map(Object.entries(sfp).filter(([k]) => k.startsWith('AST_ERROR_')).map(([k, v]) => [v, k]));
function test(lines, opts) {
  const parser = new sfp.AstFilterParser({ interactive: true, trustedSource: true, nativeCssHas: true, ...opts });
  const result = { checked: lines.length, invalid: 0, unsupported: 0, errors: new Map(), messages: new Map(), examples: [], failures: [] };
  for (const line of lines) {
    parser.parse(line);
    const unsupported = parser.isUnsupported();
    const hasError = parser.hasError();
    if (!hasError && !unsupported) continue;
    const code = parser.astError;
    const key = unsupported ? 'UNSUPPORTED_FILTER_SYNTAX' : (ERR.get(code) || `AST_ERROR_${code}`);
    const message = unsupported ? 'Unsupported filter syntax' : (code === 0 && parser.result?.error ? String(parser.result.error) : key);
    result.errors.set(key, (result.errors.get(key) || 0) + 1);
    result.messages.set(message, (result.messages.get(message) || 0) + 1);
    if (unsupported) result.unsupported++; else result.invalid++;
    if (result.examples.length < 80) result.examples.push({ key, message, line: line.slice(0, 320) });
    result.failures.push({ key, message: message.split('\n')[0], line });
  }
  parser.finish?.();
  result.error_counts = [...result.errors.entries()].sort((a, b) => b[1] - a[1]);
  result.message_counts = [...result.messages.entries()].sort((a, b) => b[1] - a[1]);
  delete result.errors;
  delete result.messages;
  return result;
}

const ff = test([...common, ...firefoxOnly], { canFilterResponseBody: true });
const cr = test([...common, ...chromiumOnly], { canFilterResponseBody: false });
const allText = [...new Set([...common, ...firefoxOnly, ...chromiumOnly])];
const all = test(allText, { canFilterResponseBody: true });

const out = {
  validator: 'official uBlock Origin static-filtering-parser',
  ubo_version: version,
  ubo_manifest_version: manifestVersion,
  input: path.relative(ROOT, file).replaceAll('\\', '/'),
  files: { common: common.length, firefox_only: firefoxOnly.length, chromium_only: chromiumOnly.length, union: allText.length },
  firefox: { active: ff.checked, invalid: ff.invalid, unsupported: ff.unsupported, error_counts: ff.error_counts, message_counts: ff.message_counts, examples: ff.examples, failures: ff.failures },
  chromium_mv2: { active: cr.checked, invalid: cr.invalid, unsupported: cr.unsupported, error_counts: cr.error_counts, message_counts: cr.message_counts, examples: cr.examples, failures: cr.failures },
  all_lines: { active: all.checked, invalid: all.invalid, unsupported: all.unsupported, error_counts: all.error_counts, message_counts: all.message_counts, examples: all.examples.slice(0, 25) },
};
fs.writeFileSync(path.join(ROOT, 'split-audit/ubo_local_validation_report.json'), JSON.stringify(out, null, 2) + '\n');
console.log(JSON.stringify({ ubo_version: version, input: out.input, files: out.files, firefox: { active: ff.checked, invalid: ff.invalid, unsupported: ff.unsupported, error_counts: ff.error_counts, message_counts: ff.message_counts }, chromium_mv2: { active: cr.checked, invalid: cr.invalid, unsupported: cr.unsupported, error_counts: cr.error_counts, message_counts: cr.message_counts } }, null, 2));
if (ff.invalid || ff.unsupported || cr.invalid || cr.unsupported) process.exitCode = 1;
