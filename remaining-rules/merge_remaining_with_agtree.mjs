#!/usr/bin/env node
// Merge and deduplicate the rules left after removing the already-delivered
// host-rule and threat-intelligence sets. Every remaining line is parsed with
// @adguard/agtree, converted to AdGuard syntax, regenerated, then deduplicated.
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import crypto from 'node:crypto';
import { domainToASCII, fileURLToPath } from 'node:url';
import * as agtree from '../corelibs-probe/node_modules/@adguard/agtree/dist/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const ARCHIVE = path.join(path.dirname(ROOT), `${path.basename(ROOT)}_归档_20261225`);
const RAW = path.join(ARCHIVE, 'pre_adp_rebuild_20261225/work/fetch/raw');
const OUT = path.join(HERE, 'remaining-rules.adguard-windows.txt');
const REPORT = path.join(HERE, 'build_report.json');

const THREAT_SEQS = new Set([18, 37, 90, 91, 94]);
const THREAT_EXPECT = new Map([[18, 14915], [37, 917], [90, 877334], [91, 37778], [94, 21422]]);
const HOST_EXPECT = 44548;

const ASC_HOSTNAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const DOMAIN_LABEL = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
const DOMAIN_RE = new RegExp(`^(?:${DOMAIN_LABEL}\\.)+${DOMAIN_LABEL}$`);

const isConsumedHost = (s) => {
  const beforeComment = s.split('#')[0].replace(/[ \t]+$/g, '');
  const fields = beforeComment.split(/\s+/).filter(Boolean);
  if (net.isIP(fields[0]) && fields.length >= 2) return true;
  const m = s.match(/^([A-Za-z0-9.-]+)(?:\s+#.*)?$/);
  return Boolean(m && ASC_HOSTNAME.test(m[1]));
};
const isConsumedThreat = (seq, s) => {
  if (!THREAT_SEQS.has(seq)) return false;
  const m = s.match(/^\|\|([^\s^$|/]+)\^$/);
  if (!m) return false;
  let target = m[1];
  if (target.startsWith('[') && target.endsWith(']') && net.isIP(target.slice(1, -1)) === 6) return true;
  if (net.isIP(target)) return true;
  const ascii = domainToASCII(target.toLowerCase()).replace(/\.$/, '');
  return ascii.length <= 253 && DOMAIN_RE.test(ascii);
};

const files = fs.readdirSync(RAW)
  .filter((name) => /^seq-\d+(?:\.handover-derived)?\.txt$/.test(name))
  .sort((a, b) => Number(a.slice(4, 7)) - Number(b.slice(4, 7)));
if (files.length !== 86) throw new Error(`Expected 86 raw snapshots, got ${files.length}`);

const parseOptions = {
  ...agtree.defaultParserOptions,
  tolerant: true,
  // Target platform is AdGuard for Windows: accept AdGuard/ABP/uBO input
  // syntax so it can be converted to AdGuard form, but host rules are already
  // handled separately and must not be re-parsed as host rules here.
  parseAbpSpecificRules: true,
  parseUboSpecificRules: true,
  parseHostRules: false,
  isLocIncluded: false,
  includeRaws: false,
};

const canonicalRules = new Set();
const seenRaw = new Set();
const invalidSamples = [];
const conversionErrorSamples = [];
const invalidMessages = new Map();
const conversionErrorMessages = new Map();
const uniqueTypes = {};
const perSource = [];
let totalHostConsumed = 0;
let totalThreatConsumed = 0;
let totalRemainingCandidates = 0;
let totalUniqueRaw = 0;
let exactDuplicatesRemoved = 0;
let totalEmittedNodes = 0;
let canonicalDuplicatesRemoved = 0;
let invalidCount = 0;
let conversionErrorCount = 0;
let convertedRawCount = 0;
let unchangedValidRawCount = 0;

const bump = (map, key) => map.set(key, (map.get(key) || 0) + 1);

for (const file of files) {
  const seq = Number(file.slice(4, 7));
  const raw = fs.readFileSync(path.join(RAW, file), 'utf8').replace(/^\uFEFF/, '');
  const lines = raw.split(/\r?\n/);
  const src = {
    seq,
    raw_file: file,
    raw_lines: lines.length,
    blank_lines: 0,
    comment_header_or_directive_lines: 0,
    consumed_host_rule_lines: 0,
    consumed_threat_intel_lines: 0,
    remaining_candidate_lines: 0,
    exact_duplicate_candidate_lines: 0,
    unique_raw_rules: 0,
    parsed_invalid_unique_raw_rules: 0,
    conversion_error_unique_raw_rules: 0,
    valid_unique_raw_rules: 0,
    converted_unique_raw_rules: 0,
    emitted_nodes: 0,
  };
  for (let i = 0; i < lines.length; i++) {
    const s = lines[i].trim();
    if (!s) { src.blank_lines++; continue; }
    if (s.startsWith('!') || s.startsWith('#') || s.startsWith('[')) {
      src.comment_header_or_directive_lines++;
      continue;
    }
    const host = isConsumedHost(s);
    const threat = !host && isConsumedThreat(seq, s);
    if (host) { src.consumed_host_rule_lines++; totalHostConsumed++; continue; }
    if (threat) { src.consumed_threat_intel_lines++; totalThreatConsumed++; continue; }
    src.remaining_candidate_lines++;
    totalRemainingCandidates++;
    if (seenRaw.has(s)) { src.exact_duplicate_candidate_lines++; exactDuplicatesRemoved++; continue; }
    seenRaw.add(s);
    src.unique_raw_rules++;
    totalUniqueRaw++;

    let ast;
    try {
      ast = agtree.RuleParser.parse(s, parseOptions);
    } catch (error) {
      invalidCount++;
      src.parsed_invalid_unique_raw_rules++;
      const message = String(error?.message || error).slice(0, 240);
      bump(invalidMessages, message);
      if (invalidSamples.length < 100) invalidSamples.push({ seq, line: i + 1, type: 'parse_throw', error: message, raw: s.slice(0, 300) });
      continue;
    }
    if (ast.category === 'Empty' || ast.category === 'Comment') {
      src.comment_header_or_directive_lines++;
      src.unique_raw_rules--;
      totalUniqueRaw--;
      continue;
    }
    if (ast.category === 'Invalid') {
      invalidCount++;
      src.parsed_invalid_unique_raw_rules++;
      const message = String(ast.error?.message || 'Invalid rule').slice(0, 240);
      bump(invalidMessages, message);
      if (invalidSamples.length < 100) invalidSamples.push({ seq, line: i + 1, type: ast.type, error: message, raw: s.slice(0, 300) });
      continue;
    }

    let conversion;
    try {
      conversion = agtree.RuleConverter.convertToAdg(ast);
    } catch (error) {
      conversionErrorCount++;
      src.conversion_error_unique_raw_rules++;
      const message = String(error?.message || error).slice(0, 240);
      bump(conversionErrorMessages, message);
      if (conversionErrorSamples.length < 100) conversionErrorSamples.push({ seq, line: i + 1, type: ast.type, error: message, raw: s.slice(0, 300) });
      continue;
    }
    let emittedForRaw = 0;
    let rawHadValidOutput = false;
    const rawWasConverted = Boolean(conversion.isConverted);
    for (const node of conversion.result) {
      if (!node || node.category === 'Empty' || node.category === 'Comment' || node.category === 'Invalid') {
        if (node?.category === 'Invalid' && invalidSamples.length < 100) {
          invalidSamples.push({ seq, line: i + 1, type: node.type, error: String(node.error?.message || 'Invalid after conversion').slice(0, 240), raw: s.slice(0, 300) });
        }
        continue;
      }
      let generated;
      try {
        generated = agtree.RuleGenerator.generate(node);
      } catch (error) {
        conversionErrorCount++;
        src.conversion_error_unique_raw_rules++;
        const message = String(error?.message || error).slice(0, 240);
        bump(conversionErrorMessages, message);
        if (conversionErrorSamples.length < 100) conversionErrorSamples.push({ seq, line: i + 1, type: node.type, error: `generate: ${message}`, raw: s.slice(0, 300) });
        continue;
      }
      generated = generated.trim();
      if (!generated) continue;
      rawHadValidOutput = true;
      emittedForRaw++;
      totalEmittedNodes++;
      src.emitted_nodes++;
      if (!canonicalRules.has(generated)) {
        canonicalRules.add(generated);
        uniqueTypes[node.type] = (uniqueTypes[node.type] || 0) + 1;
      } else {
        canonicalDuplicatesRemoved++;
      }
    }
    if (rawHadValidOutput) {
      src.valid_unique_raw_rules++;
      if (rawWasConverted) { src.converted_unique_raw_rules++; convertedRawCount++; } else unchangedValidRawCount++;
    } else if (emittedForRaw === 0 && src.conversion_error_unique_raw_rules === 0) {
      // A valid, unconverted rule can theoretically convert to nothing; count it as invalid for visibility.
      invalidCount++;
      src.parsed_invalid_unique_raw_rules++;
      bump(invalidMessages, 'conversion produced no usable rule');
      if (invalidSamples.length < 100) invalidSamples.push({ seq, line: i + 1, type: ast.type, error: 'conversion produced no usable rule', raw: s.slice(0, 300) });
    }
  }
  perSource.push(src);
}

if (totalHostConsumed !== HOST_EXPECT) throw new Error(`Host-rule exclusion mismatch: ${totalHostConsumed} != ${HOST_EXPECT}`);
for (const [seq, expected] of THREAT_EXPECT) {
  const actual = perSource.find((s) => s.seq === seq).consumed_threat_intel_lines;
  if (actual !== expected) throw new Error(`Threat-rule exclusion mismatch for seq ${seq}: ${actual} != ${expected}`);
}

// Write the merged list in first-seen order with streaming hashing.
const hash = crypto.createHash('sha256');
let bytes = 0;
let writeBuffer = [];
let bufferedBytes = 0;
let bufferedLines = 0;
const fd = fs.openSync(OUT, 'w');
const flush = () => {
  if (!writeBuffer.length) return;
  const text = writeBuffer.join('\n') + '\n';
  const buf = Buffer.from(text, 'utf8');
  fs.writeSync(fd, buf);
  hash.update(buf);
  bytes += buf.length;
  bufferedLines += writeBuffer.length;
  writeBuffer = [];
  bufferedBytes = 0;
};
for (const rule of canonicalRules) {
  const len = Buffer.byteLength(rule, 'utf8') + 1;
  writeBuffer.push(rule);
  bufferedBytes += len;
  if (bufferedBytes >= 1024 * 1024 || writeBuffer.length >= 20000) flush();
}
flush();
fs.closeSync(fd);
if (bufferedLines !== canonicalRules.size) throw new Error('Written line count mismatch');
const outputHash = hash.digest('hex');

const sortedEntries = (map) => [...map.entries()].sort((a, b) => b[1] - a[1]);
const report = {
  generated_at: new Date().toISOString(),
  target_platform: 'AdGuard for Windows',
  method: 'Each remaining rule is parsed by @adguard/agtree RuleParser, converted to AdGuard form with RuleConverter.convertToAdg, regenerated by RuleGenerator, then deduplicated by generated text.',
  agtree_version: JSON.parse(fs.readFileSync(path.join(ROOT, 'corelibs-probe/node_modules/@adguard/agtree/package.json'), 'utf8')).version,
  scope: 'All non-comment rule lines in the 86 raw snapshots except: (1) the 44,548 host rules handled by host-rules.adp.txt and (2) the 952,366 TIF-class malicious DNS rules handled by threat-intel-mrs. Include directives are not expanded; metadata/comments/directives are not filtering rules.',
  exclusions: {
    host_rule_lines: totalHostConsumed,
    threat_intel_rule_lines: totalThreatConsumed,
    total: totalHostConsumed + totalThreatConsumed,
  },
  totals: {
    raw_lines: perSource.reduce((a, s) => a + s.raw_lines, 0),
    blank_lines: perSource.reduce((a, s) => a + s.blank_lines, 0),
    comment_header_or_directive_lines: perSource.reduce((a, s) => a + s.comment_header_or_directive_lines, 0),
    remaining_candidate_lines: totalRemainingCandidates,
    exact_duplicate_candidate_lines: exactDuplicatesRemoved,
    unique_raw_rules: totalUniqueRaw,
    parsed_invalid_unique_raw_rules: invalidCount,
    conversion_error_unique_raw_rules: conversionErrorCount,
    valid_unique_raw_rules: perSource.reduce((a, s) => a + s.valid_unique_raw_rules, 0),
    converted_unique_raw_rules: convertedRawCount,
    unchanged_valid_unique_raw_rules: unchangedValidRawCount,
    emitted_nodes_before_canonical_dedupe: totalEmittedNodes,
    canonical_duplicates_removed: canonicalDuplicatesRemoved,
    unique_output_rules: canonicalRules.size,
  },
  output: {
    file: path.basename(OUT),
    lines: canonicalRules.size,
    bytes,
    sha256: outputHash,
    ordering: 'first-seen order across seq ascending; canonical text dedupe; comments not emitted',
    rule_types: uniqueTypes,
  },
  invalid_messages_top: sortedEntries(invalidMessages).slice(0, 30),
  conversion_error_messages_top: sortedEntries(conversionErrorMessages).slice(0, 30),
  invalid_examples: invalidSamples,
  conversion_error_examples: conversionErrorSamples,
  per_source: perSource,
};
fs.writeFileSync(REPORT, JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(JSON.stringify({ exclusions: report.exclusions, totals: report.totals, output: report.output, invalidTop: report.invalid_messages_top.slice(0, 8), conversionTop: report.conversion_error_messages_top.slice(0, 8) }, null, 2));
