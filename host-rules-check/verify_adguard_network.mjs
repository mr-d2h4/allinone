#!/usr/bin/env node
// Validate the compiled list with AdGuard's non-DNS content-blocking engine.
// Uses @adguard/tsurlfilter 7.0.1 from the already-installed corelibs-probe.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  Engine,
  Request,
  RequestType,
  CompatibilityTypes,
  setConfiguration,
} from '../corelibs-probe/node_modules/@adguard/tsurlfilter/dist/es/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const OUTPUT = path.join(ROOT, 'host-rules.adp.txt');
const ALLOWLIST_FILE = path.join(ROOT, 'automation/host-allowlist.active.txt');
const REPORT = path.join(HERE, 'verification_report.json');
const tsurlfilterVersion = JSON.parse(fs.readFileSync(
  path.join(ROOT, 'corelibs-probe/node_modules/@adguard/tsurlfilter/package.json'), 'utf8',
)).version;
const agtreeVersion = JSON.parse(fs.readFileSync(
  path.join(ROOT, 'corelibs-probe/node_modules/@adguard/agtree/package.json'), 'utf8',
)).version;

const nonEmptyLines = fs.readFileSync(OUTPUT, 'utf8').split(/\r?\n/).filter(Boolean);
const headers = nonEmptyLines.filter((line) => line.startsWith('!'));
const rules = nonEmptyLines.filter((line) => !line.startsWith('!'));
const SHAPE = /^\|\|([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\^(?:\$denyallow=([a-z0-9.-]+(?:\|[a-z0-9.-]+)*))?$/;
const parsed = rules.map((line) => {
  const m = SHAPE.exec(line);
  return m ? { line, domain: m[1], pattern: `||${m[1]}^`, denyallow: m[2] ? m[2].split('|') : [] } : { line };
});
const domains = parsed.filter((x) => x.domain).map((x) => x.domain);
const badShape = rules.filter((line) => !SHAPE.test(line));
if (badShape.length) throw new Error(`Unexpected rule syntax: ${badShape.slice(0, 5).join(', ')}`);
const hostAllowDomains = fs.readFileSync(ALLOWLIST_FILE, 'utf8').split(/\r?\n/).filter(Boolean);

function request(url, type, sourceUrl = url) {
  return new Request(url, sourceUrl, type);
}

function verifyMode(compatibilityName, compatibilityValue) {
  setConfiguration({ compatibility: compatibilityValue });
  const engine = Engine.createSync({ filters: [{ id: 0, content: fs.readFileSync(OUTPUT, 'utf8') }] });
  const conversionErrors = engine.getConversionErrors();
  const failures = { exactDocument: [], exactScript: [], subdomainDocument: [] };
  const allowFailures = [];
  let matchedAsNetworkRule = 0;
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    const { domain, pattern } = parsed[i];
    for (const [bucket, type, url, source] of [
      ['exactDocument', RequestType.Document, `https://${domain}/`, `https://${domain}/`],
      ['exactScript', RequestType.Script, `https://${domain}/ad.js`, 'https://publisher.example/page'],
      ['subdomainDocument', RequestType.Document, `https://verify.${domain}/`, `https://verify.${domain}/`],
    ]) {
      const result = engine.matchRequest(request(url, type, source)).getBasicResult();
      if (!result || result.isAllowlist()) {
        if (failures[bucket].length < 30) failures[bucket].push({ rule, url, got: result ? 'allowlist' : null });
        continue;
      }
      if (result.getPattern() !== pattern) {
        if (failures[bucket].length < 30) failures[bucket].push({ rule, url, got: result.getPattern() });
        continue;
      }
      if (bucket === 'exactDocument') {
        if (result.constructor.name === 'NetworkRule' && result.isHostLevelNetworkRule()) matchedAsNetworkRule++;
        else if (failures.exactDocument.length < 30) failures.exactDocument.push({ rule, reason: 'not a host-level NetworkRule' });
      }
    }
  }
  for (const allowed of hostAllowDomains) {
    for (const host of [allowed, `verify.${allowed}`]) {
      const url = `https://${host}/`;
      const result = engine.matchRequest(request(url, RequestType.Document)).getBasicResult();
      if (result && !result.isAllowlist() && allowFailures.length < 30) {
        allowFailures.push({ allowed_domain: allowed, url, matched_block_rule: result.getPattern() });
      }
    }
  }
  return {
    compatibility: compatibilityName,
    engine_rules_count: engine.getRulesCount(),
    conversion_errors: conversionErrors.length,
    conversion_error_examples: conversionErrors.slice(0, 5).map((e) => String(e.message || e)),
    exact_document_requests_checked: rules.length,
    exact_script_requests_checked: rules.length,
    synthetic_subdomain_document_requests_checked: rules.length,
    host_allowlist_domains_checked: hostAllowDomains.length,
    host_allowlist_host_and_subdomain_document_requests_checked: hostAllowDomains.length * 2,
    exact_document_matched_as_host_level_network_rule: matchedAsNetworkRule,
    failures: Object.fromEntries(Object.entries(failures).map(([k, v]) => [k, { count_at_least: v.length, examples: v }])),
    host_allowlist_still_blocked: { count_at_least: allowFailures.length, examples: allowFailures },
    passed: engine.getRulesCount() === rules.length
      && conversionErrors.length === 0
      && Object.values(failures).every((x) => x.length === 0)
      && allowFailures.length === 0
      && matchedAsNetworkRule === rules.length,
  };
}

const modes = [
  verifyMode('CoreLibs', CompatibilityTypes.CoreLibs),
  verifyMode('Extension', CompatibilityTypes.Extension),
];

const report = {
  checked_at: new Date().toISOString(),
  engine: {
    package: '@adguard/tsurlfilter',
    version: tsurlfilterVersion,
    agtree_version: agtreeVersion,
    kind: 'non-DNS content-blocking/network filtering engine (Engine, not DnsEngine)',
  },
  input: {
    file: path.basename(OUTPUT),
    bytes: fs.statSync(OUTPUT).size,
    sha256: crypto.createHash('sha256').update(fs.readFileSync(OUTPUT)).digest('hex'),
    header_lines: headers.length,
    rule_lines: rules.length,
    denyallow_modified_rules: parsed.filter((x) => x.denyallow.length).length,
    standalone_allow_rules: rules.filter((line) => line.startsWith('@@')).length,
    rules_all_lowercase_hostnames: rules.every((line) => !/[A-Z]/.test(line)),
    rules_all_supported_host_block_shape: badShape.length === 0,
  },
  modes,
  passed: modes.every((m) => m.passed),
};

fs.writeFileSync(REPORT, JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(JSON.stringify({
  engine: report.engine,
  input: report.input,
  modes: modes.map((m) => ({
    compatibility: m.compatibility,
    engine_rules_count: m.engine_rules_count,
    conversion_errors: m.conversion_errors,
    exact_document_failures: m.failures.exactDocument.count_at_least,
    exact_script_failures: m.failures.exactScript.count_at_least,
    subdomain_document_failures: m.failures.subdomainDocument.count_at_least,
    host_allowlist_domains_checked: m.host_allowlist_domains_checked,
    host_allowlist_failures: m.host_allowlist_still_blocked.count_at_least,
    passed: m.passed,
  })),
  passed: report.passed,
}, null, 2));
if (!report.passed) process.exitCode = 1;
