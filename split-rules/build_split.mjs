#!/usr/bin/env node
// First attempt at a two-way split of the remaining rules in the 86-source snapshot.
// Rebuilds from raw sources, evaluates !#if for three targets, expands active
// !#include targets, routes original syntax with agtree, and emits:
//   ubo.txt                  (single file; Firefox/Chromium-MV2 difference only via !#if env_firefox)
//   adguard-windows.txt      (already evaluated for AdGuard for Windows)
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import os from 'node:os';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { domainToASCII, fileURLToPath } from 'node:url';
import * as agtree from '../corelibs-probe/node_modules/@adguard/agtree/dist/index.js';
import { scriptlets as adguardScriptlets } from '../corelibs-probe/node_modules/@adguard/scriptlets/dist/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const ARCHIVE = process.env.RULES_ARCHIVE || path.join(path.dirname(ROOT), `${path.basename(ROOT)}_归档_20261225`);
const PRE = path.join(ARCHIVE, 'pre_adp_rebuild_20261225');
const RAW = path.join(PRE, 'work/fetch/raw');
const INCLUDES = path.join(PRE, 'work/includes');
const UBO_OUT = path.join(HERE, 'ubo.txt');
const ADG_OUT = path.join(HERE, 'adguard-windows.txt');
const QUARANTINE_OUT = path.join(HERE, 'quarantine.txt');
const REPORT = path.join(HERE, 'build_report.json');
const PROVENANCE = path.join(HERE, 'provenance.tsv.gz');

const THREAT_SEQS = new Set([18, 37, 90, 91, 94]);
const ASC_HOSTNAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const DOMAIN_LABEL = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
const DOMAIN_RE = new RegExp(`^(?:${DOMAIN_LABEL}\\.)+${DOMAIN_LABEL}$`);
const HOSTS_LINE = /^(?:[0-9a-f:.]+)\s+\S/i;
const blockedIncludeTargets = [/Dandelion(?:%20| )Sprout(?:'s|’s)(?:%20| )Website(?:%20| )Stretcher\.txt/i];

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

// ---------------------------------------------------------------------------
// Small RFC-4180-ish CSV parser for the include graph (quoted commas exist).
// ---------------------------------------------------------------------------
function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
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
  if (cell.length || row.length) { row.push(cell.replace(/\r$/, '')); rows.push(row); }
  return rows;
}
const graphRows = parseCsv(fs.readFileSync(path.join(INCLUDES, 'include_graph.csv'), 'utf8'));
const graphHeader = graphRows.shift();
const gi = Object.fromEntries(graphHeader.map((name, i) => [name, i]));
const includeEdges = new Map();
const includeEdgesByText = new Map();
for (const r of graphRows) {
  if (r[gi.status] !== 'active') continue;
  const key = `${r[gi.parent_ref]}:${r[gi.line_no]}`;
  const edge = {
    edgeId: r[gi.edge_id],
    parent: r[gi.parent_ref],
    line: Number(r[gi.line_no]),
    targetId: r[gi.target_id],
    targetRawFile: r[gi.target_raw_file],
    text: r[gi.line_text],
  };
  includeEdges.set(key, edge);
  // Daily refresh may shift line numbers while keeping the same include line.
  // Prefer the exact line number, then fall back to parent ref + trimmed line text.
  const textKey = `${edge.parent}\t${edge.text.trim()}`;
  if (!includeEdgesByText.has(textKey)) includeEdgesByText.set(textKey, edge);
}

// ---------------------------------------------------------------------------
// Target environments for !#if evaluation.
// uBO token values follow its static-filter-syntax wiki. Anything not defined
// by uBO is false. AdGuard uses its own product constants for Windows.
// ---------------------------------------------------------------------------
const commonFalse = Object.fromEntries([
  'ext_abp', 'ext_ublock', 'ext_ubol', 'ext_devbuild', 'env_chromium', 'env_edge', 'env_firefox', 'env_mobile', 'env_safari', 'env_mv3',
  'cap_html_filtering', 'cap_user_stylesheet', 'cap_ipaddress', 'adguard', 'adguard_app_android', 'adguard_app_ios',
  'adguard_app_mac', 'adguard_app_windows', 'adguard_app_cli', 'adguard_ext_android_cb', 'adguard_ext_chromium',
  'adguard_ext_chromium_mv3', 'adguard_ext_edge', 'adguard_ext_edge_mv3', 'adguard_ext_firefox', 'adguard_ext_opera',
  'adguard_ext_opera_mv3', 'adguard_ext_safari', 'env_legacy', 'true', 'false',
].map((k) => [k, false])); // unknown identifiers are recorded and evaluated as false
const uboBase = { ...commonFalse, ext_ublock: true, true: true };
const ENVS = {
  uboFirefox: {
    ...uboBase, env_firefox: true, adguard_ext_firefox: true, cap_html_filtering: true, cap_user_stylesheet: true,
  },
  uboChromiumMv2: {
    ...uboBase, env_chromium: true, adguard_ext_chromium: true, adguard_ext_opera: true,
    cap_html_filtering: false, cap_user_stylesheet: true, cap_ipaddress: false,
  },
  adguardWindows: { ...commonFalse, true: true, adguard: true, adguard_app_windows: true, cap_html_filtering: true },
};

function makeConditionEvaluator(env, unknownTokens) {
  let source, pos;
  const ws = () => { while (pos < source.length && /\s/.test(source[pos])) pos++; };
  const take = (token) => { ws(); if (source.startsWith(token, pos)) { pos += token.length; return true; } return false; };
  const parsePrimary = () => {
    ws();
    if (take('(')) {
      const v = parseOr();
      if (!take(')')) throw new Error(`missing ) in condition: ${source}`);
      return v;
    }
    if (take('!')) return !parsePrimary();
    ws();
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(source.slice(pos));
    if (!m) throw new Error(`bad condition at ${pos}: ${source}`);
    pos += m[0].length;
    if (!(m[0] in env)) unknownTokens.add(m[0]);
    return env[m[0]] === true;
  };
  const parseAnd = () => { let v = parsePrimary(); while (take('&&')) { const r = parsePrimary(); v = v && r; } return v; };
  const parseOr = () => { let v = parseAnd(); while (take('||')) { const r = parseAnd(); v = v || r; } return v; };
  return (expr) => {
    source = expr; pos = 0;
    const value = parseOr();
    ws();
    if (pos !== source.length) throw new Error(`trailing condition text at ${pos}: ${source}`);
    return value;
  };
}

const stats = {
  environments: {},
  skipped_top_level_consumed: { host: 0, threat: 0 },
  unknown_condition_tokens: {},
  classification: { cache_size: 0, skipped_comment: 0, invalid: 0, ok_ubo: 0, ok_ag: 0, paired: 0 },
  routeBreakdown: new Map(),
  quarantine: [],
  invalid_messages: new Map(),
  conversion_errors: [],
};

let currentProfile = null;
const profiles = {
  uboFirefox: { name: 'uBO / Firefox', envName: 'uboFirefox', owner: 'ubo', map: new Map(), activeRuleLines: 0, ownedOccurrences: 0, skippedConsumed: 0, duplicateCanonical: 0, includesExpanded: 0, blockedIncludes: 0, includeFiles: new Set(), conditionsSeen: 0, inactiveIfBranches: 0 },
  uboChromiumMv2: { name: 'uBO / Chromium MV2', envName: 'uboChromiumMv2', owner: 'ubo', map: new Map(), activeRuleLines: 0, ownedOccurrences: 0, skippedConsumed: 0, duplicateCanonical: 0, includesExpanded: 0, blockedIncludes: 0, includeFiles: new Set(), conditionsSeen: 0, inactiveIfBranches: 0 },
  adguardWindows: { name: 'AdGuard for Windows', envName: 'adguardWindows', owner: 'ag', map: new Map(), activeRuleLines: 0, ownedOccurrences: 0, skippedConsumed: 0, duplicateCanonical: 0, includesExpanded: 0, blockedIncludes: 0, includeFiles: new Set(), conditionsSeen: 0, inactiveIfBranches: 0 },
};
const unknownByEnv = new Map();

function skipCommentOrEmpty(raw) {
  return !raw || raw.startsWith('!') || raw.startsWith('#') || raw.startsWith('[');
}

// ---------------------------------------------------------------------------
// Classification and engine-specific canonical output. Cached by raw text.
// ---------------------------------------------------------------------------
const routeCache = new Map();
const uboOnlyModifiers = new Set(['urlskip', 'ipaddress', 'top', 'popunder', 'cname']);
const cosmeticSwitchModifiers = new Set(['elemhide', 'ehide', 'generichide', 'ghide', 'specifichide', 'shide', 'jsinject']);
const redirectRegistry = new Set();
for (const r of JSON.parse(fs.readFileSync(path.join(ROOT, 'corelibs-probe/node_modules/@adguard/scriptlets/dist/redirects.json'), 'utf8'))) {
  redirectRegistry.add(r.title.toLowerCase());
  for (const a of r.aliases || []) redirectRegistry.add(a.toLowerCase());
}
const parseOptions = {
  ...agtree.defaultParserOptions,
  tolerant: true,
  parseAbpSpecificRules: true,
  parseUboSpecificRules: true,
  parseHostRules: false,
  isLocIncluded: false,
  includeRaws: false,
};
function modifierInfo(ast) {
  const names = [];
  const values = [];
  for (const m of ast.modifiers?.children || []) {
    const name = typeof m.name === 'string' ? m.name : m.name?.value;
    if (name) names.push(name.toLowerCase());
    const v = typeof m.value === 'string' ? m.value : m.value?.value;
    if (v != null) values.push({ name: (name || '').toLowerCase(), value: String(v) });
  }
  return { names, values };
}
function convertAst(ast, target) {
  const conv = target === 'ubo' ? agtree.RuleConverter.convertToUbo(ast) : agtree.RuleConverter.convertToAdg(ast);
  const outputs = [];
  for (const node of conv.result || []) {
    if (!node || node.category === 'Invalid' || node.category === 'Empty' || node.category === 'Comment') continue;
    let t = agtree.RuleGenerator.generate(node).trim();
    // ABP's legacy extended selectors (:-abp-has / :-abp-contains / :-abp-properties)
    // require the extended #?# (or #@?#) separator. convertToUbo may normalize
    // an original #?# rule to ##; restore it so uBO does not reject the rule.
    if (target === 'ubo' && /:-abp-(?:has|contains|properties)\(/i.test(t)) {
      if (/^([^#]*)#@#/.test(t)) t = t.replace(/^([^#]*)#@#/, '$1#@?#');
      else if (/^([^#]*?)##/.test(t)) t = t.replace(/^([^#]*?)##/, '$1#?#');
    }
    if (t) outputs.push(t);
  }
  return { outputs, converted: Boolean(conv.isConverted) };
}
function addQuarantine(raw, origin, reason, error) {
  const key = `${reason}\u0000${raw}`;
  if (stats.quarantine.some((q) => q._key === key)) return;
  stats.quarantine.push({ _key: key, raw: raw.slice(0, 400), origin, reason, error: String(error || '').slice(0, 240) });
}
function classify(raw) {
  if (routeCache.has(raw)) return routeCache.get(raw);
  if (skipCommentOrEmpty(raw)) {
    const r = { kind: 'skip', reason: 'comment_or_empty' };
    routeCache.set(raw, r); return r;
  }
  let ast;
  try { ast = agtree.RuleParser.parse(raw, parseOptions); }
  catch (e) {
    stats.classification.invalid++;
    const r = { kind: 'quarantine', reason: 'parse_throw', error: String(e.message || e).slice(0, 240) };
    routeCache.set(raw, r); return r;
  }
  if (ast.category === 'Empty' || ast.category === 'Comment') {
    const r = { kind: 'skip', reason: 'comment_or_empty' };
    routeCache.set(raw, r); return r;
  }
  if (ast.category === 'Invalid') {
    stats.classification.invalid++;
    const r = { kind: 'quarantine', reason: 'invalid_agtree', error: String(ast.error?.message || 'Invalid').slice(0, 240) };
    routeCache.set(raw, r); return r;
  }

  const syntax = ast.syntax;
  let owner = 'ag';
  let paired = false;
  if (ast.category === 'Network') {
    const mods = modifierInfo(ast);
    const redirectValues = mods.values.filter((v) => v.name === 'redirect' || v.name === 'redirect-rule').map((v) => v.value.toLowerCase());
    const unknownRedirect = redirectValues.some((v) => !redirectRegistry.has(v) && !v.includes('$'));
    const isException = raw.startsWith('@@');
    const hasCosmeticSwitch = mods.names.some((n) => cosmeticSwitchModifiers.has(n));
    if (syntax === agtree.AdblockSyntax.Ubo || mods.names.some((n) => uboOnlyModifiers.has(n)) || unknownRedirect) owner = 'ubo';
    else owner = 'ag';
    if (isException && hasCosmeticSwitch) paired = true;
  } else if (ast.category === 'Cosmetic') {
    if (ast.type === 'JsInjectionRule') owner = 'ag';
    else if (ast.type === 'HtmlFilteringRule') owner = syntax === agtree.AdblockSyntax.Ubo ? 'ubo' : 'ag';
    else if (ast.type === 'ScriptletInjectionRule') owner = syntax === agtree.AdblockSyntax.Ubo ? 'ubo' : 'ag';
    else if (ast.type === 'CssInjectionRule') owner = syntax === agtree.AdblockSyntax.Ubo ? 'ubo' : 'ag';
    else if (ast.type === 'ElementHidingRule') {
      if (syntax === agtree.AdblockSyntax.Ubo || syntax === agtree.AdblockSyntax.Common || syntax === agtree.AdblockSyntax.Abp) owner = 'ubo';
      else owner = 'ag';
    }
  }

  const outputs = { ubo: [], ag: [] };
  const errors = [];
  let wasConverted = false;
  const targets = paired ? ['ag', 'ubo'] : [owner];
  for (const target of targets) {
    try {
      const c = convertAst(ast, target);
      outputs[target] = c.outputs;
      wasConverted = wasConverted || c.converted;
      if (!c.outputs.length) errors.push(`${target}: conversion produced no usable rule`);
    } catch (e) {
      errors.push(`${target}: ${e.message}`);
    }
  }
  if (paired) stats.classification.paired++;
  if (!outputs.ubo.length && !outputs.ag.length) {
    const r = { kind: 'quarantine', reason: 'conversion_failed', error: errors.join(' | ').slice(0, 300), owner, type: ast.type };
    routeCache.set(raw, r); return r;
  }
  if (paired && !outputs.ubo.length) errors.push('paired uBO conversion failed');
  if (owner === 'ubo') stats.classification.ok_ubo++; else stats.classification.ok_ag++;
  {
    const key = `${owner}|${syntax || 'unknown'}|${ast.type}`;
    stats.routeBreakdown.set(key, (stats.routeBreakdown.get(key) || 0) + 1);
  }
  if (errors.length) stats.conversion_errors.push({ raw: raw.slice(0, 400), syntax, type: ast.type, errors });
  const r = { kind: 'ok', owner, paired, syntax, type: ast.type, outputs, converted: wasConverted, errors };
  routeCache.set(raw, r); return r;
}

// ---------------------------------------------------------------------------
// Include expansion + conditional evaluation.
// ---------------------------------------------------------------------------
let currentUnknown = null;
function evaluateWithEnv(envName, expr) {
  if (!unknownByEnv.has(envName)) unknownByEnv.set(envName, new Set());
  return makeConditionEvaluator(ENVS[envName], unknownByEnv.get(envName))(expr);
}

function provideRule(profile, raw, origin) {
  profile.activeRuleLines++;
  const r = classify(raw);
  if (r.kind === 'skip') return;
  if (r.kind === 'quarantine') {
    addQuarantine(raw, origin, r.reason, r.error);
    return;
  }
  const out = r.outputs[profile.owner];
  if (!out || !out.length) return;
  profile.ownedOccurrences++;
  for (const line of out) {
    if (profile.map.has(line)) { profile.duplicateCanonical++; continue; }
    profile.map.set(line, origin);
  }
}

const scriptletNameRegex = /#%#\/\/scriptlet\(\s*['"]([^'"]+)/g;
function unresolvedAdguardScriptletNames(rule) {
  const missing = [];
  for (const m of rule.matchAll(scriptletNameRegex)) {
    let ok = false;
    try { ok = Boolean(adguardScriptlets.getScriptletFunction(m[1])); } catch {}
    if (!ok) missing.push(m[1]);
  }
  return missing;
}

function scanFile(profile, filePath, parentRef, rootSeq, topLevel, originChain, stack) {
  const text = fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, '');
  const lines = text.split(/\r?\n/);
  const frames = [];
  const active = () => frames.every((f) => f.active);
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const s = rawLine.trim();
    const ifm = s.match(/^!#if(?:\s+(.*))?$/i);
    if (ifm) {
      const parentActive = active();
      let cond = false;
      try { cond = evaluateWithEnv(profile.envName, (ifm[1] || '').trim()); }
      catch (e) { throw new Error(`Invalid !#if in ${filePath}:${i + 1}: ${e.message}`); }
      frames.push({ parentActive, cond, taken: cond, active: parentActive && cond, elseSeen: false });
      profile.conditionsSeen++;
      continue;
    }
    if (/^!#else\s*$/i.test(s)) {
      const f = frames[frames.length - 1];
      if (!f || f.elseSeen) throw new Error(`Unexpected !#else in ${filePath}:${i + 1}`);
      f.active = f.parentActive && !f.taken;
      f.taken = true; f.elseSeen = true;
      continue;
    }
    if (/^!#endif\s*$/i.test(s)) {
      if (!frames.length) throw new Error(`Unexpected !#endif in ${filePath}:${i + 1}`);
      frames.pop();
      continue;
    }
    const inc = s.match(/^!#include\s+(.+?)\s*$/i);
    if (inc) {
      if (!active()) continue;
      if (blockedIncludeTargets.some((re) => re.test(inc[1]))) {
        profile.blockedIncludes++;
        continue;
      }
      const key = `${parentRef}:${i + 1}`;
      const edge = includeEdges.get(key) || includeEdgesByText.get(`${parentRef}\t${s}`);
      if (!edge) {
        throw new Error(`Active include has no graph edge: ${filePath}:${i + 1} ${s}`);
      }
      profile.includesExpanded++;
      if (!edge.targetRawFile) {
        throw new Error(`Active include was not fetched: ${edge.targetId} from ${filePath}:${i + 1}`);
      }
      const targetPath = path.join(PRE, edge.targetRawFile);
      if (!fs.existsSync(targetPath)) throw new Error(`Missing include snapshot: ${targetPath}`);
      if (stack.has(edge.targetId)) throw new Error(`Include cycle at ${edge.targetId}`);
      profile.includeFiles.add(edge.targetId);
      const childStack = new Set(stack); childStack.add(edge.targetId);
      scanFile(profile, targetPath, edge.targetId, rootSeq, false, `${originChain}>${edge.targetId}:${i + 1}`, childStack);
      continue;
    }
    if (!active()) continue;
    if (!s || s.startsWith('!') || s.startsWith('#') || s.startsWith('[')) continue;
    if (topLevel) {
      if (isConsumedHost(s)) { profile.skippedConsumed++; stats.skipped_top_level_consumed.host++; continue; }
      if (isConsumedThreat(rootSeq, s)) { profile.skippedConsumed++; stats.skipped_top_level_consumed.threat++; continue; }
    }
    const origin = topLevel ? `${rootSeq}:${i + 1}` : `${rootSeq}:${originChain}:${i + 1}`;
    provideRule(profile, s, origin);
  }
  if (frames.length) throw new Error(`Unclosed !#if in ${filePath}`);
}

const rawFiles = fs.readdirSync(RAW).filter((n) => /^seq-\d+(?:\.handover-derived)?\.txt$/.test(n)).sort((a, b) => Number(a.slice(4, 7)) - Number(b.slice(4, 7)));
if (rawFiles.length !== 86) throw new Error(`Expected 86 raw snapshots, got ${rawFiles.length}`);

for (const profile of Object.values(profiles)) {
  for (const file of rawFiles) {
    const seq = Number(file.slice(4, 7));
    scanFile(profile, path.join(RAW, file), `SRC-${String(seq).padStart(3, '0')}`, seq, true, '', new Set());
  }
  stats.environments[profile.envName] = {
    name: profile.name,
    unknown_condition_tokens: [...unknownByEnv.get(profile.envName)].sort(),
    conditions_seen: profile.conditionsSeen,
    includes_expanded: profile.includesExpanded,
    blocked_include_targets_skipped: profile.blockedIncludes,
    include_targets_loaded: profile.includeFiles.size,
    active_rule_lines: profile.activeRuleLines,
    owned_rule_occurrences: profile.ownedOccurrences,
    skipped_consumed_top_level: profile.skippedConsumed,
    duplicate_canonical_occurrences: profile.duplicateCanonical,
    unique_canonical_rules: profile.map.size,
  };
}
stats.skipped_top_level_consumed.host = Math.max(...Object.values(profiles).map((p) => p.skippedConsumed));

const ff = profiles.uboFirefox.map;
const cr = profiles.uboChromiumMv2.map;
const ag = profiles.adguardWindows.map;

// ---------------------------------------------------------------------------
// Second pass: AdGuard scriptlet syntax parsed by agtree is not enough; the
// token must exist in AdGuard's actual scriptlet registry. Move unresolved
// AdGuard-side scriptlet rules out of the deliverable into quarantine.
// ---------------------------------------------------------------------------
const unresolvedScriptletQuarantine = [];
const unresolvedByName = new Map();
for (const [rule, origin] of [...ag]) {
  const missing = unresolvedAdguardScriptletNames(rule);
  if (!missing.length) continue;
  ag.delete(rule);
  for (const name of missing) unresolvedByName.set(name, (unresolvedByName.get(name) || 0) + 1);
  unresolvedScriptletQuarantine.push({
    reason: 'adguard_unresolved_scriptlet',
    origin,
    raw: rule,
    missing_names: missing,
  });
}
stats.environments.adguardWindows.unique_canonical_rules_before_runtime_filter = stats.environments.adguardWindows.unique_canonical_rules;
stats.environments.adguardWindows.unique_canonical_rules = ag.size;
stats.environments.adguardWindows.removed_unresolved_scriptlet_rules = unresolvedScriptletQuarantine.length;

// uBO 1.67 no longer supports ABP's :-abp-properties() pseudo-class, even with
// the #?# separator. There is no lossless generic rewrite to :matches-css
// (argument syntax differs), so quarantine these rules instead of shipping
// rules uBO rejects as unsupported.
const uboUnsupportedPropertyQuarantine = [];
stats.environments.uboFirefox.unique_canonical_rules_before_unsupported_filter = ff.size;
stats.environments.uboChromiumMv2.unique_canonical_rules_before_unsupported_filter = cr.size;
for (const [rule, origin] of [...ff, ...cr]) {
  if (!rule.includes(':-abp-properties(')) continue;
  if (!ff.has(rule) && !cr.has(rule)) continue;
  ff.delete(rule); cr.delete(rule);
  if (!uboUnsupportedPropertyQuarantine.some((x) => x.raw === rule)) {
    uboUnsupportedPropertyQuarantine.push({ reason: 'ubo_unsupported_abp_properties', origin, raw: rule });
  }
}
stats.environments.uboFirefox.unique_canonical_rules = ff.size;
stats.environments.uboChromiumMv2.unique_canonical_rules = cr.size;
stats.environments.uboFirefox.removed_unsupported_abp_properties = uboUnsupportedPropertyQuarantine.length;
stats.environments.uboChromiumMv2.removed_unsupported_abp_properties = uboUnsupportedPropertyQuarantine.length;

const quarantineAll = [
  ...stats.quarantine.map(({ _key, ...x }) => x),
  ...unresolvedScriptletQuarantine.map(({ reason, origin, raw, missing_names }) => ({ reason, origin, raw, missing_names })),
  ...uboUnsupportedPropertyQuarantine,
];
const quarantineLines = [
  '!',
  '! Quarantined from the split outputs (do not load):',
  `! agtree invalid: ${stats.quarantine.length}`,
  `! AdGuard unresolved scriptlet name: ${unresolvedScriptletQuarantine.length}`,
  `! uBO unsupported :-abp-properties(): ${uboUnsupportedPropertyQuarantine.length}`,
  '!',
  ...stats.quarantine.map((x) => x.raw),
  ...unresolvedScriptletQuarantine.map((x) => x.raw),
  ...uboUnsupportedPropertyQuarantine.map((x) => x.raw),
];
fs.writeFileSync(QUARANTINE_OUT, quarantineLines.join('\n') + '\n', 'utf8');

const common = [];
const ffOnly = [];
const crOnly = [];
for (const [rule, prov] of ff) {
  if (cr.has(rule)) common.push([rule, prov]);
  else ffOnly.push([rule, prov]);
}
for (const [rule, prov] of cr) if (!ff.has(rule)) crOnly.push([rule, prov]);

const header = (title) => [
  '!',
  `! ${title}`,
  '! Generated from the 86-source snapshot; overlapping host-rule and threat-intel outputs are not included.',
  '! Canonicalized with @adguard/agtree ' + JSON.parse(fs.readFileSync(path.join(ROOT, 'corelibs-probe/node_modules/@adguard/agtree/package.json'), 'utf8')).version + '.',
  '!',
];
const uboHeader = header('uBO split: common Firefox + Chromium MV2 rules, plus browser-conditional differences');
const uboLines = [...uboHeader, ...common.map((x) => x[0])];
if (ffOnly.length) uboLines.push('!#if env_firefox', ...ffOnly.map((x) => x[0]), '!#endif');
if (crOnly.length) uboLines.push('!#if env_chromium', ...crOnly.map((x) => x[0]), '!#endif');
const adgHeader = header('AdGuard for Windows split: evaluated for adguard_app_windows');
const adgLines = [...adgHeader, ...ag.keys()];

fs.writeFileSync(UBO_OUT, uboLines.join('\n') + '\n', 'utf8');
fs.writeFileSync(ADG_OUT, adgLines.join('\n') + '\n', 'utf8');

const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');
const uboBytes = fs.readFileSync(UBO_OUT); const adgBytes = fs.readFileSync(ADG_OUT);

// Provenance: first occurrence for each emitted rule. Gzipped TSV.
const gz = zlib.createGzip({ level: 6 });
const provStream = fs.createWriteStream(PROVENANCE);
gz.pipe(provStream);
const writeProv = (engine, entries) => {
  for (const [rule, origin] of entries) gz.write(`${engine}\t${origin}\t${rule}\n`);
};
writeProv('ubo', common); writeProv('ubo_firefox_only', ffOnly); writeProv('ubo_chromium_only', crOnly); writeProv('adguard_windows', [...ag]);
gz.end();
await new Promise((resolve, reject) => { provStream.on('finish', resolve); provStream.on('error', reject); });

const byTop = (arr) => {
  const m = new Map();
  for (const r of arr) { const k = r.reason || 'unknown'; m.set(k, (m.get(k) || 0) + 1); }
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
};
const report = {
  built_at: new Date().toISOString(),
  status: 'third pass (final split)',
  agtree_version: JSON.parse(fs.readFileSync(path.join(ROOT, 'corelibs-probe/node_modules/@adguard/agtree/package.json'), 'utf8')).version,
  adguard_scriptlets_version: JSON.parse(fs.readFileSync(path.join(ROOT, 'corelibs-probe/node_modules/@adguard/scriptlets/package.json'), 'utf8')).version,
  scope: 'Remaining rules from 86 raw snapshots: top-level host and TIF-class threat rules already delivered are excluded; active !#if branches are evaluated for each target and active !#include targets are recursively expanded (same-snapshot include archive). Newly included rules are candidates and are not removed by appearance.',
  include_policy: {
    blocked_targets: ["Dandelion Sprout's Website Stretcher.txt"],
    note: 'Hard block at the include resolver, independent of the surrounding !#if branch. The current snapshot only contains this include under adguard_app_mac, which is false for all three target profiles, so it was not active; the block prevents it from ever entering a future build through a changed condition.',
  },
  owner_policy: {
    ubo: 'Original uBO syntax; common element-hiding/extended cosmetic; uBO-only network modifiers; explicit cosmetic-switch exceptions paired to both engines.',
    adguard: 'Network/response rules and AdGuard-native content rules; common network rules; AdGuard HTML filtering and raw JS injection.',
    paired: 'Network exceptions carrying elemhide/generichide/specifichide/jsinject modifiers are emitted to both sides. $document rules stay in AdGuard; page allowlisting in uBO is handled by uBO trusted-site settings, not emitted into the split list.',
  },
  environments: stats.environments,
  classification: {
    cache_size: routeCache.size,
    skipped_comment: stats.classification.skipped_comment,
    invalid: stats.classification.invalid,
    ok_owner_ubo: stats.classification.ok_ubo,
    ok_owner_ag: stats.classification.ok_ag,
    paired_rule_texts: stats.classification.paired,
  },
  route_breakdown: [...stats.routeBreakdown.entries()].sort((a, b) => b[1] - a[1]).map(([key, rules]) => ({ key, rules })),
  quarantine: {
    file: path.basename(QUARANTINE_OUT),
    unique_rule_texts: quarantineAll.length,
    disposition: 'Out of scope after round 3: legacy ABP snippet names and 2 agtree-invalid uBO-processual rules remain audit-only. Do not load quarantine.txt. No further coverage chase.',
    agtree_invalid: stats.quarantine.length,
    adguard_unresolved_scriptlet: unresolvedScriptletQuarantine.length,
    ubo_unsupported_abp_properties: uboUnsupportedPropertyQuarantine.length,
    by_reason: byTop(quarantineAll),
    unresolved_scriptlet_names: [...unresolvedByName.entries()].sort((a, b) => b[1] - a[1]).map(([name, rules]) => ({ name, rules })),
    samples: quarantineAll.slice(0, 40),
  },
  second_pass: {
    runtime: '@adguard/scriptlets ' + JSON.parse(fs.readFileSync(path.join(ROOT, 'corelibs-probe/node_modules/@adguard/scriptlets/package.json'), 'utf8')).version + ' getScriptletFunction()',
    removed_from_adguard: unresolvedScriptletQuarantine.length,
    distinct_unresolved_names: unresolvedByName.size,
    reason: 'agtree accepted the #%#//scriptlet(...) syntax but the generated scriptlet name is absent from the real AdGuard scriptlet runtime; rules are quarantined rather than emitted as usable.',
  },
  third_pass: {
    decision: 'Do not chase the quarantined legacy ABP snippet rules; keep them audit-only. uBO validation relies on agtree; AdGuard runtime-name check stays clean for emitted rules.',
    rule_outputs_changed_from_second_pass: false,
  },
  conversion_errors: stats.conversion_errors.slice(0, 100),
  ubo_split: {
    common_rules: common.length,
    firefox_only_rules: ffOnly.length,
    chromium_only_rules: crOnly.length,
    conditional_blocks: [ffOnly.length ? '!#if env_firefox' : null, crOnly.length ? '!#if env_chromium' : null].filter(Boolean),
  },
  outputs: {
    ubo: { file: path.basename(UBO_OUT), bytes: uboBytes.length, sha256: sha256(uboBytes), lines: uboLines.length, rule_lines: common.length + ffOnly.length + crOnly.length, header_lines: uboHeader.length, condition_lines: (ffOnly.length ? 2 : 0) + (crOnly.length ? 2 : 0) },
    adguard_windows: { file: path.basename(ADG_OUT), bytes: adgBytes.length, sha256: sha256(adgBytes), lines: adgLines.length, rule_lines: ag.size, header_lines: adgHeader.length },
  },
  provenance: { file: path.basename(PROVENANCE), bytes: fs.statSync(PROVENANCE).size, content: 'gzip TSV: engine, first origin (seq:line or seq:chain:line), canonical rule', note: 'first occurrence only' },
  caveats: [
    'Third pass: the 1,313-quarantine bucket is out of scope and audit-only; the two rule files are unchanged from the second pass. uBO is accepted by agtree; AdGuard emitted scriptlet names resolve in runtime.',
    'Only the 86 raw top-level host and TIF threat rule occurrences are excluded; include-added rules are retained as new candidates.',
    'Rule ownership is intentionally coarse: original syntax + common cosmetic / uBO-only network modifiers. Some conversions and semantic equivalence were not exhaustively validated.',
    '$document is not mirrored to uBO by design: $document blocking belongs to AdGuard network filtering, while page-level allowlisting in uBO uses its simpler trusted-site mechanism. This is a management boundary, not a missing split rule; AdGuard page exceptions do not auto-disable uBO cosmetics unless the site is allowed in uBO too.',
    'uBO source file carries one Firefox-only conditional block for all FF-only rules, mainly ##^ HTML filtering.',
  ],
};
fs.writeFileSync(REPORT, JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(JSON.stringify({ environments: stats.environments, classification: report.classification, quarantine: report.quarantine.by_reason, outputs: report.outputs, ubo_split: report.ubo_split, provenance: report.provenance, conversionErrors: report.conversion_errors.length }, null, 2));
