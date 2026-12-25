#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as agtree from '../corelibs-probe/node_modules/@adguard/agtree/dist/index.js';
import { scriptlets } from '../corelibs-probe/node_modules/@adguard/scriptlets/dist/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const report = JSON.parse(fs.readFileSync(path.join(HERE, 'build_report.json'), 'utf8'));
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const uboBuf = fs.readFileSync(path.join(HERE, 'ubo.txt'));
const agBuf = fs.readFileSync(path.join(HERE, 'adguard-windows.txt'));
const ubo = uboBuf.toString('utf8').split('\n').slice(0, -1);
const ag = agBuf.toString('utf8').split('\n').slice(0, -1);

const uboProfiles = { common: [], firefoxOnly: [], chromiumOnly: [] };
let cond = null; // 'firefox' | 'chromium' | null
for (const line of ubo) {
  if (!line || line.startsWith('! ')) continue;
  if (line === '!') continue;
  if (line === '!#if env_firefox') { cond = 'firefox'; continue; }
  if (line === '!#if env_chromium') { cond = 'chromium'; continue; }
  if (line === '!#endif') { cond = null; continue; }
  if (cond === 'firefox') uboProfiles.firefoxOnly.push(line);
  else if (cond === 'chromium') uboProfiles.chromiumOnly.push(line);
  else uboProfiles.common.push(line);
}
const activeFF = [...uboProfiles.common, ...uboProfiles.firefoxOnly];
const activeCR = [...uboProfiles.common, ...uboProfiles.chromiumOnly];
const agRules = ag.filter((x) => x && !x.startsWith('!'));
const legacyAbpExtendedLines = [...new Set([...activeFF, ...activeCR])].filter((x) => /:-abp-(?:has|contains|properties)\(/i.test(x));
const legacyAbpExtendedWithoutQuestionSeparator = legacyAbpExtendedLines.filter((x) => !/#(?:@)?\?#/.test(x));

const opts = { ...agtree.defaultParserOptions, tolerant: true, isLocIncluded: false, includeRaws: false };
function parseCheck(lines, label) {
  let invalid = 0; const samples = [];
  for (const line of lines) {
    const ast = agtree.RuleParser.parse(line, opts);
    if (ast.category === 'Invalid' || ast.category === 'Empty' || ast.category === 'Comment') {
      invalid++;
      if (samples.length < 10) samples.push({ line: line.slice(0, 300), type: ast.type, error: String(ast.error?.message || '').slice(0, 200) });
    }
  }
  return { label, checked: lines.length, invalid, samples };
}
const checks = {
  ubo_hash: sha(uboBuf) === report.outputs.ubo.sha256,
  ag_hash: sha(agBuf) === report.outputs.adguard_windows.sha256,
  ubo_final_lf: uboBuf.at(-1) === 10,
  ag_final_lf: agBuf.at(-1) === 10,
  ubo_no_cr: !uboBuf.includes(13), ag_no_cr: !agBuf.includes(13),
  ubo_no_bom: uboBuf[0] !== 0xef, ag_no_bom: agBuf[0] !== 0xef,
  common_matches: uboProfiles.common.length === report.ubo_split.common_rules,
  ff_only_matches: uboProfiles.firefoxOnly.length === report.ubo_split.firefox_only_rules,
  cr_only_matches: uboProfiles.chromiumOnly.length === report.ubo_split.chromium_only_rules,
  ff_active_matches: activeFF.length === report.environments.uboFirefox.unique_canonical_rules,
  cr_active_matches: activeCR.length === report.environments.uboChromiumMv2.unique_canonical_rules,
  ubo_active_unique: activeFF.length === new Set(activeFF).size && activeCR.length === new Set(activeCR).size,
  ubo_partitions_unique: new Set([...uboProfiles.common, ...uboProfiles.firefoxOnly, ...uboProfiles.chromiumOnly]).size === uboProfiles.common.length + uboProfiles.firefoxOnly.length + uboProfiles.chromiumOnly.length,
  ag_count: agRules.length === report.outputs.adguard_windows.rule_lines,
  ag_unique: new Set(agRules).size === agRules.length,
  ag_no_ubo_scriptlet_plusjs: !agRules.some((x) => x.includes('+js(')),
  ubo_legacy_abp_extended_uses_question_separator: legacyAbpExtendedWithoutQuestionSeparator.length === 0,
  ubo_no_unsupported_abp_properties: !activeFF.some((x) => x.includes(':-abp-properties(')) && !activeCR.some((x) => x.includes(':-abp-properties(')),
};
const uboParse = parseCheck([...new Set([...activeFF, ...activeCR])], 'uBO union');
const agParse = parseCheck(agRules, 'AdGuard Windows');

const scriptletNames = new Map();
for (const l of agRules) for (const m of l.matchAll(/#%#\/\/scriptlet\(\s*['"]([^'"]+)/g)) scriptletNames.set(m[1], (scriptletNames.get(m[1]) || 0) + 1);
const unresolvedScriptletNames = [];
let unresolvedScriptletLines = 0;
for (const [name, count] of scriptletNames) {
  let ok = false;
  try { ok = Boolean(scriptlets.getScriptletFunction(name)); } catch {}
  if (!ok) { unresolvedScriptletNames.push({ name, count }); unresolvedScriptletLines += count; }
}
unresolvedScriptletNames.sort((a, b) => b.count - a.count);
const verification = {
  checked_at: new Date().toISOString(),
  checks,
  ubo: { common: uboProfiles.common.length, firefox_only: uboProfiles.firefoxOnly.length, chromium_only: uboProfiles.chromiumOnly.length, active_firefox: activeFF.length, active_chromium_mv2: activeCR.length, parser: uboParse },
  ubo_legacy_abp_extended: { lines: legacyAbpExtendedLines.length, lines_without_question_separator: legacyAbpExtendedWithoutQuestionSeparator.length, examples: legacyAbpExtendedWithoutQuestionSeparator.slice(0, 10) },
  ubo_unsupported_abp_properties: { lines: [...new Set([...activeFF, ...activeCR])].filter((x) => x.includes(':-abp-properties(')).length },
  adguard_windows: { rule_lines: agRules.length, parser: agParse, scriptlet_names: { distinct: scriptletNames.size, unresolved_names: unresolvedScriptletNames.length, unresolved_rule_lines: unresolvedScriptletLines, top: unresolvedScriptletNames.slice(0, 40) } },
  note: 'Parser check uses agtree; it is not a Firefox/Chrome runtime test of uBO. Unresolved AdGuard scriptlet names are reported as gaps, not fixed here.',
};
fs.writeFileSync(path.join(HERE, 'verification_report.json'), JSON.stringify(verification, null, 2) + '\n');
console.log(JSON.stringify({ checks, ubo: { active_firefox: activeFF.length, active_chromium_mv2: activeCR.length, invalid: uboParse.invalid, samples: uboParse.samples }, adguard: { rule_lines: agRules.length, invalid: agParse.invalid, samples: agParse.samples.slice(0, 5), unresolved_scriptlet_names: unresolvedScriptletNames.length, unresolved_rule_lines: unresolvedScriptletLines } }, null, 2));
if (!Object.values(checks).every(Boolean) || uboParse.invalid || agParse.invalid) process.exitCode = 1;
