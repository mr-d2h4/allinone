#!/usr/bin/env node
// Rebuild the hosts-derived AdGuard network-filtering rule list.
//
// Scope: the 86 archived raw snapshots. A host rule is either
//   (a) an /etc/hosts mapping line: IP whitespace hostname(s), or
//   (b) a line containing one ASCII DNS hostname and an optional "# ..." comment.
//
// Normalization before compilation is deliberately limited to hostname case and
// removal of the trailing category comment. The official AdGuard Hostlist
// Compiler 3.0.0 still performs the actual hosts -> AdGuard rule conversion.
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const ARCHIVE = process.env.RULES_ARCHIVE || path.join(path.dirname(ROOT), `${path.basename(ROOT)}_归档_20261225`);
const RAW = path.join(ARCHIVE, 'pre_adp_rebuild_20261225/work/fetch/raw');
const TOOLING = path.join(ARCHIVE, 'work/adguard_tooling/node_modules/@adguard/hostlist-compiler');
const TOOL = path.join(TOOLING, 'src/cli.js');
const NORMALIZED = path.join(HERE, 'normalized');
const STAGED_OUTPUT = path.join(HERE, 'host-rules.compiled.txt');
const FINAL_OUTPUT = path.join(ROOT, 'host-rules.adp.txt');
const BUILD_REPORT = path.join(HERE, 'build_report.json');
const HOST_ALLOWLIST_FILE = path.join(ROOT, 'automation', 'host-allowlist.active.txt');
const HOST_BLOCKLIST_FILE = path.join(ROOT, 'automation', 'host-blocklist.active.txt');

const LABEL = '[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?';
const HOSTNAME = new RegExp(`^${LABEL}(?:\\.${LABEL})+$`);
const BARE_HOST_RULE = /^([A-Za-z0-9.-]+)(?:\s+#.*)?$/;
const toolRequire = createRequire(import.meta.url);
const tldts = toolRequire(path.join(TOOLING, 'node_modules', 'tldts'));
function preFilterReason(hostname) {
  if (net.isIP(hostname)) return 'ip-literal';
  const parsed = tldts.parse(hostname);
  if (parsed.hostname === parsed.publicSuffix) return 'public-suffix-root-rejected-by-HLC-Validate';
  return null;
}
const hlcPreFilteredCandidates = [];

if (!fs.existsSync(TOOL)) throw new Error(`Missing AdGuard hostlist compiler: ${TOOL}`);
const readDomainList = (file, label) => {
  if (!fs.existsSync(file)) throw new Error(`Missing ${label}: ${file}`);
  const domains = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/).filter((line) => line && !line.startsWith('#'));
  const normalized = domains.map((d) => d.trim().toLowerCase());
  const invalid = normalized.filter((d) => !HOSTNAME.test(d));
  if (invalid.length) throw new Error(`${label} has invalid hostnames: ${invalid.slice(0, 10).join(', ')}`);
  return [...new Set(normalized)].sort();
};
const hostAllowDomains = readDomainList(HOST_ALLOWLIST_FILE, 'host allowlist (produced by split-rules/build_split.mjs)');
const projectedHostBlocks = readDomainList(HOST_BLOCKLIST_FILE, 'projected host blocklist (produced by split-rules/build_split.mjs)');
if (!hostAllowDomains.length || !projectedHostBlocks.length) throw new Error('Host allow or block projection unexpectedly empty');
if (path.dirname(path.resolve(NORMALIZED)) !== path.resolve(HERE)) throw new Error('Unexpected normalized directory');
fs.rmSync(NORMALIZED, { recursive: true, force: true });
fs.rmSync(STAGED_OUTPUT, { force: true });
fs.mkdirSync(NORMALIZED, { recursive: true });

const files = fs.readdirSync(RAW)
  .filter((name) => /^seq-\d+(?:\.handover-derived)?\.txt$/.test(name))
  .sort((a, b) => Number(a.slice(4, 7)) - Number(b.slice(4, 7)));
if (files.length !== 86) throw new Error(`Expected 86 raw snapshots, got ${files.length}`);

const sources = [];
const allSources = [];
const records = [];
const inputs = [];
const lowercasedDistinct = new Set();
let lowercasedOccurrences = 0;
let bareCategoryComments = 0;

for (const file of files) {
  const seq = Number(file.slice(4, 7));
  const lines = fs.readFileSync(path.join(RAW, file), 'utf8').replace(/^\uFEFF/, '').split(/\r?\n/);
  const normalized = [];
  const src = {
    seq,
    raw_file: file,
    hosts_mapping_lines: 0,
    hosts_hostname_occurrences: 0,
    bare_hostname_lines: 0,
    normalized_lines: 0,
  };

  for (let i = 0; i < lines.length; i++) {
    // Only spaces/tabs may surround a rule. Do not alter case of comments by accident.
    const s = lines[i].replace(/^[ \t]+|[ \t]+$/g, '');
    if (!s || s.startsWith('#') || s.startsWith('!') || s.startsWith('[')) continue;

    // Keep the original IP field (including IPv6) for the compiler to validate.
    // Hostnames are case-insensitive; lowercase them so the generated network
    // rules also match the lowercase hostname produced by URL parsers.
    const beforeComment = s.split('#')[0].replace(/[ \t]+$/g, '');
    const fields = beforeComment.split(/\s+/).filter(Boolean);
    if (net.isIP(fields[0])) {
      if (fields.length < 2) continue;
      const originalHostnames = fields.slice(1);
      const hostnames = originalHostnames.map((h) => h.toLowerCase());
      for (let j = 0; j < hostnames.length; j++) {
        if (originalHostnames[j] !== hostnames[j]) {
          lowercasedOccurrences++;
          lowercasedDistinct.add(hostnames[j]);
        }
      }
      const compilableHostnames = [];
      for (let j = 0; j < hostnames.length; j++) {
        records.push({ seq, line: i + 1, kind: 'hosts', hostname: hostnames[j] });
        const reason = preFilterReason(hostnames[j]);
        if (reason) {
          hlcPreFilteredCandidates.push({ seq, line: i + 1, kind: 'hosts', hostname: hostnames[j], reason });
          continue;
        }
        compilableHostnames.push(hostnames[j]);
      }
      if (compilableHostnames.length) normalized.push([fields[0], ...compilableHostnames].join(' '));
      src.hosts_mapping_lines++;
      src.hosts_hostname_occurrences += hostnames.length;
      continue;
    }

    // A bare single-hostname source line. Its optional trailing "# explanation"
    // is not part of the hostname. Wildcards, URL/path patterns and cosmetic
    // rules intentionally do not match this grammar.
    const m = s.match(BARE_HOST_RULE);
    if (!m || !HOSTNAME.test(m[1])) continue;
    const hostname = m[1].toLowerCase();
    if (m[1] !== hostname) {
      lowercasedOccurrences++;
      lowercasedDistinct.add(hostname);
    }
    if (s.slice(m[1].length).trimStart().startsWith('#')) bareCategoryComments++;
    records.push({ seq, line: i + 1, kind: 'bare', hostname });
    const reason = preFilterReason(hostname);
    if (reason) hlcPreFilteredCandidates.push({ seq, line: i + 1, kind: 'bare', hostname, reason });
    else normalized.push(hostname);
    src.bare_hostname_lines++;
  }

  if (normalized.length) {
    const normalizedPath = path.join(NORMALIZED, `seq-${String(seq).padStart(3, '0')}.hosts.txt`);
    fs.writeFileSync(normalizedPath, normalized.join('\n') + '\n', 'utf8');
    inputs.push(normalizedPath);
    src.normalized_lines = normalized.length;
    src.normalized_file = path.relative(ROOT, normalizedPath);
    sources.push(src);
  }
  allSources.push(src);
}

const rawUniqueHostnames = new Set(records.map((r) => r.hostname));
const promotedHostBlocks = projectedHostBlocks.filter((hostname) => !rawUniqueHostnames.has(hostname));
for (const hostname of promotedHostBlocks) records.push({ seq: null, line: null, kind: 'network-domain', hostname, source: 'split-rules pure ||domain^ projection' });
if (promotedHostBlocks.length) {
  const promotedPath = path.join(NORMALIZED, 'from-split-network.host.txt');
  fs.writeFileSync(promotedPath, promotedHostBlocks.join('\n') + '\n', 'utf8');
  inputs.push(promotedPath);
}

const hostsLines = sources.reduce((a, s) => a + s.hosts_mapping_lines, 0);
const bareLines = sources.reduce((a, s) => a + s.bare_hostname_lines, 0);
const occurrences = records.filter((r) => r.kind !== 'network-domain').length;
if (!hostsLines || !bareLines || occurrences < hostsLines + bareLines) {
  throw new Error(`Unexpected input inventory: hosts=${hostsLines}, bare=${bareLines}, occurrences=${occurrences}`);
}

const args = [TOOL];
for (const input of inputs) args.push('--input', input);
args.push('--output', STAGED_OUTPUT);
const run = spawnSync(process.execPath, args, {
  cwd: HERE,
  encoding: 'utf8',
  maxBuffer: 64 * 1024 * 1024,
});
fs.writeFileSync(path.join(HERE, 'hostlist-compiler.stdout.log'), run.stdout || '', 'utf8');
fs.writeFileSync(path.join(HERE, 'hostlist-compiler.stderr.log'), run.stderr || '', 'utf8');
if (run.status !== 0) {
  process.stderr.write(run.stdout || '');
  process.stderr.write(run.stderr || '');
  throw new Error(`hostlist-compiler exited ${run.status}`);
}

const outputText = fs.readFileSync(STAGED_OUTPUT, 'utf8');
const outputLines = outputText.split(/\r?\n/);
const header = [];
const compiledRules = [];
let inHeader = true;
for (const line of outputLines) {
  if (!line) continue;
  if (inHeader && line.startsWith('!')) header.push(line);
  else {
    inHeader = false;
    compiledRules.push(line);
  }
}
const COMPILED_RULE = /^\|\|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\^$/;
const invalidCompiledRules = compiledRules.filter((line) => !COMPILED_RULE.test(line));
if (invalidCompiledRules.length) throw new Error(`Compiler emitted unexpected syntax: ${invalidCompiledRules.slice(0, 5).join(', ')}`);

const allowSet = new Set(hostAllowDomains);
const suffixesWithSelf = (hostname) => {
  const labels = hostname.split('.');
  const result = [];
  for (let i = 0; i < labels.length - 1; i++) result.push(labels.slice(i).join('.'));
  return result;
};
const isAllowedHostname = (hostname) => suffixesWithSelf(hostname).some((s) => allowSet.has(s));
const allowedBy = (hostname) => suffixesWithSelf(hostname).filter((s) => allowSet.has(s));

// Apply the DNS-scope host allowlist to the compiled complete host blacklist.
// Never widen an allow beyond its own subtree: when an allow domain sits below
// a blocked parent, keep the parent as a block rule but add an inline
// $denyallow=... cutoff. Only rules wholly inside an allowed subtree are removed.
// No standalone @@||...^ host allow rule is emitted.
const droppedAllowedBlockRules = [];
const denyallowBlockRules = [];
const rules = [];
for (const rule of compiledRules) {
  const domain = rule.slice(2, -1);
  const coveredBy = allowedBy(domain);
  if (coveredBy.length) {
    droppedAllowedBlockRules.push({ rule, domain, covered_by: coveredBy });
    continue;
  }
  const denied = hostAllowDomains.filter((a) => a.endsWith(`.${domain}`));
  if (denied.length) {
    const modified = `||${domain}^$denyallow=${denied.join('|')}`;
    denyallowBlockRules.push({ rule: modified, base_rule: rule, domain, denyallow: denied });
    rules.push(modified);
  } else {
    rules.push(rule);
  }
}
const RULE = /^\|\|([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\^(?:\$denyallow=([a-z0-9.-]+(?:\|[a-z0-9.-]+)*))?$/;
const invalidRules = rules.filter((line) => !RULE.test(line));
const ruleDomains = rules.map((line) => line.slice(2, line.indexOf('^')));
const outputSet = new Set(ruleDomains);
const compiledOutputSet = new Set(compiledRules.map((line) => line.slice(2, -1)));
const finalOutputText = [...header, ...rules].join('\n') + '\n';
const candidateSet = new Set(records.map((r) => r.hostname));
const countByHostname = new Map();
for (const r of records) countByHostname.set(r.hostname, (countByHostname.get(r.hostname) || 0) + 1);

const allowedCandidates = [...candidateSet].filter((h) => isAllowedHostname(h));
const nominallyBlockedCandidates = [...candidateSet].filter((h) => !isAllowedHostname(h));
const compiledBlocks = (h) => suffixesWithSelf(h).some((s) => compiledOutputSet.has(s));
const validationNotBlocked = nominallyBlockedCandidates.filter((h) => !compiledBlocks(h));
const expectedBlockedCandidates = nominallyBlockedCandidates.filter((h) => compiledBlocks(h));
const denyallowByDomain = new Map(denyallowBlockRules.map((x) => [x.domain, x.denyallow]));
const finalBlocks = (h) => {
  if (isAllowedHostname(h)) return false;
  for (const s of suffixesWithSelf(h)) {
    if (!outputSet.has(s)) continue;
    const denied = denyallowByDomain.get(s);
    if (denied && denied.some((a) => h === a || h.endsWith(`.${a}`))) continue;
    return true;
  }
  return false;
};
const notCoveredByOutput = expectedBlockedCandidates.filter((h) => !finalBlocks(h));
const allowedStillBlocked = allowedCandidates.filter((h) => finalBlocks(h));
const unexpectedOutput = [...outputSet].filter((h) => !candidateSet.has(h));
const upperRules = rules.filter((line) => /[A-Z]/.test(line));
const lostUnderNonOutputCandidateAncestor = [];

const compilerMessages = (run.stdout || '').split(/\r?\n/);
const build = {
  generated_at: new Date().toISOString(),
  tool: '@adguard/hostlist-compiler',
  version: JSON.parse(fs.readFileSync(path.join(TOOLING, 'package.json'), 'utf8')).version,
  output: path.basename(FINAL_OUTPUT),
  raw_snapshots_scanned: files.length,
  raw_sources_with_host_rules: sources.length,
  inputs_passed_to_compiler: inputs.length,
  input_scope: 'hosts mapping lines and single bare hostname lines only; hostnames lowercased before compilation',
  normalization: {
    hostname_occurrences_lowercased: lowercasedOccurrences,
    distinct_hostnames_lowercased: lowercasedDistinct.size,
    lowercased_hostname_examples: [...lowercasedDistinct].slice(0, 10),
    bare_hostname_category_comments_removed: bareCategoryComments,
    note: 'Lowercasing is required for generated host-level network rules to match lowercase URL hostnames. The bare-hostname category comments are not part of the hostname.',
  },
  sources,
  all_sources: allSources,
  totals: {
    hosts_mapping_lines: hostsLines,
    hosts_hostname_occurrences: records.filter((r) => r.kind === 'hosts').length,
    bare_hostname_lines: bareLines,
    host_rule_line_occurrences: hostsLines + bareLines,
    hostname_occurrences: occurrences,
    raw_host_rule_unique_hostnames: rawUniqueHostnames.size,
    projected_network_block_domains: projectedHostBlocks.length,
    projected_new_not_in_raw_host_rules: promotedHostBlocks.length,
    unique_hostnames: candidateSet.size,
    normalized_input_lines: sources.reduce((a, s) => a + s.normalized_lines, 0) + promotedHostBlocks.length,
    candidates_prefiltered_before_HLC_Validate: hlcPreFilteredCandidates.length,
  },
  hlc_prefilter: {
    reason: 'HLC Validate rejects hostnames equal to a public suffix (and IP literals). Feeding such a parent to HLC lets Compress fold valid children under it before Validate removes the parent, so the rejected roots are withheld before compilation; their children remain independently compilable.',
    candidates: hlcPreFilteredCandidates,
  },
  compiler_summary: compilerMessages.filter((line) => /Original length|compressed|Removed|Deduplication|Final length|Final newline|Lines trimmed|Warning|Error|error/i.test(line)),
  output: {
    header_lines: header.length,
    compiler_compiled_rule_lines: compiledRules.length,
    rule_lines: rules.length,
    distinct_rules: outputSet.size,
    duplicates_in_output: rules.length - outputSet.size,
    denyallow_modified_rules: denyallowBlockRules.length,
    allowlisted_block_rules_removed: droppedAllowedBlockRules.length,
    standalone_allow_rules: rules.filter((line) => line.startsWith('@@')).length,
    uppercase_rules_after_projection: rules.filter((line) => line.startsWith('||') && /[A-Z]/.test(line.slice(2, line.indexOf('^')))).length,
    uppercase_rules: upperRules.length,
    invalid_rule_lines: invalidRules.length,
    invalid_rule_examples: invalidRules.slice(0, 20),
    bytes: Buffer.byteLength(finalOutputText),
    sha256: crypto.createHash('sha256').update(finalOutputText).digest('hex'),
    ordering: 'rule order as emitted by the compiler; not claimed to be host-order provenance',
  },
  host_allowlist_application: {
    allowlist_domains: hostAllowDomains.length,
    candidate_hostnames_allowed_by_policy: allowedCandidates.length,
    candidate_hostnames_expected_blocked: expectedBlockedCandidates.length,
    candidate_hostnames_blocked_by_final_output: expectedBlockedCandidates.length - notCoveredByOutput.length,
    candidate_hostnames_not_blocked_by_final_output: notCoveredByOutput,
    candidates_not_blocked_by_original_compiler_validation: validationNotBlocked,
    allowed_candidate_hostnames_still_blocked: allowedStillBlocked,
    block_rules_removed_because_inside_allowed_subtree: droppedAllowedBlockRules,
    block_rules_kept_with_inline_denyallow: denyallowBlockRules,
    rule_comment: 'Parent blocks that would cover an allowed subdomain are kept as block rules with $denyallow=<allowed domains>. This preserves blocking outside the allowed subtree without emitting a standalone @@ host allow rule. Rules wholly inside an allowed subtree are removed.',
  },
  reconciliation: {
    unique_hostnames: candidateSet.size,
    unique_hostnames_allowed_by_host_allowlist: allowedCandidates.length,
    unique_hostnames_expected_blocked: expectedBlockedCandidates.length,
    unique_hostnames_not_covered_by_output: notCoveredByOutput.length,
    names_not_covered_by_output: notCoveredByOutput,
    names_not_covered_by_output_details: notCoveredByOutput.map((hostname) => ({
      hostname,
      occurrences: countByHostname.get(hostname),
      sources: records.filter((r) => r.hostname === hostname).map((r) => ({ seq: r.seq, line: r.line, kind: r.kind, source: r.source })),
    })),
    candidates_not_blocked_by_original_compiler_validation: validationNotBlocked,
    lost_under_non_output_candidate_ancestor: lostUnderNonOutputCandidateAncestor,
    unexpected_output_rules: unexpectedOutput,
    note: 'A hosts mapping is exact-host only, whereas ||domain^ also covers subdomains. The official Compress step therefore folds descendant entries under a retained ancestor.',
  },
};

if (invalidRules.length || upperRules.length || unexpectedOutput.length || notCoveredByOutput.length || allowedStillBlocked.length) {
  fs.writeFileSync(BUILD_REPORT, JSON.stringify(build, null, 2) + '\n', 'utf8');
  throw new Error('Output failed structural checks; see host-rules-check/build_report.json');
}

// Publish only after the compiler exited successfully and the structural checks passed.
fs.writeFileSync(FINAL_OUTPUT, finalOutputText, 'utf8');
fs.rmSync(STAGED_OUTPUT, { force: true });
fs.writeFileSync(BUILD_REPORT, JSON.stringify(build, null, 2) + '\n', 'utf8');
console.log(JSON.stringify(build.totals, null, 2));
console.log(JSON.stringify(build.output, null, 2));
console.log(JSON.stringify({ ...build.reconciliation, examples_covered_by_ancestor: undefined }, null, 2));
console.log(build.compiler_summary.join('\n'));
