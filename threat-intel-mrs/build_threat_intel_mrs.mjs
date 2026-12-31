#!/usr/bin/env node
// Merge the threat-intelligence-class DNS feeds from the source snapshot,
// normalize and deduplicate into pure domain and IP lists, then resolve the
// latest mihomo release dynamically and compile two MRS rule-sets.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { domainToASCII, fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.dirname(HERE);
const LOCAL_ARCHIVE = path.join(ROOT, '_snapshot');
const ARCHIVE = process.env.RULES_ARCHIVE || (fs.existsSync(LOCAL_ARCHIVE) ? LOCAL_ARCHIVE : path.join(path.dirname(ROOT), `${path.basename(ROOT)}_归档_20261225`));
const RAW = path.join(ARCHIVE, 'pre_adp_rebuild_20261225/work/fetch/raw');
const DOMAIN_TXT = path.join(HERE, 'threat-intel-domains.txt');
const IP_TXT = path.join(HERE, 'threat-intel-ips.txt');
const DOMAIN_MRS = path.join(HERE, 'threat-intel-domains.mrs');
const IP_MRS = path.join(HERE, 'threat-intel-ips.mrs');
const REPORT = path.join(HERE, 'build_report.json');
const VERSION_TXT = path.join(HERE, 'mihomo-version.txt');

const SOURCE_ROLES = JSON.parse(fs.readFileSync(path.join(ROOT, 'automation/source_roles.json'), 'utf8'));
const SELECTED = SOURCE_ROLES.threat_intel_source_seqs;
if (!Array.isArray(SELECTED) || !SELECTED.length || SELECTED.some((s) => !Number.isInteger(s))) {
  throw new Error('automation/source_roles.json: threat_intel_source_seqs must be a non-empty integer array');
}

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const fail = (message) => { throw new Error(message); };
const LABEL = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
const DOMAIN_RE = new RegExp(`^(?:${LABEL}\\.)+${LABEL}$`);

function rawPath(seq) {
  const prefix = `seq-${String(seq).padStart(3, '0')}`;
  const file = fs.readdirSync(RAW).find((name) => name.startsWith(prefix) && name.endsWith('.txt'));
  if (!file) fail(`Missing snapshot for seq ${seq}`);
  return path.join(RAW, file);
}

const domains = new Set();
const ips = new Set();
const domainOccurrences = [];
const ipOccurrences = [];
const sources = [];
const excluded = [];
let idnaConverted = 0;
let bracketedIpv6 = 0;

for (const seq of SELECTED) {
  const file = rawPath(seq);
  const raw = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
  const lines = raw.split(/\r?\n/);
  const src = {
    seq,
    file: path.basename(file),
    lines_in_file: lines.length,
    rule_lines: 0,
    simple_tilde_rules: 0,
    plain_domain_targets: 0,
    plain_ip_targets: 0,
    excluded_non_simple: 0,
    excluded_not_domain_or_ip: 0,
    unique_domains: 0,
    unique_ips: 0,
  };
  const seenDomains = new Set();
  const seenIps = new Set();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('!') || line.startsWith('#') || line.startsWith('[')) continue;
    src.rule_lines++;
    if (line.startsWith('@@')) {
      src.excluded_non_simple++;
      excluded.push({ seq, line: i + 1, text: line.slice(0, 180), reason: 'allow rule; scope is block rules' });
      continue;
    }
    const m = line.match(/^\|\|([^\s^$|/]+)\^$/);
    if (!m) {
      src.excluded_non_simple++;
      excluded.push({ seq, line: i + 1, text: line.slice(0, 180), reason: 'not a simple ||target^ block rule (wildcard/pattern/syntax)' });
      continue;
    }
    src.simple_tilde_rules++;
    let target = m[1];

    // Bracketed IPv6 literals appear as targets in the Phishing feed.
    if (target.startsWith('[') && target.endsWith(']') && net.isIP(target.slice(1, -1)) === 6) {
      bracketedIpv6++;
      target = target.slice(1, -1);
    }
    const ipVersion = net.isIP(target);
    if (ipVersion) {
      const canonical = target.toLowerCase();
      src.plain_ip_targets++;
      ips.add(canonical);
      seenIps.add(canonical);
      ipOccurrences.push({ seq, line: i + 1, ip: canonical, version: ipVersion });
      continue;
    }

    // DNS names are case-insensitive. UTS #46 maps the one Unicode matrix-letter
    // target to its ASCII form; IDNA also handles any normal Unicode domain.
    let ascii = target.toLowerCase();
    const mapped = domainToASCII(ascii);
    if (mapped !== ascii) idnaConverted++;
    ascii = mapped.replace(/\.$/, '');
    if (ascii.length > 253 || !DOMAIN_RE.test(ascii)) {
      src.excluded_not_domain_or_ip++;
      excluded.push({ seq, line: i + 1, text: target.slice(0, 180), normalized: ascii.slice(0, 180), reason: 'not a domain-like ASCII hostname after IDNA/lowercasing' });
      continue;
    }
    src.plain_domain_targets++;
    domains.add(ascii);
    seenDomains.add(ascii);
    domainOccurrences.push({ seq, line: i + 1, domain: ascii });
  }
  src.unique_domains = seenDomains.size;
  src.unique_ips = seenIps.size;
  sources.push(src);
}

const sortedDomains = [...domains].sort();
const sortedIps = [...ips].sort();
const domainText = sortedDomains.join('\n') + '\n';
const ipText = sortedIps.join('\n') + '\n';

// ---------------------------------------------------------------------------
// Resolve the most recently created non-draft GitHub release. Do not pin a
// tag or channel: stable/prerelease is recorded from the actual API response.
// ---------------------------------------------------------------------------
const RELEASES_API = 'https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=100';
const headers = {
  'User-Agent': 'dsh-threat-intel-mrs-builder',
  Accept: 'application/vnd.github+json',
  ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
};

async function fetchChecked(url, options = {}) {
  const res = await fetch(url, { ...options, headers: { ...headers, ...(options.headers || {}) } });
  if (!res.ok) fail(`GET ${url} failed: HTTP ${res.status}`);
  return res;
}

const releases = await (await fetchChecked(RELEASES_API)).json();
if (!Array.isArray(releases)) fail('mihomo releases API did not return an array');
const eligible = releases.filter((r) => r && r.draft !== true && typeof r.tag_name === 'string' && r.tag_name && Array.isArray(r.assets));
if (!eligible.length) fail('mihomo releases API returned no non-draft releases');
const timestamp = (r) => Date.parse(r.created_at || r.published_at || 0) || 0;
const arch = process.arch === 'x64' ? 'amd64' : process.arch;
let release, versionAsset, binaryVersion, zipAsset, zipName;
const skippedReleases = [];
for (const candidate of eligible.sort((a, b) => timestamp(b) - timestamp(a))) {
  const va = candidate.assets.find((a) => a.name === 'version.txt');
  if (!va) { skippedReleases.push({ tag: candidate.tag_name, reason: 'no version.txt' }); continue; }
  const candidateVersion = (await (await fetchChecked(va.browser_download_url)).text()).trim();
  if (!/^[0-9A-Za-z._-]{1,100}$/.test(candidateVersion)) {
    skippedReleases.push({ tag: candidate.tag_name, reason: `unexpected binary version: ${candidateVersion.slice(0, 80)}` });
    continue;
  }
  const candidateZipName = `mihomo-windows-${arch}-${candidateVersion}.zip`;
  const za = candidate.assets.find((a) => a.name === candidateZipName);
  if (!za) {
    skippedReleases.push({ tag: candidate.tag_name, reason: `no Windows ${arch} asset named ${candidateZipName}` });
    continue;
  }
  release = candidate;
  versionAsset = va;
  binaryVersion = candidateVersion;
  zipAsset = za;
  zipName = candidateZipName;
  break;
}
if (!release) fail(`No usable mihomo release with a Windows ${arch} asset: ${JSON.stringify(skippedReleases)}`);
const expectedDigest = zipAsset.digest?.startsWith('sha256:') ? zipAsset.digest.slice(7) : null;

const cacheDir = path.join(os.tmpdir(), `dsh-${binaryVersion}-${arch}`);
fs.mkdirSync(cacheDir, { recursive: true });
const zipPath = path.join(cacheDir, zipName);
let needDownload = !fs.existsSync(zipPath);
if (!needDownload) {
  const existingHash = sha256(fs.readFileSync(zipPath));
  if (expectedDigest && existingHash !== expectedDigest) needDownload = true;
}
if (needDownload) {
  const bytes = Buffer.from(await (await fetchChecked(zipAsset.browser_download_url, { headers: { Accept: 'application/octet-stream' } })).arrayBuffer());
  fs.writeFileSync(zipPath, bytes);
}
const zipHash = sha256(fs.readFileSync(zipPath));
if (expectedDigest && zipHash !== expectedDigest) fail(`mihomo zip SHA-256 mismatch: ${zipHash} vs ${expectedDigest}`);

const TAR = process.platform === 'win32' ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe') : 'tar';
const extract = spawnSync(TAR, ['-xf', zipPath, '-C', cacheDir], { encoding: 'utf8' });
if (extract.status !== 0) fail(`Could not extract mihomo: ${extract.stderr || extract.stdout}`);
const exePath = path.join(cacheDir, `mihomo-windows-${arch}.exe`);
if (!fs.existsSync(exePath)) fail(`mihomo executable not found: ${exePath}`);
const exeHash = sha256(fs.readFileSync(exePath));
const versionRun = spawnSync(exePath, ['-v'], { encoding: 'utf8' });
const versionOutput = `${versionRun.stdout || ''}${versionRun.stderr || ''}`.trim();
if (versionRun.status !== 0 || !versionOutput.includes(binaryVersion)) fail(`mihomo version check failed: ${versionOutput}`);

// ---------------------------------------------------------------------------
// Stage plain text lists, compile, and load-test both MRS files.
// ---------------------------------------------------------------------------
const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-threat-intel-mrs-stage-'));
const stagedDomain = path.join(stage, 'domains.txt');
const stagedIp = path.join(stage, 'ips.txt');
const stagedIpCidr = path.join(stage, 'ips-as-cidr.txt');
const stagedDomainMrs = path.join(stage, 'domains.mrs');
const stagedIpMrs = path.join(stage, 'ips.mrs');
fs.writeFileSync(stagedDomain, domainText, 'utf8');
fs.writeFileSync(stagedIp, ipText, 'utf8');
// The mihomo ipcidr converter rejects bare IPs; a single host is exactly /32 or /128.
fs.writeFileSync(stagedIpCidr, sortedIps.map((ip) => `${ip}/${net.isIP(ip) === 4 ? 32 : 128}`).join('\n') + '\n', 'utf8');

const runConverter = (behavior, input, output) => {
  const r = spawnSync(exePath, ['convert-ruleset', behavior, 'text', input, output], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  return { behavior, exit_code: r.status, stdout: (r.stdout || '').trim().slice(-4000), stderr: (r.stderr || '').trim().slice(-4000) };
};
const domainConversion = runConverter('domain', stagedDomain, stagedDomainMrs);
if (domainConversion.exit_code !== 0) fail(`domain MRS conversion failed: ${domainConversion.stderr}`);
const ipConversion = runConverter('ipcidr', stagedIpCidr, stagedIpMrs);
if (ipConversion.exit_code !== 0) fail(`ipcidr MRS conversion failed: ${ipConversion.stderr}`);

function inspectMrs(file, expectedBehavior) {
  const bytes = fs.readFileSync(file);
  const unpacked = zlib.zstdDecompressSync(bytes);
  const magic = unpacked.subarray(0, 4).toString('latin1');
  const behavior = unpacked[4];
  const count = Number(unpacked.readBigUInt64BE(5));
  return {
    bytes: bytes.length,
    sha256: sha256(bytes),
    zstd_magic: bytes.subarray(0, 4).toString('hex') === '28b52ffd',
    mrs_magic: magic === 'MRS\u0001',
    behavior_byte: behavior,
    expected_behavior_byte: expectedBehavior,
    unpacked_bytes: unpacked.length,
    entry_count: count,
  };
}
const packedDomain = inspectMrs(stagedDomainMrs, 0);
const packedIp = inspectMrs(stagedIpMrs, 1);
if (!packedDomain.zstd_magic || !packedDomain.mrs_magic || packedDomain.behavior_byte !== 0 || packedDomain.entry_count !== sortedDomains.length) fail('domain MRS header/count check failed');
if (!packedIp.zstd_magic || !packedIp.mrs_magic || packedIp.behavior_byte !== 1 || packedIp.entry_count !== sortedIps.length) fail('ipcidr MRS header/count check failed');

const q = (s) => s.replace(/'/g, "''");
const testConfig = [
  'mode: rule',
  'log-level: info',
  'rule-providers:',
  '  threat-intel-domains:',
  '    type: file',
  '    behavior: domain',
  '    format: mrs',
  `    path: '${q(stagedDomainMrs)}'`,
  '  threat-intel-ips:',
  '    type: file',
  '    behavior: ipcidr',
  '    format: mrs',
  `    path: '${q(stagedIpMrs)}'`,
  'rules:',
  '  - RULE-SET,threat-intel-domains,REJECT',
  '  - RULE-SET,threat-intel-ips,REJECT',
  '  - MATCH,DIRECT',
  '',
].join('\n');
const testConfigPath = path.join(stage, 'config.yaml');
fs.writeFileSync(testConfigPath, testConfig, 'utf8');
const configTest = spawnSync(exePath, ['-t', '-d', stage, '-f', testConfigPath], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const configTestOutput = `${configTest.stdout || ''}${configTest.stderr || ''}`;
if (configTest.status !== 0 || !configTestOutput.includes('test is successful')) fail(`mihomo could not load the compiled MRS files:\n${configTestOutput}`);

// Publish only after compilation, binary inspection, and mihomo load test pass.
fs.copyFileSync(stagedDomain, DOMAIN_TXT);
fs.copyFileSync(stagedIp, IP_TXT);
fs.copyFileSync(stagedDomainMrs, DOMAIN_MRS);
fs.copyFileSync(stagedIpMrs, IP_MRS);
fs.writeFileSync(VERSION_TXT, `${binaryVersion}\n`, 'utf8');

const excludedNonSimple = excluded.filter((e) => e.reason.startsWith('not a simple') || e.reason.startsWith('allow rule'));
const excludedBadTarget = excluded.filter((e) => !e.reason.startsWith('not a simple') && !e.reason.startsWith('allow rule'));
const report = {
  built_at: new Date().toISOString(),
  scope: 'TIF-class malicious/threat-intelligence DNS feeds selected by source_roles.json from the current source snapshot',
  source_seqs: SELECTED,
  sources,
  normalization: {
    domains_lowercased_and_idna_ascii: true,
    unicode_targets_converted_to_ascii: idnaConverted,
    bracketed_ipv6_targets_unwrapped: bracketedIpv6,
    hostname_grammar: 'ASCII domain-like labels: a-z 0-9 _ -, labels may not start/end hyphen, at most 253 chars; underscores retained because present in malicious feeds and accepted by mihomo domain MRS',
  },
  excluded: {
    count: excluded.length,
    non_simple_or_allow: excludedNonSimple.length,
    not_domain_or_ip: excludedBadTarget.length,
    non_simple_examples: excludedNonSimple.slice(0, 20),
    not_domain_or_ip_examples: excludedBadTarget,
  },
  merge: {
    domain_occurrences: domainOccurrences.length,
    unique_domains: sortedDomains.length,
    duplicate_domain_occurrences_removed: domainOccurrences.length - sortedDomains.length,
    ip_occurrences: ipOccurrences.length,
    unique_ips: sortedIps.length,
    duplicate_ip_occurrences_removed: ipOccurrences.length - sortedIps.length,
    ipv4: sortedIps.filter((ip) => net.isIP(ip) === 4).length,
    ipv6: sortedIps.filter((ip) => net.isIP(ip) === 6).length,
  },
  mihomo_release: {
    channel: release.prerelease ? 'prerelease' : 'stable',
    selected_by: 'most recent created_at among non-draft GitHub releases',
    release_tag: release.tag_name,
    release_id: release.id,
    release_created_at: release.created_at,
    release_updated_at: release.updated_at,
    release_published_at: release.published_at,
    version_txt: binaryVersion,
    skipped_newer_unusable_releases: skippedReleases,
    asset: zipName,
    asset_updated_at: zipAsset.updated_at,
    asset_size: zipAsset.size,
    asset_sha256: zipHash,
    executable_sha256: exeHash,
    version_output: versionOutput,
    resolved_from: RELEASES_API,
  },
  outputs: {
    domains_txt: { file: path.basename(DOMAIN_TXT), bytes: Buffer.byteLength(domainText), sha256: sha256(Buffer.from(domainText)), lines: sortedDomains.length },
    ips_txt: { file: path.basename(IP_TXT), bytes: Buffer.byteLength(ipText), sha256: sha256(Buffer.from(ipText)), lines: sortedIps.length },
    domains_mrs: { file: path.basename(DOMAIN_MRS), ...packedDomain },
    ips_mrs: { file: path.basename(IP_MRS), ...packedIp },
  },
  mihomo_commands: {
    domain: ['mihomo.exe', 'convert-ruleset', 'domain', 'text', '<domains.txt>', '<domains.mrs>'],
    ipcidr: ['mihomo.exe', 'convert-ruleset', 'ipcidr', 'text', '<staged plain IPs with /32 or /128>', '<ips.mrs>'],
    ipcidr_note: 'mihomo convert-ruleset ipcidr text rejects bare IPs, so the delivered pure-IP text was staged as single-host CIDRs solely for compilation.',
  },
  converter_results: { domain: domainConversion, ipcidr: ipConversion },
  mihomo_load_test: { exit_code: configTest.status, successful: true, output: configTestOutput.split(/\r?\n/).filter(Boolean).slice(-8) },
};
fs.writeFileSync(REPORT, JSON.stringify(report, null, 2) + '\n', 'utf8');
fs.rmSync(stage, { recursive: true, force: true });
console.log(JSON.stringify({
  sources: sources.map((s) => ({ seq: s.seq, rules: s.rule_lines, domains: s.unique_domains, ips: s.unique_ips, excluded: s.excluded_non_simple + s.excluded_not_domain_or_ip })),
  ...report.merge,
  excluded: report.excluded.count,
  excluded_bad: report.excluded.not_domain_or_ip_examples,
  mihomo_release: { tag: report.mihomo_release.release_tag, channel: report.mihomo_release.channel, binary_version: report.mihomo_release.version_txt },
  domain_mrs: report.outputs.domains_mrs,
  ip_mrs: report.outputs.ips_mrs,
  load_test: report.mihomo_load_test.exit_code,
}, null, 2));
