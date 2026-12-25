// Quick compatibility check: AdGuard CoreLibs vs HOSTS-format rules, and mixing with AdGuard rules.
// Versions: @adguard/tsurlfilter 7.0.1, @adguard/agtree 5.0.1 (resolved by npm install).
// Run: node confirm.mjs   (reads ./samples fetched from URLs in ../SOURCES.md)
import { readFileSync, writeFileSync } from 'node:fs';
import * as agtree from '@adguard/agtree';
import {
  Engine,
  DnsEngine,
  RuleStorage,
  StringRuleList,
  RuleFactory,
  HostRule,
  Request,
  RequestType,
} from '@adguard/tsurlfilter';

const pkg = (p) => JSON.parse(readFileSync(new URL(`./node_modules/${p}/package.json`, import.meta.url), 'utf8')).version;
const result = { versions: { tsurlfilter: pkg('@adguard/tsurlfilter'), agtree: pkg('@adguard/agtree') } };

// ---------------------------------------------------------------------------
// 1. agtree direct parsing: hosts syntax is recognised only with parseHostRules
// ---------------------------------------------------------------------------
const forms = [
  ['ipv4 + hostname', '0.0.0.0 hosts-zero.test'],
  ['ipv4 explicit subdomain', '0.0.0.0 sub.explicit.test'],
  ['loopback', '127.0.0.1 hosts-loopback.test'],
  ['ipv6 loopback', '::1 hosts-ipv6.test'],
  ['ipv6 unspecified', ':: hosts-v6-any.test'],
  ['arbitrary IP (not a sinkhole)', '1.2.3.4 hosts-custom-ip.test'],
  ['multiple hostnames / aliases', '0.0.0.0 multi-one.test multi-two.test alias-three.test'],
  ['tab separated + inline # comment', '0.0.0.0\ttab-separated.test # inline comment'],
  ['just-domain, registrable/apex', 'bare-apex.test'],
  ['just-domain + inline # comment', 'notrack.test # category'],
  ['just-domain, subdomain', 'www.bare-apex.test'],
  ['uppercase hostname', '0.0.0.0 UPPER.test'],
  ['wildcard is NOT hosts syntax', '0.0.0.0 *.wild.test'],
  ['# comment', '# comment'],
  ['! comment', '! comment'],
];
result.agtree = { defaultParserOptions: { parseHostRules: agtree.defaultParserOptions.parseHostRules }, forms: {} };
for (const [label, line] of forms) {
  const row = {};
  for (const [mode, opts] of [['default', {}], ['parseHostRules:true', { parseHostRules: true }]]) {
    try {
      const node = agtree.RuleParser.parse(line, opts);
      row[mode] = node.type === 'HostRule'
        ? { type: node.type, ip: node.ip?.value, hostnames: (node.hostnames?.children ?? []).map((c) => c.value) }
        : { type: node.type ?? node.category };
    } catch (e) {
      row[mode] = { error: String(e?.message ?? e).slice(0, 120) };
    }
  }
  const r = RuleFactory.createRule(line, 0, 0);
  row.tsurlfilterRuleFactory = r === null ? null : r instanceof HostRule
    ? { class: 'HostRule', ip: r.getIp(), hostnames: r.getHostnames() }
    : r.constructor.name;
  result.agtree.forms[label] = { line, ...row };
}

// ---------------------------------------------------------------------------
// 2. Synthetic mix: same list fed to the web Engine and to the DNS Engine
// ---------------------------------------------------------------------------
const baseLines = [
  '! synthetic mix: AdGuard/ABP network rules + hosts rules in ONE list',
  '||adblock-only.test^',
  '||adblock-parent.test^',
  '||block-over-host.test^',
  '@@||allow-over-host.test^',
  '0.0.0.0 hosts-zero.test',
  '0.0.0.0 hosts-parent.test',
  '0.0.0.0 sub.explicit.test',
  '127.0.0.1 hosts-loopback.test',
  '::1 hosts-ipv6.test',
  ':: hosts-v6-any.test',
  '1.2.3.4 hosts-custom-ip.test',
  '0.0.0.0 multi-one.test multi-two.test alias-three.test',
  '0.0.0.0 inline-comment.test # inline comment',
  '0.0.0.0\ttab-separated.test # inline comment',
  'notrack.test # category',
  'bare-apex.test',
  'www.bare-apex.test',
  '0.0.0.0 block-over-host.test',
  '0.0.0.0 allow-over-host.test',
  '0.0.0.0 sub.allow-over-host.test',
  '0.0.0.0 UPPER.test',
];
const listA = baseLines.join('\n');
const listB = [...baseLines].reverse().join('\n'); // reversed order: check priority does not depend on order

function summaryDns(dns, name) {
  const hostnames = [
    'adblock-only.test', 'sub.adblock-parent.test', 'block-over-host.test', 'allow-over-host.test', 'sub.allow-over-host.test',
    'hosts-zero.test', 'child.hosts-parent.test', 'sub.explicit.test', 'child.sub.explicit.test',
    'hosts-loopback.test', 'hosts-ipv6.test', 'hosts-v6-any.test', 'hosts-custom-ip.test',
    'multi-one.test', 'multi-two.test', 'alias-three.test', 'inline-comment.test', 'notrack.test',
    'tab-separated.test', 'bare-apex.test', 'child.bare-apex.test', 'www.bare-apex.test',
    'UPPER.test',
  ];
  const out = { rulesCount: dns.rulesCount, matches: {} };
  for (const h of hostnames) {
    const r = dns.match(h);
    out.matches[h] = {
      basicRule: r.basicRule ? { allowlist: r.basicRule.isAllowlist(), pattern: r.basicRule.getPattern() } : null,
      hostRules: r.hostRules.map((x) => ({ ip: x.getIp(), hostnames: x.getHostnames() })),
    };
  }
  result[name] = out;
}
summaryDns(new DnsEngine(new RuleStorage([new StringRuleList(0, listA)])), 'dnsEngine_orderA');
summaryDns(new DnsEngine(new RuleStorage([new StringRuleList(0, listB)])), 'dnsEngine_orderB');

const webEngine = Engine.createSync({ filters: [{ id: 0, content: listA }] });
result.webEngine = { rulesCount: webEngine.getRulesCount(), conversionErrors: webEngine.getConversionErrors().length, matches: {} };
for (const h of ['adblock-only.test', 'sub.adblock-parent.test', 'hosts-zero.test', 'hosts-loopback.test', 'sub.explicit.test', 'bare-apex.test', 'child.bare-apex.test', 'www.bare-apex.test', 'notrack.test', 'inline-comment.test']) {
  const r = webEngine.matchRequest(new Request(`https://${h}/`, `https://${h}/`, RequestType.Document)).getBasicResult();
  result.webEngine.matches[h] = r ? { allowlist: r.isAllowlist(), pattern: r.getPattern(), constructor: r.constructor.name, hostLevelNetworkRule: r.isHostLevelNetworkRule() } : null;
}
// Does the web engine's accidental treatment of bare domains act as an unanchored pattern?
for (const url of ['https://safe.test/?q=bare-apex.test', 'https://bare-apex.test.evil.test/']) {
  const r = webEngine.matchRequest(new Request(url, url, RequestType.Document)).getBasicResult();
  result.webEngine.matches[url] = r ? { allowlist: r.isAllowlist(), pattern: r.getPattern(), hostLevelNetworkRule: r.isHostLevelNetworkRule() } : null;
}

// ---------------------------------------------------------------------------
// 3. Real pool samples (fetched from SOURCES.md URLs): raw vs normalized
// ---------------------------------------------------------------------------
const readSample = (f) => readFileSync(new URL(`./samples/${f}`, import.meta.url), 'utf8');
const files = {
  seq015: { file: 'seq015-notrack-tracker.txt', label: 'NoTrack tracker (domain # comment)' },
  seq095: { file: 'seq095-hosts-spy.txt', label: 'WindowsSpyBlocker hosts' },
  seq106: { file: 'seq106-dan-pollock-hosts.txt', label: 'Dan Pollock hosts (incl. local infrastructure)' },
  seq003: { file: 'seq003-dnsbunker-ad.txt', label: 'DNSBunker (bare domains)' },
};
const raw = {};
for (const [seq, info] of Object.entries(files)) raw[seq] = readSample(info.file);
const adblock = { seq097: readSample('seq097-anti-ad-adguard.txt'), seq002: readSample('seq002-adguard-dns-filter.txt') };

const parseStat = (text) => {
  const st = { nonCommentLines: 0, HostRule: 0, NetworkRule: 0, hostLevelNetworkRule: 0, rejected: 0 };
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith('!')) continue;
    st.nonCommentLines += 1;
    const r = RuleFactory.createRule(line, 0, 0);
    if (r instanceof HostRule) st.HostRule += 1;
    else if (r?.constructor.name === 'NetworkRule') { st.NetworkRule += 1; if (r.isHostLevelNetworkRule()) st.hostLevelNetworkRule += 1; }
    else st.rejected += 1;
  }
  return st;
};
const hostOnlyLines = [];
result.realPool = { raw: {}, normalized: {} };
for (const [seq, info] of Object.entries(files)) {
  result.realPool.raw[seq] = { label: info.label, ...parseStat(raw[seq]) };
}
for (const [seq, text] of Object.entries(raw)) {
  for (const line of text.split(/\r?\n/)) {
    let t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith('!')) continue;
    if (seq === 'seq015') t = t.replace(/\s+#.*$/, ''); // strip inline "#category" comment
    if (seq === 'seq106') t = t.toLowerCase(); // repair mixed-case hostnames
    hostOnlyLines.push(t);
  }
}
const hostOnlyText = hostOnlyLines.join('\n');
for (const [seq, info] of Object.entries(files)) {
  // per-source normalized stats
  const lines = [];
  for (const line of raw[seq].split(/\r?\n/)) {
    let t = line.trim();
    if (!t || t.startsWith('#') || t.startsWith('!')) continue;
    if (seq === 'seq015') t = t.replace(/\s+#.*$/, '');
    if (seq === 'seq106') t = t.toLowerCase();
    lines.push(t);
  }
  result.realPool.normalized[seq] = { label: info.label, ...parseStat(lines.join('\n')) };
}

function dnsBrief(dns, hostnames) {
  const out = { rulesCount: dns.rulesCount, matches: {} };
  for (const h of hostnames) {
    const r = dns.match(h);
    out.matches[h] = r.basicRule
      ? { basicRule: { allowlist: r.basicRule.isAllowlist(), pattern: r.basicRule.getPattern(), hostLevel: r.basicRule.isHostLevelNetworkRule() }, hostRules: r.hostRules.length }
      : { hostRules: r.hostRules.slice(0, 2).map((x) => ({ ip: x.getIp(), hostnames: x.getHostnames().slice(0, 4), filterListId: x.getFilterListId() })) };
  }
  return out;
}

const hostsOnlyEngine = new DnsEngine(new RuleStorage([new StringRuleList(0, hostOnlyText)]));
result.realPool.hostsOnlyDns = dnsBrief(hostsOnlyEngine, [
  '1010data.com', // seq015 apex -> HostRule
  'a1.api.bbc.co.uk', // seq015 subdomain -> host-level NetworkRule after comment strip
  '1oavsblobprodcus350.blob.core.windows.net', // seq095
  'ads234.com', // seq106
  'tour.sweetdiscreet.com', // seq106, repaired casing
  '19hmm4naa.de', // seq003 HostRule
  'cuties-marketing.b-cdn.net', // seq003 label under private suffix -> NetworkRule
  'd1n0oonh8tma0.cloudfront.net', // seq003 -> NetworkRule
  'localhost', // seq106 infrastructure mapping returned as an ordinary HostRule
  'ip6-loopback',
  'broadcasthost',
  'child.ads234.com', // HostRule is exact-hostname only
  'child.a1.api.bbc.co.uk', // host-level network rule does cover subdomains
]);

// Mixed real pool: hosts sources (normalized only as above) + two real AdGuard-format sources in one list.
const mixedText = [hostOnlyText, ...Object.values(adblock)].join('\n');
const mixedDns = new DnsEngine(new RuleStorage([new StringRuleList(0, mixedText)]));
result.realPool.mixedDns = dnsBrief(mixedDns, [
  '1010data.com', 'ads234.com', '1oavsblobprodcus350.blob.core.windows.net', 'a1.api.bbc.co.uk',
  'cuties-marketing.b-cdn.net', 'd1n0oonh8tma0.cloudfront.net', 'localhost',
  'ads.finance', // seq097 real @@ allowlist
  'kastropolites.com', // seq002 real ||domain^ block
]);

// Optional: raw (un-normalized) hosts-only engine to quantify parser strictness
const rawHostsText = Object.values(raw).join('\n');
result.realPool.rawHostsOnlyRulesCount = new DnsEngine(new RuleStorage([new StringRuleList(0, rawHostsText)])).rulesCount;

writeFileSync(new URL('./confirm.result.json', import.meta.url), JSON.stringify(result, null, 2));
console.log(JSON.stringify({
  versions: result.versions,
  agtree_types: Object.fromEntries(Object.entries(result.agtree.forms).map(([k, v]) => [k, v['parseHostRules:true'].type ?? v['parseHostRules:true'].error])),
  dnsEngine_orderA: Object.fromEntries(Object.entries(result.dnsEngine_orderA.matches).map(([h, v]) => [h, { basic: v.basicRule, hosts: v.hostRules }])),
  orderB_equals_A: JSON.stringify(result.dnsEngine_orderA.matches) === JSON.stringify(result.dnsEngine_orderB.matches),
  webEngine: result.webEngine,
  realPool: result.realPool,
}, null, 2));
