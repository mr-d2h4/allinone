#!/usr/bin/env node
// Put a compact, data-driven summary of the completed build into the Actions summary.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const read = (p) => JSON.parse(fs.readFileSync(path.join(ROOT, p), 'utf8'));
const host = read('host-rules-check/build_report.json');
const threat = read('threat-intel-mrs/build_report.json');
const split = read('split-rules/build_report.json');
const lines = [
  '## Rule update',
  '',
  `- uBO: ${split.outputs.ubo.rule_lines} rules`,
  `- AdGuard for Windows: ${split.outputs.adguard_windows.rule_lines} rules`,
  `- Host rules: ${host.output.rule_lines} rules (${host.output.denyallow_modified_rules} with denyallow, ${host.output.allowlisted_block_rules_removed} allowlisted rules removed)`,
  `- Threat domains: ${threat.merge.unique_domains}`,
  `- Threat IPs: ${threat.merge.unique_ips}`,
  `- mihomo release: ${threat.mihomo_release.release_tag} (${threat.mihomo_release.channel}), binary version ${threat.mihomo_release.version_txt}`,
  `- Official uBO parser: ${split.ubo_validation.label}`,
  '',
];
const text = lines.join('\n') + '\n';
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, text, 'utf8');
else process.stdout.write(text);
