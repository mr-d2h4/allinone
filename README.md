# allinone — 86 源规则流水线

本仓库是 `mr-d2h4/allinone` 换代后的 86 源实现。旧实现已归档到 [mr-d2h4/allinone-archive](https://github.com/mr-d2h4/allinone-archive)。

## 成品

| 用途 | 文件 | 目标 |
|---|---|---|
| 完整 host 黑名单（已消费 DNS-scope allow） | [host-rules.adp.txt](host-rules.adp.txt) | AdGuard for Windows 网络过滤 |
| 威胁情报域名 → MRS | [threat-intel-domains.mrs](threat-intel-mrs/threat-intel-domains.mrs) | mihomo，`behavior: domain` |
| 威胁情报 IP → MRS | [threat-intel-ips.mrs](threat-intel-mrs/threat-intel-ips.mrs) | mihomo，`behavior: ipcidr` |
| 其余规则 → uBO | [ubo.txt](split-rules/ubo.txt) | Firefox 与 Chromium MV2 共用一份，差异放 `!#if` 块 |
| 其余规则 → AdGuard for Windows | [adguard-windows.txt](split-rules/adguard-windows.txt) | 非 DNS 内容／网络过滤；纯 host 规则已投影出去 |

同类产物还带纯文本源：[threat-intel-domains.txt](threat-intel-mrs/threat-intel-domains.txt)、[threat-intel-ips.txt](threat-intel-mrs/threat-intel-ips.txt)。当前构建的逐源计数、排除项、条数和验证状态在各自目录的 `build_report.json` / `verification_report.json` 中，不在此处写死。

## 自动更新

工作流：[.github/workflows/update.yml](.github/workflows/update.yml)

- 定时：每天 UTC 06:20、18:20（Asia/Shanghai 14:20、02:20），另支持手动触发。
- 抓取：从 [SOURCES.md](SOURCES.md) 的 85 个远程 URL 刷新 raw，并复制本地 `seq119`；刷新 include 目标快照。
- 构建顺序：动态下载最新稳定版 uBO 官方解析器 → TIF 域名／IP → 其余规则按三环境条件展开、分流 uBO／AdGuard（同时投影出纯 host 放行清单和完整纯 host 阻断清单）→ 用官方 hostlist-compiler 合并 hosts 规则与投影阻断规则 → 在编译结果上按 allowlist 做精确的子域范围切割。
- 验证：每一段脚本退出码非 0 时停止；uBO 官方 `AstFilterParser`、AdGuard scriptlet runtime、AdGuard 非 DNS Engine、MRS 内部计数和 mihomo 加载等验证全过才提交。验证器只检查当前输入／输出是否自洽，不写死旧快照的数量或版本。
- mihomo 从 GitHub 发布列表动态选择最近创建、且实际带有本平台 Windows 资产的非草稿 release；版本与资产名来自发布元数据，不再钉死 `Prerelease-Alpha` 或某个版本号。uBO 使用 GitHub 最新稳定 release，标签写入 [automation/ubo-parser.json](automation/ubo-parser.json)。
- 运行器是 `windows-latest`；工作流用 `GITHUB_TOKEN` 查询 GitHub release 并提交刷新后的产物。

### 目录

- [automation/](automation/)：uBO／mihomo 发布元数据获取、抓取与 include 刷新脚本、手工本地源、软配置 `source_roles.json`、生成的 host 清单投影与构建摘要。
- [host-rules-check/](host-rules-check/)：完整 host 规则构建、HLC 日志、allowlist 消费结果、非 DNS 引擎验证。
- [threat-intel-mrs/](threat-intel-mrs/)：TIF 同类 DNS 域名／IP 合并、动态解析可用 mihomo release 并编译 MRS。
- [split-rules/](split-rules/)：条件求值＋include 展开、uBO／AdGuard for Windows 分流、provenance、隔离区、验证。
- [split-audit/](split-audit/)：官方 uBO 解析器复核及 scriptlet 兼容审计。
- [HOST_ALLOWLIST_POLICY.md](HOST_ALLOWLIST_POLICY.md)：host allowlist 的适用范围、交集处理和验证结果。
- [remaining-rules/](remaining-rules/)：条件/include 处理前的旧合并中间件，仅留作对照。
- [FINAL_CHECK.md](FINAL_CHECK.md)：更早快照的检查记录；当前状态以各报告为准。

## 当前口径

1. **完整 host 黑名单**：16 源 raw 的 hosts 映射行和整行主机名先规范化；三环境分流后剩下的纯 `||域名^` 阻断（无路径／通配符／修饰符）也全部投影到 `automation/host-blocklist.active.txt`。两者合并后交给 hostlist-compiler 3.0.0 编译。`samsungadhub.com` 这类原本只在普通过滤器里的纯域名阻断现在也在 host 成品中。
2. **Host allowlist 只消费、不残留**：纯 `@@||域名^` 放行（无路径／通配符／修饰符）统一投影到 `automation/host-allowlist.active.txt`，仅用于削减 host 黑名单；它们不出现在 `host-rules.adp.txt`、`adguard-windows.txt` 或 `ubo.txt` 中，从而不会在通用网络过滤里扩大成域名级放行。
3. **交集不扩大 allow 范围**：落在允许子树内的 block 规则整条删除；仅作为允许域祖先的 block 规则保留，并内联 `$denyallow=<允许域列表>`，只切掉允许子树，其它兄弟／子域继续阻断。详见 [HOST_ALLOWLIST_POLICY.md](HOST_ALLOWLIST_POLICY.md)。
4. **不进入 host 编译的例外**：IP 字面量阻断和 public-suffix 根等 HLC Validate 自身不接受的规则留在 AdGuard 通用输出。HLC 会因 `Compress` 先把合法子域折进这些父规则、随后 `Validate` 再删父规则而导致整支丢失；构建前先隔离这些不可编译父级，使合法子域仍能进入 host 成品。
5. **威胁 DNS**：TIF 同类来源由 [automation/source_roles.json](automation/source_roles.json) 指定；域名和 IP 分文本，mihomo 编译为 `domain` 与 `ipcidr` MRS，与 host 成品分开。
6. **uBO 验证**：单文件包含公共区 + `!#if env_firefox` + `!#if env_chromium`。官方 `AstFilterParser`（版本由最新稳定 release 动态决定）按 Firefox／Chromium MV2 能力检查；无法安全自动修正的解析拒绝规则进入隔离，仅 Chromium 能力不足的 HTML 过滤只保留 Firefox 条件块。`$document` 留 AdGuard，uBO 站点放行由 uBO 自身设置处理。
7. **手工列表**：编辑 [automation/seq-119.handover-derived.txt](automation/seq-119.handover-derived.txt)。其中纯 `@@||域名^` 只作用于 host 黑名单；需要作用于通用过滤的例外应使用明确的非纯 host 形式，不能写成裸 `@@||域名^`。

各目录 README 保留了此前构建的详细数字；流水线每天更新后，以 `build_report.json` 与 `verification_report.json` 的当次数据为准。
