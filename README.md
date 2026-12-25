# allinone — 86 源规则流水线

本仓库是 `mr-d2h4/allinone` 换代后的 86 源实现。旧实现已归档到 [mr-d2h4/allinone-archive](https://github.com/mr-d2h4/allinone-archive)。

## 成品

| 用途 | 文件 | 目标 |
|---|---|---|
| host 规则 → 非 DNS 网络规则 | [host-rules.adp.txt](host-rules.adp.txt) | AdGuard for Windows 网络过滤 |
| 威胁情报域名 → MRS | [threat-intel-domains.mrs](threat-intel-mrs/threat-intel-domains.mrs) | mihomo，`behavior: domain` |
| 威胁情报 IP → MRS | [threat-intel-ips.mrs](threat-intel-mrs/threat-intel-ips.mrs) | mihomo，`behavior: ipcidr` |
| 其余规则 → uBO | [ubo.txt](split-rules/ubo.txt) | Firefox 与 Chromium MV2 共用一份，差异放 `!#if` 块 |
| 其余规则 → AdGuard for Windows | [adguard-windows.txt](split-rules/adguard-windows.txt) | 非 DNS 内容／网络过滤 |

同类产物还带纯文本源：[threat-intel-domains.txt](threat-intel-mrs/threat-intel-domains.txt)、[threat-intel-ips.txt](threat-intel-mrs/threat-intel-ips.txt)。当前构建的逐源计数、排除项、条数和验证状态在各自目录的 `build_report.json` / `verification_report.json` 中。

## 自动更新

工作流：[.github/workflows/update.yml](.github/workflows/update.yml)

- 定时：每天 UTC 06:20、18:20（Asia/Shanghai 14:20、02:20），另支持手动触发。
- 抓取：从 [SOURCES.md](SOURCES.md) 的 85 个远程 URL 刷新 raw，并复制本地 `seq119`；刷新 include 目标快照。
- 构建：host 规则（hostlist-compiler）→ TIF 域名／IP（最新 mihomo Alpha 编译 MRS）→ 其余规则按三环境条件展开并分流 uBO／AdGuard Windows。
- 验证：每一段脚本退出码非 0 时停止；uBO 官方 `AstFilterParser`（固定 1.78.2）按 Firefox／Chromium MV2 能力检查、AdGuard scriptlet runtime、MRS 内部计数和 mihomo 加载等验证全过才提交。
- 运行器是 `windows-latest`，使用已随仓库提供的 Node 依赖和 `_snapshot` 工具；工作流用 `GITHUB_TOKEN` 拉取最新 mihomo Alpha 发布元数据，并用 GitHub Actions 默认权限提交刷新后的产物。

### 目录

- [automation/](automation/)：`fetch_sources.mjs`（刷新 86 源）、`refresh_includes.mjs`（刷新 include 快照）、本地 seq119。
- [host-rules-check/](host-rules-check/)：host 规则构建、编译器日志、非 DNS 引擎验证。
- [threat-intel-mrs/](threat-intel-mrs/)：TIF 同类 DNS 域名／IP 合并、mihomo Alpha 下载与 MRS 编译、验证。
- [split-rules/](split-rules/)：条件求值＋include 展开、uBO／AdGuard for Windows 分流、provenance、隔离区、验证。
- [split-audit/](split-audit/)：uBO → AdGuard scriptlet 名称兼容性审计；`validate_ubo_local.mjs` 用官方 uBO 解析器复核成品并写本地报告。
- [remaining-rules/](remaining-rules/)：条件/include 处理前的旧合并中间件，只留作对照，已被分流结果取代。
- [FINAL_CHECK.md](FINAL_CHECK.md)：2026-12-25 首轮快照的最终检查复演记录（更早一次构建的计数；自动更新以报告为准）。

## 当前口径

1. host 规则：只取 86 源 raw 中的 hosts 映射行和整行主机名；主机名小写化后交给官方 hostlist-compiler 3.0.0。旧 54 条大写规则回归保留。
2. 威胁 DNS：固定 seq 18、37、90、91、94；域名和 IP 分文本，mihomo Alpha 编译为 `domain` 与 `ipcidr` MRS。
3. 其余规则：只从 raw 表层扣掉已交付 host／TIF 行；`!#if` 按 Firefox uBO、Chromium MV2 uBO、AdGuard Windows 三环境求值；活跃 `!#include` 展开，新带入规则按候选参与分类。
4. uBO 单文件：公共区 + `!#if env_firefox` + `!#if env_chromium`；AdGuard 文件已按 `adguard_app_windows` 扁平化。`elemhide/generichide/specifichide/jsinject` 网络例外双写，`$document` 留 AdGuard，uBO 站点放行由 uBO 自身设置处理。
5. 隔离区只审计不加载：1,311 条 AdGuard scriptlet registry 未实现名称 + 14 条 uBO 不支持的 `:-abp-properties()` + 2 条 agtree 无效 uBO 过程式规则。`Dandelion Sprout's Website Stretcher.txt` 在 include 解析器硬排除。
6. 验证边界：uBO 用官方 `AstFilterParser`（固定 1.78.2，源码取自 gorhill/uBlock）按 Firefox（可响应体过滤）与 Chromium MV2（不可响应体过滤）分别检查。对已拒绝的规则先尝试确定性语法修正并经同一解析器复验，成功则保留；无法安全自动修正的单引擎规则移入隔离区；仅 Chromium 能力不足的规则移入 Firefox 条件块；成对规则若仅 uBO 侧被拒则在 uBO 删除、AdGuard 侧保留。不做 Firefox／Chrome 实机回归。旧 ABP 扩展选择器保留 `#?#`／`#@?#` 分隔符。AdGuard 验证语法和实际 scriptlet 名称。第三方 ABP 旧 snippet 不再追补。具体修正见 `split-audit/UBO_PARSER_VALIDATION.md`。

各目录 README 保留了此前某次构建的详细数字；流水线每天更新后，以 `build_report.json` 与 `verification_report.json` 的当次数据为准。
