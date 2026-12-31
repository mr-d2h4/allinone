# 其余规则分流：第三轮结果

> 注：以下数字是首次/早期快照的静态记录，自动更新和后续修复后以 `build_report.json`、`verification_report.json` 为准。第四轮已改用官方 uBO `AstFilterParser`（当时最新稳定版为 1.78.2；现在每次动态取最新稳定版）：最初 402 条 Firefox 拒绝规则中，68 条经确定性语法修正并通过解析器复验后保留；279 条非成对规则进入隔离区、55 条成对规则仅删 uBO 侧；177 条 HTML 过滤规则仅保留 Firefox 条件块。详见 `split-audit/UBO_PARSER_VALIDATION.md`。

> Host 投影更新：分流器现在把纯 `@@||域名^` 放行导出到 `automation/host-allowlist.active.txt`，把纯 `||域名^` 阻断导出到 `automation/host-blocklist.active.txt`，二者都不再留在本目录通用输出中；当前条数以 `build_report.json` 的 `host_projection` 与 `outputs` 为准，规则见根目录 [HOST_ALLOWLIST_POLICY.md](../HOST_ALLOWLIST_POLICY.md)。

本目录是从 86 份原始快照重新展开条件、处理后的第三轮分流。已有 [remaining-rules](../remaining-rules/README.md) 的合并结果仍保留；本目录的两份文件是分引擎结果。第二轮摘出了 AdGuard runtime 不认识的 scriptlet 名称（1311 条）；第三轮决定不再追这 1313 条隔离项，它们只留作审计，不加载、不算缺口。两个规则文件相对第二轮未变。

## 产物

| 文件 | 规则行 | 字节 | 说明 |
|---|---:|---:|---|
| [ubo.txt](ubo.txt) | 191,976 | 13,651,150 | uBO：公共 191,267 + Firefox 独有 338 + Chromium MV2 独有 371 |
| [adguard-windows.txt](adguard-windows.txt) | 1,804,145 | 51,376,348 | 已按 `adguard_app_windows` 求值展开的 AdGuard for Windows 规则 |
| [provenance.tsv.gz](provenance.tsv.gz) | 1,996,121 | 23,513,099 | 首源索引：engine、原始 seq:line / include 链、规则 |

两个规则文件均为 UTF-8、无 BOM、LF、末尾换行，各自文件内无重复。哈希见 [build_report.json](build_report.json)，独立结构检查见 [verification_report.json](verification_report.json)。

uBO 文件是一个扁平文件：公共区之外有两个由生成结果比较得到的条件块 `!#if env_firefox`（338 条）和 `!#if env_chromium`（371 条）；没有单独浏览器文件。Firefox 实际启用 191,605 条，Chromium MV2 实际启用 191,638 条。

## 条件和 include 处理

- `!#if` / `!#else` / `!#endif` 按嵌套与布尔表达式逐环境求值；未知 token 记录后按 false，`ext_safari` 是本次唯一遇到的未声明 token。
- 只在当前环境分支活跃时递归展开 `!#include`；使用归档里同快照的 51/48 个实际目标文件。Firefox 与 Chromium MV2 各展开 53 个 include 边，AdGuard Windows 展开 51 个。
- **网页拉伸子规则模块 `Dandelion Sprout's Website Stretcher.txt` 明确不引入**：源码中是 seq104 L170 的 include，外面包着 `adguard_app_mac` 条件，本快照三个目标都是 false，所以本次原本未进入；构建器还加了独立于条件的硬排除，今后即使条件变成 true 也不会抓取或展开。
- 顶层此前已经交付的 host 行和 TIF 同类威胁行不作为候选；include 新带进的规则保留为新候选，不按外形回扣。
- `! #if` 等注释头不进入规则。规则前有 5 行说明注释；条件块只出现在 uBO 文件中。

## 路由结果（第三轮口径）

| 归属 | 唯一原始规则文本数 | 主要内容 |
|---|---:|---|
| uBO | 194,833 | 公共元素隐藏 151,095、uBO scriptlet 26,207、CSS injection 15,782、Firefox HTML filtering 469、uBO-only network 1,172 等 |
| AdGuard Windows | 1,815,197 | 公共网络 1,788,237、AdGuard scriptlet 12,126、AdGuard CSS injection 11,594、AdGuard HTML filtering 426、JS injection 485、AdblockPlus scriptlet 2,262 等 |
| 隔离（agtree 无效） | 2 | seq 104 中两条重复 `:matches-path(...)` 的 agtree 无效规则 |
| 隔离（AdGuard runtime 无实现） | 1,311 | 28 个 AdGuard scriptlet registry 查无此名的 canonical 规则；1310 条来自 seq 5 ABP filters，1 条来自 seq 13 |

- 3535 个文本是带 `elemhide`／`generichide`／`specifichide`／`jsinject` 的网络例外，已同时写入两边（跨层例外不能只留一边）。
- 采用原生归属优先：uBO 原生 `+js` 不转成 AdGuard；AdGuard 原生 `#%#//scriptlet(...)`、`$$` 和原始 JS 注入不转成 uBO。普通 `##` 等公共元素隐藏优先 uBO。
- 去重用各引擎生成后的规范化文本；不同引擎之间的公共网络规则不复制，跨层例外除外。

## 修复记录与第三轮决定

1. **AdGuard scriptlet runtime 缺口已摘出**：用 `@adguard/scriptlets 3.0.1` 的 `getScriptletFunction()` 检查。第一轮成品中 131 个 scriptlet 名称里有 28 个解析不到、涉及 1,311 条规则；它们已全部移到 [quarantine.txt](quarantine.txt)，不再在 AdGuard 成品中。第二轮复检成品 103 个 scriptlet 名称，未解析 0 个。
2. **uBO 端信任 agtree 语法检查**：不再要求 Firefox/Chrome 实机加载验证。agtree 解析 uBO 并集 191,976 条，无效 0 条。
3. **`$document` 不跨引擎迁移**：`||site^$document` 属 AdGuard 网络层；`@@...$document` 留在 AdGuard，uBO 的站点级放行由 uBO 自己的信任站点机制处理。AdGuard 页面例外不会自动关闭 uBO 装饰规则，若要在 uBO 也完全放行，应在 uBO 设置中放行该站。`elemhide/generichide/specifichide/jsinject` 类规则例外已双写。
4. **剩余边界**：完全未改写的转换保真度没有逐条验证；`ext_safari` 是条件求值中唯一未知 token，按 false 处理。本轮仍按规则家族／语法分流，不是逐条语义证明。
5. **第三轮收尾**：隔离区 1313 条中可机械确认被现有规则替代的只有 1 条（`sofaflix.icu` 的 `abp-prevent-window-open` 对 `nowoif`）；其余不再追补。`quarantine.txt` 不是可加载列表，保留仅作审计。

## 重建

```powershell
node --max-old-space-size=8192 .\split-rules\build_split.mjs
node --max-old-space-size=8192 .\split-rules\verify_split.mjs
```
