# 其余规则 → AdGuard for Windows 合并去重

## 成品

[remaining-rules.adguard-windows.txt](remaining-rules.adguard-windows.txt)

- **1,959,261 条**唯一规则，62,198,794 B，UTF-8、LF、末尾换行。
- SHA-256：`c5fd19edbd0692de68aa8bcb9a875bf83f3a989064a75a9c894e877687f194e5`。
- 一行一条，无注释、无来源头；保持首次出现顺序（按源 seq 升序）。
- 使用 `@adguard/agtree` **5.0.1**：`RuleParser` 解析每条剩余规则 → `RuleConverter.convertToAdg` 转为 AdGuard 格式 → `RuleGenerator` 重新生成 → 按生成文本去重。目标平台为 **AdGuard for Windows**。

## 口径

86 份原始快照共 5,307,134 行；扣掉空白、注释／来源头／指令、前两步已经交付的规则后，取其余全部过滤规则。

| 项目 | 行数 |
|---|---:|
| 原始快照总行 | 5,307,134 |
| 空白 | 11,282 |
| 注释、来源头、`!#include`/`!#if` 等指令（不展开 include） | 169,662 |
| 已交付：host 规则 | 44,548 |
| 已交付：TIF 同类恶意 DNS 规则 | 952,366 |
| 其余候选规则行（含重复） | 4,129,276 |
| 其中：去掉首尾空白后完全重复 | 2,153,825 |
| 唯一原始规则文本 | 1,975,451 |
| agtree 无法解析 | 2 |
| agtree 转换报错 | 1 |
| 有效唯一原始规则 | 1,975,448 |
| 转换后展开的规则节点 | 1,976,364 |
| 规范化后文本重复 | 17,103 |
| **最终唯一规则** | **1,959,261** |

- 77 个源贡献候选行，75 个源有规则进入最终输出；seq 59、71 的规则全部已在其他源出现。
- 其中 **41,912 条**唯一原始规则被 agtree 从 uBO／ABP 写法转换成了 AdGuard 写法，例如 `##+js(acis, foo)` → `#%#//scriptlet('ubo-acis', 'foo')`；其余为保持 AdGuard 语法的规范化文本。
- 输出类型：NetworkRule 1,775,111；ElementHidingRule 138,589；ScriptletInjectionRule 31,775；CssInjectionRule 12,752；HtmlFilteringRule 547；JsInjectionRule 487。
- 3 条 agtree 无法处理，未混入合并文件，原文与错误见 [build_report.json](build_report.json)：2 条在 seq 104 重复使用 `:matches-path(...)`，1 条在 seq 100 把修饰符用于 `+js(...)` 例外规则。转换时 agtree 对 4 条 `json-prune-fetch-response.js` 打印了丢弃多余 `/ajax/` 参数的警告，见 [agtree.stderr.log](agtree.stderr.log)。
- 只对“其余规则”文本去重；没有从综合列表里按语义删除与恶意域名集重合的条目，也没有解析 include 展开的外部文件。

完整逐源计数、错误样本与哈希见 [build_report.json](build_report.json)。

## 重建

```powershell
node --max-old-space-size=8192 .\remaining-rules\merge_remaining_with_agtree.mjs
```
