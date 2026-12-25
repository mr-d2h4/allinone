# 最终检查（逐步复演：首次快照）

日期：2026-12-25。按交付顺序检查现有成品，不重建规则。

> 注：本文件是加入自动更新工作流前、首次 86 源快照的检查记录。随后刷新了上游源并重建过产物；当前条数、验证状态以各目录 `build_report.json` / `verification_report.json` 为准。

## 1. 产物清单

| 成品 | 条数／维度 |
|---|---:|
| `host-rules.adp.txt` | 39,787 条 |
| `threat-intel-mrs/threat-intel-domains.txt` | 891,357 条 |
| `threat-intel-mrs/threat-intel-ips.txt` | 51,079 条 |
| `threat-intel-mrs/threat-intel-domains.mrs` | 891,357 条，behavior domain |
| `threat-intel-mrs/threat-intel-ips.mrs` | 51,079 条，behavior ipcidr |
| `split-rules/ubo.txt` | 191,976 条规则 |
| `split-rules/adguard-windows.txt` | 1,804,145 条规则 |

各文件条数与构建报告一致。

## 2. host → AdGuard 非 DNS 规则

重新执行：

```powershell
node .\host-rules-check\verify_adguard_network.mjs
```

结果：`passed=true`。

- `@adguard/tsurlfilter` 7.0.1 的 **Engine（非 DNS）**，CoreLibs 和 Extension 模式均加载 39,787 条。
- 转换错误 0；精确域名 Document、Script 请求和合成子域请求均为 0 失败。
- 规则全为 `||小写域名^`，无大写域名、无效行。
- 回归证据仍在：修正前 54 条大写规则在小写 URL 上 54/54 不命中；修正后 0 条不命中。

## 3. TIF 同类 → 域名／IP → MRS

- 域名文本：891,357 行，全部唯一、域名形状、无大小写混用；IP 文本：51,079 行，全部唯一且 `net.isIP()` 有效（IPv4 51,077、IPv6 2）。
- 用 zstd 解压 MRS 查内部头：domain MRS 行为字节 0、内部计数 891,357；ipcidr MRS 行为字节 1、内部计数 51,079；均与文本条数一致。
- 用缓存的实际可执行文件重新检查：`Mihomo Meta alpha-500a0d7 windows amd64`。在 mihomo home 目录内放两个 MRS 并跑 `mihomo -t`，退出码 0，`test is successful`。

## 4. 其余规则 → uBO／AdGuard for Windows（第三轮）

重新执行：

```powershell
node --max-old-space-size=8192 .\split-rules\verify_split.mjs
```

结果全部 checks 为 true，退出码 0。

- `ubo.txt`：公共 191,267 条；`!#if env_firefox` 338 条；`!#if env_chromium` 371 条。Firefox 实际 191,605 条，Chromium MV2 实际 191,638 条；两个环境均无重复。agtree 解析无效 0。
- `adguard-windows.txt`：1,804,145 条，唯一、无重复，agtree 解析无效 0；实际 `@adguard/scriptlets` 3.0.1 检查 103 个 scriptlet 名称，未解析 **0 个名称、0 条规则**。
- 两个文件的 UTF-8／无 BOM／LF／末尾换行、文件内唯一性、条件块条数与报告一致。
- `provenance.tsv.gz` 解压后的行数 1,996,121 = 191,976 + 1,804,145；gzip 完整。
- 隔离区：1,313 条（2 条 agtree 无效 + 1,311 条 AdGuard scriptlet 名称无法解析），只作审计，不进入成品。网页拉伸子模块已在 include 解析器中硬排除。
- `remaining-rules/` 的 1,959,261 条旧合并件是条件/include 处理前的中间件，总说明中已标注“已由分流结果取代，仅留对照”。

## 5. 文档与最终状态

- 根 [README.md](README.md) 已修正旧“第二轮”引用，明确第三轮成品及旧中间件定位。
- [split-rules/README.md](split-rules/README.md) 是第三轮口径，包含计数、第二轮修复和第三轮收尾决定。
- 最终可交付核心文件为：host 规则、TIF 四件套、分流两件套；其余报告、provenance、隔离和审计文件为支撑材料。

**结论：核心产物结构、计数、交叉引用和验收脚本状态一致，没有发现阻断交付的错误。** 验证边界保持已约定口径：uBO 信任 agtree 语法检查，不做 Firefox／Chrome 实机回归；隔离区不追补；`$document` 留 AdGuard，由 uBO 自身的站点级放行处理。
