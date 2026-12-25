# AdGuard CoreLibs × HOSTS 规则：快速确认

日期：2026-12-25　范围：只从 [SOURCES.md](SOURCES.md) 的 source pool 取代表源实测；未使用旧的合并/去重/分类逻辑，也未改动旧的三份文件。

> 后续状态：本文件保留为前一轮的 CoreLibs 抽样探针，不是最终全量验收。它在当时已指出 Dan Pollock 源的大写主机名需转小写；最终成品已统一小写，并对全部 39,787 条规则完成非 DNS 引擎验收，见 [README.md](README.md) 与 [verification_report.json](host-rules-check/verification_report.json)。

## 结论

1. **能原生兼容 hosts 规则。** `@adguard/tsurlfilter` **7.0.1** 的 `RuleFactory` → `HostRule` 能直接解析 hosts 行；`DnsEngine.match(hostname)` 会把这些规则放入结果里的 `hostRules`，并带回原始 IP 和 hostname 列表。`@adguard/agtree` **5.0.1** 也可直接解析，但 `RuleParser.parse` 默认 `parseHostRules: false`，必须显式打开才是 `HostRule`。
2. **能混用，但只在 `DnsEngine`（DNS/主机名层）里。** 同一份 `StringRuleList` 同时放 hosts 行与 AdGuard/ABP 域名规则，`DnsEngine` 两边都生效：网络规则命中进 `basicRule`，否则查 `hostRules`。**网络规则优先**，阻断或 `@@` 放行都会盖过同域 hosts；宿主规则的返回顺序与规则先后无关（正序、倒序结果一致）。
3. **不要用 Web 的 `Engine.matchRequest` 来吃 hosts。** 它只认网络规则：`0.0.0.0 domain` / `127.0.0.1 domain` 这类显式 IP 行匹配不到；裸域名行又会被它当成普通网络模式（实测在 URL 查询串或域名后缀里出现也会命中，语义不是 hosts）。`DnsEngine` 也只使用 host-level 网络规则（如 `||domain^`、`@@||domain^`），不会把路径、修饰符、元素隐藏等完整 Web 规则拿来按 URL 过滤。

一句话：**CoreLibs 这条路可行，选 `DnsEngine`；hosts 与域名级 AdGuard 规则可以共存于一个列表，不必先统一成一种文本语法。** 若最终产物必须是给只认 ABP 规则的引擎消费的文本，仍需要 `hostlist-compiler` 之类的转换器；CoreLibs 是匹配库，不是规则编译器。

## 合成样本实测（同一份 list）

| 输入 / 查询 | DnsEngine 结果 |
|---|---|
| `\|\|adblock-only.test^`、`\|\|block-over-host.test^` | `basicRule`，`allowlist:false` |
| `@@\|\|allow-over-host.test^`（对同域 hosts 规则也如此） | `basicRule`，`allowlist:true`；`hostRules` 为空 |
| `0.0.0.0 block-over-host.test` 与 `\|\|block-over-host.test^` 同域 | 网络阻断优先，`basicRule` 为阻断；`hostRules` 为空 |
| `0.0.0.0 allow-over-host.test` 与 `@@\|\|allow-over-host.test^` 同域 | 网络放行优先，`basicRule` 为放行；`hostRules` 为空 |
| `0.0.0.0 hosts-zero.test`、`127.0.0.1 …`、`::1 …`、`:: …`、`1.2.3.4 …` | `hostRules`，分别保留原 IP |
| `0.0.0.0 a.test b.test alias.test` | 一行返回一条 HostRule，包含三个 hostname；三个名字都命中 |
| `0.0.0.0\ttab-separated.test # inline comment` | 命中；Tab 分隔与行尾 `#` 注释均可 |
| `notrack.test # category`（裸 apex 域名） | `HostRule`，缺省 IP `0.0.0.0` |
| `0.0.0.0 hosts-parent.test` 查 `child.hosts-parent.test` | 不命中：**HostRule 只做完整 hostname 精确匹配，不自动覆盖子域** |
| `www.bare-apex.test`（裸子域，无 IP） | 不是 HostRule，而是 host-level `NetworkRule`；DnsEngine 仍以 `basicRule` 命中，并同样覆盖其子域（`child.www.bare-apex.test` 也命中） |
| `0.0.0.0 UPPER.test` | 被拒（`RuleFactory` 返回 null）；含大写字母的 hosts 行不能直接做 HostRule |
| `0.0.0.0 *.wild.test` | 不是 HostRule；通配符不是 hosts 语法，DnsEngine 不使用它 |

补充：`Engine.matchRequest` 对 `hosts-zero.test`、`hosts-loopback.test`、`sub.explicit.test` 均返回 null；对裸 `bare-apex.test` 却返回普通 `NetworkRule`，还能命中 `https://safe.test/?q=bare-apex.test` 和 `https://bare-apex.test.evil.test/`。所以它不能作为 hosts 兼容性的依据。

## 真实 source pool 抽测

从 SOURCES.md 链接现场抓取 6 个代表源（2026-12-25）：4 个 hosts/域名型（seq015、095、106、003）+ 2 个 AdGuard/ABP 型（seq097 anti-AD、seq002 AdGuard DNS）。这是抽样验证，不是 86 源全量审计。seq003 上游本次仅返回 16 行，只作格式样本。

逐行交给 `RuleFactory.createRule(line)` 的原始结果：

| 源 | 原始 hosts/域名类行 | 直接识别 | 直接失败 | 轻量规范化后 |
|---|---:|---:|---:|---|
| seq015 NoTrack Tracker（`domain #注释`） | 15,209 | HostRule 13,739 | 1,470 | 去掉行尾 `#…` 注释：13,739 HostRule + 1,470 host-level NetworkRule，全部可用 |
| seq095 WindowsSpyBlocker hosts | 347 | HostRule 347 | 0 | 无需改；347 HostRule |
| seq106 Dan Pollock hosts | 13,129 | HostRule 13,075 | 54 | 转小写：13,129 HostRule，全部可用 |
| seq003 DNSBunker 裸域名 | 14 | HostRule 12 + NetworkRule 2 | 0 | 无需改；12 HostRule + 2 host-level NetworkRule（`cuties-marketing.b-cdn.net`、`d1n0oonh8tma0.cloudfront.net`，因处于私有/public suffix 边界按网络规则解析，仍被 DnsEngine 以 `basicRule` 命中） |
| **合计** | **28,699** | HostRule 27,173（另 2 条为可用网络规则） | 1,524 | HostRule 27,227 + host-level NetworkRule 1,472 = **28,699 全部被 CoreLibs 识别** |

- 单列表 DnsEngine 实测 `rulesCount`：未规范化 27,173 → 规范化 27,227（`rulesCount` 只统计 HostRule，不含作为 `basicRule` 的 host-level NetworkRule）。
- seq015 的 1,470 条是裸子域（如 `a1.api.bbc.co.uk`）带行尾注释：裸子域被解析为普通网络规则，而普通网络规则不接受该行尾 `#注释`；去掉注释即可。若要统一成 HostRule 语义，可给裸域名补 `0.0.0.0 ` 前缀，或统一转成 `||domain^`。
- 真实混合列表（上述 4 个 hosts 型源规范化后的文本 + seq097 + seq002 原始 AdGuard 格式，同一 StringRuleList）：`1010data.com`、`ads234.com`、`localhost` 走 `hostRules`；`kastropolites.com` 走阻断 `basicRule`；`ads.finance` 走 `@@` 放行 `basicRule`；`1oavsblobprodcus350.blob.core.windows.net` 同时被 hosts 源和真实网络规则覆盖时，`basicRule` 返回网络规则、`hostRules` 为空（网络优先）。无告警。

### hosts 行不是天然等于“拦截”

CoreLibs 只做解析与匹配，不做拦截策略。`1.2.3.4 hosts-custom-ip.test` 也会作为 HostRule 返回；真实 Dan Pollock 源里的 `127.0.0.1 localhost`、`::1 ip6-localhost ip6-loopback`、`255.255.255.255 broadcasthost` 等 11 条本机/基础设施映射同样会出现在 `hostRules`。若目标是广告拦截，消费侧必须自己决定只把哪些 sinkhole IP（如 `0.0.0.0`、`::`、回环等）视作拦截，并过滤 `localhost`、`broadcasthost` 等基础设施名，否则会误伤本地解析。多数公开 hosts 拦截行是 `0.0.0.0 domain`；纯域名缺省给 `0.0.0.0`。

## 实现注意（7.0.1 实测）

- **多列表构造坑**：`new DnsEngine(new RuleStorage([list0, list1, list2, ...]))` 在 7.0.1 用多个 `StringRuleList` 时实测会漏 host 规则并打印 `Failed to retrieve rule ...`；例如 `[tiny, spy(347 hosts), tiny]` 的 `rulesCount` 只有 2 而不是 349；六个真实列表也只统计到首表。把所有内容先拼进**一个** `StringRuleList` 后正常（本报告所有真实源结果即采用单列表）。不要直接依赖多列表计数，升级版本后需回归。
- 输入规范化建议：逐行 `trim`、小写、去行尾 `#` 注释；过滤空行与 `#`/`!` 注释；决定是否排除本机/基础设施映射和非法 IP。若调用方传入的查询名可能大写或带尾点，也应先规范为小写、无尾点（`HostRule.match` 是字符串精确 `includes`）。
- 不要把 `Engine.matchRequest` 的“能命中裸域名”当成 hosts 支持；它是无锚点的通用模式，会误命中 URL 查询串和伪装后缀。

## 复现

探针隔离在 [corelibs-probe](corelibs-probe)：

- [confirm.mjs](corelibs-probe/confirm.mjs)：完整脚本；`node confirm.mjs` 生成 [confirm.result.json](corelibs-probe/confirm.result.json)。
- [package.json](corelibs-probe/package.json) / package-lock.json：仅依赖 `@adguard/tsurlfilter@7.0.1`（带 `@adguard/agtree@5.0.1`）。
- `samples/`：从 SOURCES.md 链接抓取的 6 份原始样本（未改动）。
- 最终一次运行：退出码 0，stderr 为空。
