# Host allowlist 管制

## 范围

只把以下两种**无路径、无通配符、无修饰符**的纯域名规则视为 host 层规则：

- `@@||域名^`：纯 host 放行（DNS-scope allow）。
- `||域名^`：纯 host 阻断。

带 `$domain=`、`$script`、`$document`、`$elemhide` 等修饰符的规则，以及带路径、通配符、`^|` 结尾的规则，不是这里的纯 host 规则，仍按普通 AdGuard／uBO 规则处理，不会被当成全局 host allow／block。

`automation/host-allowlist.active.txt` 和 `automation/host-blocklist.active.txt` 均由 `split-rules/build_split.mjs` 从条件求值、include 展开后的活跃规则中生成。域名写入前统一小写。

## 消费方式

1. **纯 host allowlist 全部从通用输出移除**：本轮 239 个；AdGuard 移除 239 条纯 `@@||域名^`，uBO 原本没有。它们不留在 `adguard-windows.txt` 或 `ubo.txt`，所以不会在通用网络过滤中被扩大解释。
2. **完整 host 黑名单合并**：原始 16 源里的 hosts 映射／整行主机名，加上投影出的纯 `||域名^` 阻断，共交给 hostlist-compiler 处理。本轮最终编译前的候选并集为 1,294,106 个主机名；最终成品 1,252,549 条规则。
3. **不允许 allow 范围扩大**：不是简单删掉冲突的父级 block 规则。处理方式为：
   - 某条 block 规则本身就在允许子树内：整条移除（本轮 36 条）。
   - 某条父级 block 规则会顺带覆盖被允许的子域：保留父级阻断，并在该规则内联 `$denyallow=<被允许的子域>`，只切掉允许子树，其他兄弟／子域继续阻断（本轮 28 条）。
   - 例：`||2o7.net^$denyallow=alllaw.112.2o7.net|equifaxps.122.2o7.net|kiplinger.112.2o7.net|puma.112.2o7.net|vitacost.122.2o7.net`，不会把整个 `2o7.net` 放掉。
   - 最终 `host-rules.adp.txt` 中 **0 条独立 `@@` 放行规则**；只有 28 条带内联 `$denyallow` 的阻断规则。

## 核对结果

AdGuard 非 DNS Engine 的 CoreLibs 和 Extension 两种模式均验证通过：

- 1,252,549 条规则全部加载；精确域名 Document／Script 与合成子域 Document 请求均无失败；转换错误 0。
- 239 个 allowlist 域名各测自身与一个子域（478 个请求）：**0 个仍被 host 规则阻断**。
- 原候选 1,294,106 个中：45 个落入允许子树；13 个是 HLC 校验本身拒绝的基础设施／public suffix 名（见下）；其余 1,294,048 个全部被最终规则覆盖，**0 个漏拦**。
- `samsungadhub.com` 在合并后的 host 黑名单中，`host-rules.adp.txt` 有 `||samsungadhub.com^`，通用 AdGuard 输出已不再保留这条纯 host 规则。

## 不进入 host 编译的规则

- 198 条纯 host 形态但 HLC 不能编译的规则留在通用输出：194 个 IP 字面量阻断、4 个 public suffix 根（`in-addr.arpa`、`5g.in`、`bet.ar`、`bet.br`）。若把 public suffix 父级交给 HLC，`Compress` 会先把合法子域折进去，`Validate` 再删父级，导致整支丢失；因此父级不进入 host 编译，合法子域仍作为独立 host 规则编译。
- 13 个 HLC 校验拒绝名（`net.ar`、`localhost`、`broadcasthost`、`local`、`ip6-localhost`、`ip6-loopback`、`ip6-localnet`、`ip6-mcastprefix`、`ip6-allnodes`、`ip6-allrouters`、`ip6-allhosts`、`dig`、`wpad`）也在送入 compiler 前预筛掉，避免它们吞掉合法子域；它们不算可投放的 host 黑名单项。

## 手工名单

[automation/seq-119.handover-derived.txt](automation/seq-119.handover-derived.txt) 仍手工编辑。写入纯 `@@||域名^` 会被纳入 host allowlist，只作用于 host 黑名单。当前两条：

```text
@@||console.bce.baidu.com^
@@||login.bce.baidu.com^
```

已消费成 host 规则：

```text
||bce.baidu.com^$denyallow=console.bce.baidu.com|login.bce.baidu.com
```

同时 `adguard-windows.txt` 里仍有两条形如 `@@||console.bce.baidu.com^$domain=console.bce.baidu.com` 的规则，但它们来自 seq118 独立的白名单条目，带明确的 `$domain=` 作用域，不是 seq119 纯 host allow 的残留。

如果希望放行作用于通用 AdGuard 网络过滤而不是只削减 host 黑名单，请使用明确的带修饰符／范围形式，不要写裸 `@@||域名^`。

## 复跑顺序

因 host 构建消费分流器生成的投影清单，必须先跑分流再跑 host：

```powershell
node --max-old-space-size=6144 .\split-rules\build_split.mjs
node --max-old-space-size=6144 .\split-rules\verify_split.mjs
node --max-old-space-size=6144 .\host-rules-check\build_adguard_network.mjs
node .\host-rules-check\verify_adguard_network.mjs
```

工作流 `update.yml` 已按此顺序调整，并保留全部失败即停止、不提交的规则。
