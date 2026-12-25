# TIF 同类威胁情报 DNS 规则 → 域名 / IP → MRS

## 成品

| 文件 | 内容 | 条目 | 大小 |
|---|---|---:|---:|
| [threat-intel-domains.txt](threat-intel-domains.txt) | 纯域名，一行一个，无 `\|\|`、无注释、无 IP | 891,357 | 16,112,835 B |
| [threat-intel-ips.txt](threat-intel-ips.txt) | 纯 IP，一行一个，无 CIDR 后缀 | 51,079（IPv4 51,077 + IPv6 2） | 729,808 B |
| [threat-intel-domains.mrs](threat-intel-domains.mrs) | mihomo `behavior: domain` 二进制规则集 | 891,357 | 5,857,959 B |
| [threat-intel-ips.mrs](threat-intel-ips.mrs) | mihomo `behavior: ipcidr`（单主机 `/32`、`/128`） | 51,079 | 118,144 B |

两个文本文件按升序排列、全唯一、UTF-8、LF、末尾换行。机器可读哈希、计数、编译器日志与验证结果见 [build_report.json](build_report.json)。

## 合并范围

只取 86 个源中属于 TIF 同类的恶意威胁情报 DNS 规则集；TIF IP 版作为 TIF 家族的 IP 分支一并合并：

| Seq | 源 | 阻断规则行 | 域名 | IP | 排除 |
|---:|---|---:|---:|---:|---:|
| 18 | Phishing URL Blocklist (AdGuard Home) | 14,917 | 14,885 | 30 | 2 |
| 37 | Scam Blocklist by DurableNapkin | 927 | 917 | 0 | 10 |
| 90 | HaGeZi's Threat Intelligence Feeds | 877,334 | 877,334 | 0 | 0 |
| 91 | HaGeZi's Threat Intelligence Feeds IPs | 37,778 | 0 | 37,778 | 0 |
| 94 | Malicious URL Blocklist (AdGuard Home) | 21,422 | 2,930 | 18,492 | 0 |
| **合计** | **5 个源** | **952,378** | **896,066 次出现** | **56,300 次出现** | **12** |

- 去重：域名出现 896,066 次 → **891,357** 个唯一域名（删除 4,709 个重复出现）；IP 出现 56,300 次 → **51,079** 个唯一 IP（删除 5,221 个）。
- 域名统一小写；Unicode 目标经 UTS #46/IDNA 映射成 ASCII（1 个）。Phishing 源里 2 个 `[::ffff:…]` 方括号 IPv6 目标按 IP 收进 IP 文件，去掉方括号并小写。
- 排除 12 条不纯目标：seq 37 的 10 条通配词／截断模式（如 `||...*`），以及 seq 18 经规范化后仍非合法域名主体的 2 条（`reduce-repair-.start.page`、`www,bncrdigital-vp.bolt.host`）。带下划线的恶意域名保留，MRS 转换器接受。
- 域名来自 18、37、90、94；IP 来自 18、91、94。seq 91 是 TIF 的 IP 版，因此列入 IP 侧。

## mihomo Alpha 与编译

本次始终取 **Prerelease-Alpha** 滚动通道（不是最新稳定版）：

- 版本：`alpha-500a0d7`
- 发布更新时间：`2026-12-25T02:07:09Z`
- 安装包：`mihomo-windows-amd64-alpha-500a0d7.zip`，SHA-256 `89e7b8bbdc8ab55048ff58760c1e103bf4de6b237c353bb83b27fd75bd41f77f`
- `mihomo -v`：`Mihomo Meta alpha-500a0d7 windows amd64 with go1.26.12 ...`
- [mihomo-alpha-version.txt](mihomo-alpha-version.txt) 记录版本。

实际调用：

```text
mihomo.exe convert-ruleset domain text threat-intel-domains.txt threat-intel-domains.mrs
mihomo.exe convert-ruleset ipcidr text <临时 CIDR 输入> threat-intel-ips.mrs
```

mihomo Alpha 的 `ipcidr text` 转换器拒绝裸 IP，所以编译时仅把纯 IP 临时写成单主机 `/32`（IPv4）或 `/128`（IPv6）；交付的 [纯 IP 文本](threat-intel-ips.txt) 不加后缀。

验证：

- 两个 MRS 都是 Zstandard 包裹的 `MRS v1`，解压后的行为字节分别是 `domain=0`、`ipcidr=1`，内部条目计数分别等于 891,357、51,079。
- 用这两个文件写 rule-provider 配置执行 `mihomo.exe -t`：退出码 0，`test is successful`。

## mihomo 引用

```yaml
rule-providers:
  threat-intel-domains:
    type: file
    behavior: domain
    format: mrs
    path: ./threat-intel-domains.mrs
  threat-intel-ips:
    type: file
    behavior: ipcidr
    format: mrs
    path: ./threat-intel-ips.mrs

rules:
  - RULE-SET,threat-intel-domains,REJECT
  - RULE-SET,threat-intel-ips,REJECT
```

## 重建

```powershell
node .\threat-intel-mrs\build_threat_intel_mrs.mjs
```

[构建脚本](build_threat_intel_mrs.mjs)每次运行都会重新查询 GitHub 的滚动 Alpha 发布、校验下载资产摘要、用当次最新 Alpha 编译并做加载测试；下次 Alpha 更新后重跑即可，不会使用固定稳定版。
