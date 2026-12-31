# TIF 同类威胁情报 DNS 规则 → 域名 / IP → MRS

## 成品

| 文件 | 内容 |
|---|---|
| [threat-intel-domains.txt](threat-intel-domains.txt) | 纯域名，一行一个，无 `||`、无注释、无 IP |
| [threat-intel-ips.txt](threat-intel-ips.txt) | 纯 IP，一行一个，无 CIDR 后缀 |
| [threat-intel-domains.mrs](threat-intel-domains.mrs) | mihomo `behavior: domain` 二进制规则集 |
| [threat-intel-ips.mrs](threat-intel-ips.mrs) | mihomo `behavior: ipcidr`（单主机 `/32`、`/128`） |
| [build_report.json](build_report.json) | 当次逐源计数、排除项、域名／IP 去重结果、实际选中的 mihomo release、转换结果和加载测试 |

文本按升序排列、去重、UTF-8、LF、末尾换行。具体条数、字节数和哈希只写入构建报告，不在脚本里写死。

## 合并范围

威胁情报来源由根目录 [automation/source_roles.json](../automation/source_roles.json) 的 `threat_intel_source_seqs` 指定，当前包括 TIF 域名与 IP 两类 feed，以及同属 TIF 家族的 Phishing、Scam、URLhaus 等 DNS feed。实际逐源统计看报告的 `sources` 与 `merge`。

- 只接收简单 `||target^` 形式的阻断目标；放行规则、通配符、路径、模式规则与畸形目标记入报告 `excluded`，不进入域名／IP 输出。
- 域名统一小写并经 UTS #46／IDNA 转成 ASCII；方括号 IPv6 去掉括号后按 IP 类型处理。
- 重复域名／IP 精确去重；纯域名和纯 IP 分开输出。
- 下游编译时仅把纯 IP 临时写成单主机 CIDR（IPv4 `/32`、IPv6 `/128`），交付的 IP 文本没有后缀。

## mihomo release 与编译

版本选择是运行时解析，不写死通道、标签或资产名：

1. 读取 `https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=100`，过滤掉 draft，按 `created_at` 从新到旧尝试。
2. 对每个 release 读取其 `version.txt` 资产，按 `mihomo-windows-<arch>-<version>.zip` 在当前 release 的资产中查找；缺少版本文件或没有对应 Windows 资产的 release 记入 `skipped_newer_unusable_releases` 并继续找下一个可用的。
3. 记录最终选中的 `release_tag`、通道（stable／prerelease）、时间、资产文件名；校验下载文件 SHA-256（发布元数据提供 digest 时）、可执行文件 `-v` 输出，并生成 [mihomo-version.txt](mihomo-version.txt)。

实际选择结果只写进 `build_report.json` 的 `mihomo_release`。脚本不包含 `Prerelease-Alpha`、`v1.x` 等固定标签，也不强制稳定或预发布通道。

编译调用等价于：

```text
mihomo.exe convert-ruleset domain text threat-intel-domains.txt threat-intel-domains.mrs
mihomo.exe convert-ruleset ipcidr text <临时 CIDR 输入> threat-intel-ips.mrs
```

验证：

- 两个 MRS 解压后检查 Zstandard magic、MRS magic、behavior 字节（domain=0、ipcidr=1）及内部 entry_count 等于当次去重后的条目数。
- 写临时 rule-provider 配置执行 `mihomo.exe -t`，退出码必须为 0 且输出 `test is successful`。
- 全部通过才发布成品；否则不覆盖现有输出。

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
$env:GITHUB_TOKEN = "<token>"   # GitHub Actions 自动提供；本地建议设置避免 API 限流
node .\threat-intel-mrs\build_threat_intel_mrs.mjs
```

输入快照默认取仓库根 `_snapshot/`，也可通过 `RULES_ARCHIVE` 指向兼容布局的归档目录。
