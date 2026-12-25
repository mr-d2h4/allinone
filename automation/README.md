# automation

- `fetch_sources.mjs`：读取仓库根 `SOURCES.md` 的 85 个远程链接，刷新 `_snapshot/pre_adp_rebuild_20261225/work/fetch/raw/`；`seq119` 使用本目录的本地副本。失败重试后仍失败会退出非 0，工作流不会提交。
- `refresh_includes.mjs`：按 `_snapshot/.../work/includes/include_targets_manifest.csv` 的 `fetch_url` 刷新 include 快照；被排除或未抓取的目标（如网页拉伸模块）不会请求。
- `.github/workflows/update.yml`：每天 02:20、14:20（Asia/Shanghai）及手动触发；先跑威胁 MRS、uBO/AdGuard 分流（同时导出完整纯 host 清单），再构建并验证 host 规则，全部通过后提交。
- `host-allowlist.active.txt`：由 `split-rules/build_split.mjs` 从三环境求值后的输出中投影出的纯 host 放行域名（仅 `@@||域名^`，不含路径、通配符、修饰符）；共 239 个。它是 DNS／host 作用域的白名单，只交给 host 规则编译器消费，不留在 AdGuard／uBO 通用输出中。
- `host-blocklist.active.txt`：同一路投影出的纯 host 阻断域名（仅 `||域名^`）；与 16 个源原始 hosts 规则合并成完整 host 黑名单。IP 字面量、public suffix 根等 HLC 校验本身不接受的父级规则留在通用输出，避免被编译器删除后连子域一起丢失。
- `seq-119.handover-derived.txt` 仍然是手工维护入口；里面的纯 `@@||域名^` 会进入 `host-allowlist.active.txt`，只对 host 黑名单生效，不残留通用放行规则。若需作用到通用网络过滤，应写带明确范围修饰符的规则，不能写成纯 host 放行。

`_snapshot` 中的 raw 是运行时缓存，不提交；include 清单、include 文件以及 hostlist-compiler 工具随仓库提供。include 源新增一行未知目标时，split 构建会明确失败，不会静默忽略；现有 include 行号移动时按父级引用和原始行文本回退匹配。

`fetch_sources.mjs` 和 `refresh_includes.mjs` 在本地运行需联网；Windows 运行器由 GitHub Actions 提供。
