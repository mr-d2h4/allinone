# automation

- `prepare_ubo_parser.mjs`：从 GitHub 最新稳定 release 动态解析 gorhill/uBlock 标签，下载官方源码到 `_ubo_src/`，并把实际标签／发布时间写到 `ubo-parser.json`。脚本和 YAML 都不钉版本号。
- `fetch_sources.mjs`：从仓库根 `SOURCES.md` 读取全部源行，远程 URL 动态抓取，不带 URL 的那一行作为本地源读取 `automation/seq-<seq>.handover-derived.txt`。不写死源数量；每次先清空 raw，再核对文件集合与当前 `SOURCES.md` 一致。
- `refresh_includes.mjs`：按 `_snapshot/.../work/includes/include_targets_manifest.csv` 的 `fetch_url` 刷新 include 快照；被排除或未抓取的目标（如网页拉伸模块）不会请求。
- `source_roles.json`：显式策略配置，只列出哪些来源序号属于 TIF 同类 feed；不是快照计数或版本检查。
- `write_summary.mjs`：从当次构建报告生成 Actions 摘要，条数／版本动态读取。
- `.github/workflows/update.yml`：每天 02:20、14:20（Asia/Shanghai）及手动触发；每个 Node 脚本单独一步，退出非 0 即停；没有写死数量或版本的检查。流程是 uBO parser → 源快照 → include → 威胁 MRS → uBO／AdGuard 分流 → 分流自洽验证 → host 编译／验证 → 官方 uBO 解析器复验 → 提交 → 摘要。
- `host-allowlist.active.txt`：由 `split-rules/build_split.mjs` 从三环境求值后的输出中投影出的纯 host 放行域名（仅 `@@||域名^`，不含路径、通配符、修饰符）。它是 DNS／host 作用域的白名单，只交给 host 规则编译器消费，不留在 AdGuard／uBO 通用输出中；数量以当次报告为准。
- `host-blocklist.active.txt`：同一路投影出的纯 host 阻断域名（仅 `||域名^`）；与原始 hosts 规则合并成完整 host 黑名单。IP 字面量、public suffix 根等 HLC 校验本身不接受的父级规则留在通用输出，避免被编译器删除后连子域一起丢失。
- `seq-119.handover-derived.txt` 仍然是手工维护入口；里面的纯 `@@||域名^` 会进入 `host-allowlist.active.txt`，只对 host 黑名单生效，不残留通用放行规则。若需作用到通用网络过滤，应写带明确范围修饰符的规则，不能写成纯 host 放行。

`_snapshot` 中的 raw 是运行时缓存，不提交；include 清单、include 文件以及 hostlist-compiler 工具随仓库提供。include 源新增一行未知目标时，split 构建会明确失败，不会静默忽略；现有 include 行号移动时按父级引用和原始行文本回退匹配。

`fetch_sources.mjs` 和 `refresh_includes.mjs` 在本地运行需联网；Windows 运行器由 GitHub Actions 提供。
