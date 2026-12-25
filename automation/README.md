# automation

- `fetch_sources.mjs`：读取仓库根 `SOURCES.md` 的 85 个远程链接，刷新 `_snapshot/pre_adp_rebuild_20261225/work/fetch/raw/`；`seq119` 使用本目录的本地副本。失败重试后仍失败会退出非 0，工作流不会提交。
- `refresh_includes.mjs`：按 `_snapshot/.../work/includes/include_targets_manifest.csv` 的 `fetch_url` 刷新 include 快照；被排除或未抓取的目标（如网页拉伸模块）不会请求。
- `.github/workflows/update.yml`：每天 02:20、14:20（Asia/Shanghai）及手动触发；依次跑 host、威胁 MRS、uBO/AdGuard 分流及验证后提交。

`_snapshot` 中的 raw 是运行时缓存，不提交；include 清单、include 文件以及 hostlist-compiler 工具随仓库提供。include 源新增一行未知目标时，split 构建会明确失败，不会静默忽略；现有 include 行号移动时按父级引用和原始行文本回退匹配。

`fetch_sources.mjs` 和 `refresh_includes.mjs` 在本地运行需联网；Windows 运行器由 GitHub Actions 提供。
