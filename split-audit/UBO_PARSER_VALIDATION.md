# uBO 官方解析器本地校验

使用 `gorhill/uBlock` 官方发布 **1.78.2** 源码中的 `src/js/static-filtering-parser.js`，实例化 `AstFilterParser`，按与 uBO 过滤器编辑器 linter 相同的标志解析最终 `split-rules/ubo.txt`：

以下数字是 2026-12-25 本地一次刷新的结果；上游列表每天变化，后续每次以 `build_report.json` 与 `ubo_local_validation_report.json` 的当次数字为准。

- 同时检查 Firefox 与 Chromium MV2 启用的规则（解析 `!#if env_firefox` / `!#if env_chromium`）。
- 选项：`interactive: true`、`trustedSource: true`、`nativeCssHas: true`。
- Firefox：`canFilterResponseBody: true`；Chromium MV2：`canFilterResponseBody: false`。
- 只有 `hasError()` 或 `isUnsupported()` 记为失败；不把普通非最优提示算成错误。

## 清理前

| 启用集合 | 有效输入规则 | uBO 解析失败 |
|---|---:|---:|
| Firefox | 189,568 | 402 |
| Chromium MV2 | 189,597 | 579 |

失败构成：

- Firefox 真正拒绝 **402 条**：其中 55 条是成对规则（54 条带 AdGuard-only 选项组合，uBO 侧拒绝但 AdGuard 侧仍保留；另 1 条为其他选择器错误，同样保留 AdGuard 侧），347 条非成对规则。非成对规则按首个特征归类：`:upward()` 264、伪元素 `:before/:after` 加 `:style` 等 37、`:matches-property` 17、`:xpath` 7、`:contains` 6、`:abp-contains` 1、其他 1，加上已确认不支持的 `:-abp-properties()` 14 条。
- Chromium 另外有 **177 条** `##^` HTML 过滤规则，Firefox 可用但 Chromium MV2 的 `canFilterResponseBody` 不可用。
- 转换器损坏的 1 条 uBO 原生规则改用原始写法恢复（两个 profile 各记 1 次）：`yandex.*#@#+js(aopr, Object.prototype.renderDirect):matches-path(...)`。

## 清理后

| 启用集合 | 规则数 | 解析失败 |
|---|---:|---:|
| Firefox（公共 + Firefox-only） | 189,166 | **0** |
| Chromium MV2（公共 + Chromium-only） | 189,018 | **0** |

- 最终文件（本次重建）：公共 188,662 + `!#if env_firefox` 504 + `!#if env_chromium` 356 = 189,522 条规则。
- 402 条 uBO 不可用规则：347 条非成对规则进入 `split-rules/quarantine.txt`；55 条成对规则的 uBO 侧删除但 AdGuard 侧保留。
- 177 条 HTML 过滤规则只存在于 Firefox 条件块，不再在 Chromium 中触发 capability 警告。
- 隔离区现有 1,660 条：1,311 条 AdGuard scriptlet 名称未解析 + 14 条 `:-abp-properties()` + 333 条其他 uBO 解析器拒绝 + 2 条 agtree 无效原始规则（其中 14+333 与解析器拒绝统计中的非成对部分一致）。

## 复跑

```powershell
# UBO_SRC 指向官方 gorhill/uBlock 1.78.2 源码根目录
$env:UBO_SRC = "C:\path\to\uBlock-1.78.2"
$env:UBO_LABEL = "1.78.2"
node split-audit/validate_ubo_local.mjs
```

工作流会拉取固定 tag `1.78.2` 到被忽略的 `_ubo_src/`，`build_split.mjs` 内置同样校验并自动清理/分流，最后再独立运行本脚本复核；不通过则退出非 0、不提交。

完整逐条失败原因在 `split-rules/build_report.json` 的 `ubo_validation.rejected_rules`；清理前的错误分类来自本次本地实验，清理后的结果写入 `split-audit/ubo_local_validation_report.json`。
