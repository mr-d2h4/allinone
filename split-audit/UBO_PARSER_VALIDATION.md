# uBO 官方解析器本地校验

使用 `gorhill/uBlock` 官方发布源码中的 `src/js/static-filtering-parser.js`，实例化 `AstFilterParser`，按与 uBO 过滤器编辑器 linter 相同的标志解析最终 `split-rules/ubo.txt`。下面记录的是 2026-12-25 首次实验；当时最新稳定版是 1.78.2，现在工作流每次动态解析最新稳定 release，标签记录在 `automation/ubo-parser.json`。

以下数字是当时一次刷新的历史结果；上游列表和 uBO 版本都会变化，每次以 `build_report.json` 与 `ubo_local_validation_report.json` 的当次数字为准。

- 同时检查 Firefox 与 Chromium MV2 启用的规则（解析 `!#if env_firefox` / `!#if env_chromium`）。
- 选项：`interactive: true`、`trustedSource: true`、`nativeCssHas: true`。
- Firefox：`canFilterResponseBody: true`；Chromium MV2：`canFilterResponseBody: false`。
- 只有 `hasError()` 或 `isUnsupported()` 记为失败；不把普通非最优提示算成错误。

## 自动修正前

| 启用集合 | 有效输入规则 | uBO 解析失败 |
|---|---:|---:|
| Firefox | 189,568 | 402 |
| Chromium MV2 | 189,597 | 579 |

失败构成：

- Firefox 解析器拒绝 **402 条**：348 条是一般 cosmetic/语法错误 `AST_ERROR_0`，54 条是 `AST_ERROR_OPTION_UNKNOWN`。这批规则**不是**因为 uBO 不支持这些过程式操作符本身。
- uBO 1.78.2 解析器实测接受的写法包括 `:upward(2)`、`:upward(.foo)`、`:has-text(...)`、`:contains(...)`、`:matches-prop(...)`、`:xpath(//...)`、`::after` 等。被拒绝的是具体行里的写法错误，例如：`:upward()` 缺少必需的参数、`:matches-property(...)` 不是 uBO 的操作符名（应为 `:matches-prop(...)`）、单个冒号的 `:before`／`:after`（应使用 `::before`／`::after`），以及部分以 `.//*` 开头导致解析器报 `")" is expected` 的 `:xpath(...)` 写法等。
- 402 条中 55 条是成对规则（54 条带 AdGuard-only 选项组合；另 1 条为其他选择器错误），uBO 侧拒绝但 AdGuard 侧仍保留；其余 347 条非成对规则中，解析器接受候选修正的 68 条自动修正保留，余下 279 条进入隔离区（其中 14 条解析器的明确消息是 `-abp-properties is not supported`）。
- Chromium 另外有 **177 条** `##^` HTML 过滤规则：Firefox 接受，但 Chromium MV2 的 `canFilterResponseBody` 不可用。这些规则只移到 Firefox 条件块，并未当作永久无效规则隔离。
- 转换器损坏的 1 条 uBO 原生规则改用原始写法恢复（两个 profile 各记 1 次）：`yandex.*#@#+js(aopr, Object.prototype.renderDirect):matches-path(...)`。

## 自动修正（68 条）

候选修正仅应用于官方解析器已经拒绝的规则；每一条修正后的写法必须再次被对应 profile 的官方解析器接受才会保留，否则继续进入隔离区。修正明细在 `build_report.json` 的 `ubo_validation.auto_repairs`。

| 修正 | 条数 |
|---|---:|
| `:matches-property(...)` → `:matches-prop(...)` | 17 |
| 伪元素单冒号 `:before`／`:after` → `::before`／`::after` | 37 |
| `:xpath(...)` 参数加引号，解决解析器对含 `//*` 的表达式报错 | 7 |
| `:contains(...)`／`:has-text(...)` 参数加引号，解决参数里撇号导致的解析错误 | 6 |
| `:abp-contains(...)` → `:-abp-contains(...)`，并把分隔符改为 `#?#` | 1 |
| 合计 | **68** |

这些是语法层归一化，仍未在真实页面逐条验证语义等价。不能可靠自动推断的 279 条没有被改写：264 条是无参数的 `:upward()`（uBO 与 AdGuard 文档都要求必须提供祖先距离或选择器，无法知道原意）、14 条 `:-abp-properties()`，以及 1 条 uBO 解析器不接受的嵌套 `:is(...:has(...))` 组合。

另外，对最初的 402 条拒绝规则逐条再次调用 `agtree.RuleConverter.convertToUbo` 做了对照实验：388 条输出完全不变；14 条发生变化的都是把 `:-abp-properties()` 规则的 `#?#` 又降回 `##`，仍然被 uBO 拒绝。二次转换救回 **0 条**。这些规则原本就已经过 `convertToUbo` 进入候选集，二次转换不能替代上面的确定性修正和隔离。

## 清理后

| 启用集合 | 规则数 | 解析失败 |
|---|---:|---:|
| Firefox（公共 + Firefox-only） | 189,234 | **0** |
| Chromium MV2（公共 + Chromium-only） | 189,086 | **0** |

- 最终文件（本次重建）：公共 188,730 + `!#if env_firefox` 504 + `!#if env_chromium` 356 = 189,590 条规则。
- 自动修正保留 **68 条**；无法安全自动修正的 279 条非成对规则进入 `split-rules/quarantine.txt`；55 条成对规则的 uBO 侧删除但 AdGuard 侧保留。
- 177 条 HTML 过滤规则只存在于 Firefox 条件块，不再在 Chromium 中触发 capability 警告。
- 隔离区现有 1,592 条：1,311 条 AdGuard scriptlet 名称未解析 + 14 条 `:-abp-properties()` + 265 条其他 uBO 解析器拒绝 + 2 条 agtree 无效原始规则（14+265 即上述 279 条）。

## 复跑

```powershell
node automation/prepare_ubo_parser.mjs
node split-audit/validate_ubo_local.mjs
```

工作流从 GitHub 最新稳定 release 动态取得 tag 和源码，解压到被忽略的 `_ubo_src/` 并把实际 tag 写入 `automation/ubo-parser.json`。`build_split.mjs` 内置同样校验并自动清理/分流，最后再独立运行本脚本复核；版本不写死在脚本或 YAML 中，不通过则退出非 0、不提交。

完整逐条失败原因在 `split-rules/build_report.json` 的 `ubo_validation.rejected_rules`；清理前的错误分类来自本次本地实验，清理后的结果写入 `split-audit/ubo_local_validation_report.json`。
