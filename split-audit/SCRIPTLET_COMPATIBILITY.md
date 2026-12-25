# uBO → AdGuard scriptlet 支持差异检查

检查对象：86 份原始快照中未被注释的 `##+js(...)` / `#@#+js(...)` 调用。先对原始文本精确去重，再用 agtree 5.0.1 `RuleParser`、`RuleConverter.convertToAdg`、`RuleGenerator` 转换；随后用 AdGuard `@adguard/scriptlets` 3.0.1 的实际 `getScriptletFunction()` 解析生成的名称，而不是只看 agtree 的兼容表。

## 总量

| 项目 | 数量 |
|---|---:|
| `+js` 出现次数 | 16,616 |
| 去重后的原始规则 | 16,530 |
| 原始 scriptlet 名称 | 103 |
| agtree 转换抛错 | 1 |
| 转成 `ubo-*` 调用的唯一规则 | 16,497 |
| 保持原名未加 `ubo-` 前缀 | 33（2 个名称：`json-prune-fetch-response` 18、`json-prune-xhr-response` 15） |
| 生成了名称但 AdGuard runtime 解析不到 | **37 个名称，2,416 条唯一原始规则** |

## 严重差异：转换器生成了 AdGuard 没有注册的名称

- 37 个未解析名称里，**23 个是 `ubo-trusted-*`，影响 2,299 条**；例如 `ubo-trusted-set-cookie`（970）、`ubo-trusted-click-element`（919）、`ubo-trusted-set-local-storage-item`（183）。
- 其余 14 个是普通名称：`ubo-rpnt`、`ubo-google-ima`、`ubo-nobab`、`ubo-jsonl-edit-xhr-response`、`ubo-prevent-addEventListener`、`ubo-json-edit-fetch-request`、`ubo-brave-video-bg-play`、`ubo-brave-video-bg-play-update`、`ubo-prevent-setInterval`、`ubo-alert-buster`、`ubo-prevent-setTimeout`、`ubo-proxy-apply-config`、`ubo-edit-object-on-setter`、`ubo-fingerprint2`，合计 117 条。
- 这不只是“uBO 独有”：例如 `trusted-click-element` 本身在 AdGuard runtime 有实现，但转换器给出的 `ubo-trusted-click-element` 别名解析不到；`rpnt` 的 AG 等价名可能是 `remove-node-text`，但转换结果 `ubo-rpnt` 也不存在。
- 另有反例说明 agtree 兼容表本身不可靠：`ubo-prevent-fetch` 在 agtree 表里未列，但 AdGuard scriptlets 3.0.1 runtime 实际可解析。因此必须以实际 runtime 解析结果为准，不能只看表。

这些规则不能直接放进 AdGuard 成品：**应当保留原始 uBO 规则归 uBO，或人工映射到 AdGuard 真实存在的等价 scriptlet 后逐参数验证。** 不能把转换后的 `ubo-*` 名字原样交付。

## 隐式参数丢失

agtree 对 4 条 `+js(json-prune-fetch-response, …, /ajax/)` 打印了：

```text
Dropped unknown extra args for json-prune-fetch-response.js: /ajax/
```

实例：

```adblock
IN : www.pixiv.net##+js(json-prune-fetch-response, "$..['body','data','illusts','popular','userIllusts','works'].*[?.aiType==2]", propsToMatch, /ajax/)
OUT: www.pixiv.net#%#//scriptlet('json-prune-fetch-response', '$..[\'body\',\'data\',\'illusts\',\'popular\',\'userIllusts\',\'works\'].*[?.aiType==2]', 'propsToMatch')
```

函数名在 AdGuard 存在，但尾部 `/ajax/` 参数被丢掉，行为不再是原 uBO 规则。这类同名但参数签名不同的规则也不能仅凭“函数存在”判为等价；至少这 4 条应留 uBO 或重新验证／改写参数。

## 其余注意事项

- 1 条 `aopr` 转换抛错（规则同时带过程式修饰符），应原样归 uBO。
- 其余名称能被 AdGuard runtime 解析，只证明**能装载**，不证明参数默认值、正则语法、返回值或执行时机逐项等价。上线前仍需做代表性规则的差分测试。
- uBO 的 `+js` 名称存在大量别名（如 `aoc`/`acs`/`acis`），agtree 按名称展开后的可用性必须用 AdGuard runtime 再校验；`trusted-*` 还有来源可信要求，不能自动降级成同名非 trusted 脚本。

证据：[scriptlet_compatibility_report.json](scriptlet_compatibility_report.json)、[agtree-scriptlet-warnings.log](agtree-scriptlet-warnings.log)。
