# 隔离区 ABP snippet 是否已被现有可用规则覆盖

对象：[quarantine.txt](quarantine.txt) 中 1,310 条 `scriptlet('abp-…')`。  
对照：第二轮 [ubo.txt](ubo.txt) 与 [adguard-windows.txt](adguard-windows.txt) 中实际可加载的规则。  
方法：用 agtree 解析 scriptlet 的域名集合、名称、参数序列；先找同域名范围且参数完全一致的 `##+js(...)`／`#%#//scriptlet(...)`，再按名称家族检查 AdGuard 候选名和 uBO 过渡写法。没有把“同域名还有别的隐藏规则”直接算作语义替代。

## 可确认的直接替代

**只有 1 条：**

```text
隔离：sofaflix.icu#%#//scriptlet('abp-prevent-window-open', '_blank')
现有：sofaflix.icu##+js(nowoif, _blank)
```

其余 **1,309 条**没有找到同域名范围、同参数序列的现成可用 scriptlet 替代。

## 同域有其它规则不等于覆盖

- 1,041／1,310 条在同一域名范围另有至少一条可用规则（uBO 919、AdGuard 754，有重叠）。这些多为普通元素隐藏、网络阻断或别的脚本，作用点和参数不同。
- 有 811 条同域范围另有可用 scriptlet，但**参数完全一致的不同名称 scriptlet 只有上述 1 条**。
- 按 5 个有 AdGuard 同名候选的 `abp-*`（如 `abp-replace-argument` → `trusted-replace-argument`）逐条比：同一域名上即使已有同名候选规则，参数也没有一条相同，不能直接说这条已经被替代。
- `hide-if-matches-xpath` 的 464 条没有找到同域同 XPath 的可用 `:xpath()` 规则；XPath 字符串出现在其它站点或其它脚本的参数里，只是文本重复，不能算覆盖。`hide-if-contains`、`json-override` 等同样只找到无关的同名参数词，不是等价替代。

## 结论

这批隔离规则**没有被现有可用规则实质取代**。除了 `sofaflix.icu` 那 1 条可确认由 `nowoif` 覆盖外，其余仍属于未覆盖能力；是否人工改写为 AdGuard/uBO 原生规则，应按站点价值单独决定，不能当作已覆盖直接删掉。
