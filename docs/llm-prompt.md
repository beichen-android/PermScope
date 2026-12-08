# 用大模型批量分析 PermScope 报告

PermScope 导出的 JSON 是为大模型批量分析设计的结构化输入。
以下流程在书生·端砚（Intern InkStone）或任意支持长上下文的模型上均可复现。

## 步骤

1. 在 PermScope 中完成权限扫描，并对目标应用执行 Native 库扫描。
2. 导出 JSON 报告（`Download/PermScope/permscope-*.json`）。
3. 把报告全文（或按 `apps` / `nativeAudits` 切分后的片段）连同下方提示词发给模型。
4. 让模型输出风险解读、修复建议与优先级，结果可存回本目录作为分析样例。

## 提示词模板

```text
你是一名 Android  Native 安全审计专家。下面是 PermScope 工具在一台真实设备上
静态解析生成的 JSON 报告，包含：
- apps[]：每个应用的权限声明、授予状态、特权占用与风险分；
- nativeAudits[].libraries[]：每个 .so 的 ELF 安全矩阵
  （pie / relro / nxStack / stackCanary / fortifySource / rweSegmentCount /
   neededLibraries / rpathEntries / riskySymbols / dynamicLoadingSymbols / findings）。

请完成：
1. 按风险从高到低列出最需要关注的 5 个「应用 / 库」组合，说明依据（引用具体字段值）。
2. 对存在以下任一情况的库单独解释攻击场景：
   rweSegmentCount > 0、relro = "No RELRO"、nxStack = "Disabled"、
   riskySymbols 含 system/popen、rpathEntries 非空。
3. 给出对应的编译期修复建议（NDK 编译与链接 flags），并标注每条建议解决哪个字段的问题。
4. 指出报告中哪些结论属于启发式检测，需要人工复核，以及复核方法（如 readelf/objdump 命令）。
5. 输出格式：先给结论摘要（10 行以内），再给明细表格，最后给修复清单。
```

## 修复 flags 速查（供模型与人工参考）

| 问题字段 | 修复方式 |
| --- | --- |
| `pie = No PIE` | 编译 `-fPIE`，链接 `-pie` |
| `relro = Partial RELRO` | 链接追加 `-Wl,-z,now`（配合已有 `-Wl,-z,relro`） |
| `relro = No RELRO` | 链接 `-Wl,-z,relro -Wl,-z,now` |
| `nxStack = Disabled` | 链接 `-Wl,-z,noexecstack`，检查汇编源是否缺少 `.note.GNU-stack` |
| `stackCanary = false` | 编译 `-fstack-protector-strong` |
| `fortifySource = false` | 编译 `-D_FORTIFY_SOURCE=2`（需优化级别 `-O1` 及以上） |
| `stripped = false` / `hasDebugInfo = true` | 发布构建 `strip` 或分离 debug symbol |
| `rweSegmentCount > 0` | 排查自定义 section flags / 内联汇编，消除同时可写可执行的段 |
| `supports16kPages = false` | NDK r28+ 默认按 16KB 链接；旧 NDK 链接 `-Wl,-z,max-page-size=16384`，并重新用 `zipalign -P 16384` 对齐 APK |
| `bti = false`（AArch64） | 编译 `-mbranch-protection=bti`，需 ARMv8.5+ 目标 |
| `pac = false`（AArch64） | 编译 `-mbranch-protection=pac-ret`（或 `standard` 同时开启 BTI+PAC） |
| `sanitizer` 非空 | 发布构建移除 `-fsanitize=address/hwaddress` 等插桩 flag，Sanitizer 构建仅用于测试 |
