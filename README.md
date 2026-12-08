# PermScope

手机端的应用权限与 Native 二进制安全审计工具：纯 Kotlin、零第三方依赖、零 root、零联网权限。
在一台普通 Android 手机上完成过去需要 PC + checksec / readelf 才能做的 .so 编译防护审计，
并把结果导出成结构化报告，供大模型批量分析。

## 功能

### 1. 全机权限审计
- 列出每个应用声明的权限与实际授予状态，危险级别以系统 `PermissionInfo` 为准。
- 透明规则评分（见下），每一分都能对应到具体权限，可复核。

### 2. 高危特权占用
- 无障碍服务、通知读取、设备管理器：读取系统启用列表，标注「已开启」。
- 悬浮窗、用量访问、安装未知应用、修改系统设置：标注「声明」。
  这些 AppOps 激活状态普通应用无权核实，工具不虚构状态。

### 3. Native 库安全审计（核心）
自研 ELF 解析器，直接读取已安装应用 APK（含 split APK）中的 `lib/**/*.so`，
无需解压到磁盘，逐个输出 checksec 风格的安全矩阵：

| 检测项 | 数据来源 |
| --- | --- |
| PIE / DSO / No PIE | `e_type` + 动态段 `DT_FLAGS_1` 的 `DF_1_PIE` |
| Full / Partial / No RELRO | `PT_GNU_RELRO` 段 + `DF_BIND_NOW` / `DF_1_NOW` |
| NX 栈 | `PT_GNU_STACK` 段可执行标志 |
| Stack Canary | `__stack_chk_fail` / `__stack_chk_guard` 符号引用 |
| Fortify Source | `__memcpy_chk` 等 `*_chk` 符号引用 |
| strip / 调试信息 | 节头中 `.symtab` / `.debug*` |
| RWX 加载段 | `PT_LOAD` 段同时可写可执行 |
| 16KB 页对齐 | 所有 `PT_LOAD` 的 `p_align` ≥ 16384；Android 15+ 16KB 页设备与 Google Play 2025-11 起的强制适配项 |
| BTI / PAC | `PT_GNU_PROPERTY` / `PT_NOTE` 中的 GNU property（AArch64 `FEATURE_1_AND` 位） |
| Sanitizer 残留 | `__asan_init` / `__hwasan_init` / `__tsan_init` / `__ubsan_*` 符号，发布包不应携带 |
| CFI | `__cfi_check` / `__cfi_slowpath` 符号 |
| 依赖库 / SONAME / RPATH | 动态段 `DT_NEEDED` / `DT_SONAME` / `DT_RPATH` / `DT_RUNPATH` |
| 危险符号 | `system`、`popen`、`exec*`、`gets`、`strcpy`、`sprintf`、`mprotect` 等 |
| 动态加载痕迹 | `dlopen`、`dlsym`、`android_dlopen_ext` |

单库读取上限 32MB，超限跳过并记录，避免超大库撑爆内存。

### 4. 报告导出与大模型分析工作流
- 一键导出 JSON（程序 / 大模型分析）与 Markdown（阅读）到 `Download/PermScope/`。
- JSON 内含每个 so 的完整安全矩阵，配套提示词见 [docs/llm-prompt.md](docs/llm-prompt.md)，
  可直接把报告交给大模型做批量风险解读与修复建议。

## 构建

- Android Studio（最新稳定版）或手机端 Android Code Studio / AndroidIDE。
- minSdk 29（Android 10），targetSdk 34，Kotlin 2.1 + Jetpack Compose（Material 3）。

```bash
./gradlew assembleDebug
# 产物：app/build/outputs/apk/debug/app-debug.apk
```

## 使用

1. 打开应用自动开始权限扫描；点右上角刷新可重扫。
2. 「应用清单」页支持搜索与高风险 / 含特权过滤，点击卡片展开权限明细。
3. 卡片内点「扫描该应用 .so 安全特性」执行 Native 审计。
4. 右上角导出 JSON / Markdown 报告；Native 结果会并入报告。

## 权限评分规则

| 规则 | 分值 |
| --- | --- |
| 已授权危险权限 | 每项 +6 |
| 声明但未授权危险权限 | 每项 +1 |
| 已激活特权（无障碍 / 通知读取 / 设备管理器） | 每项 +25 |
| 声明特权能力（悬浮窗 / 用量访问 / 安装未知应用 / 修改系统设置） | 每项 +8 |

总分封顶 100，≥ 40 记为高风险。评分是审计排序线索，不是对应用善恶的定论。

## 方法学与限制

- 符号检测基于字符串表项边界匹配（前一字节 NUL、符号后 NUL），属启发式方法；
  字符串常量巧合可能造成误报，内联优化可能造成漏报。
- `NX = Unknown` 表示缺失 `GNU_STACK` 段，不等同于栈可执行。
- 普通应用无法读取他方 AppOps 激活状态，相关特权仅展示「声明」。
- 本工具为静态审计，不运行目标代码，不修改任何系统状态。

## 权限与隐私

- 仅声明 `QUERY_ALL_PACKAGES` 用于读取本机已安装应用清单。
- 不申请联网权限，全部数据留在本机；报告仅在用户主动导出时写入下载目录。

## Roadmap

- [ ] Shizuku 接入：AppOps 级别的权限调度与批量收紧
- [ ] 全量 Native 批量扫描与历史对比基线
- [ ] 导出报告 Diff：版本升级前后权限 / 防护特性变化

## AI 辅助开发声明

本项目开发过程中使用了书生·端砚（Intern InkStone）平台的大模型辅助编程，
Native 审计报告的分析工作流同样面向大模型批量处理设计。

## License

[Apache-2.0](LICENSE) © 2026 beichen
