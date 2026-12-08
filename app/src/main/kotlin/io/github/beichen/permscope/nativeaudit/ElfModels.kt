package io.github.beichen.permscope.nativeaudit

/**
 * 单个 .so 的 Native 安全审计结果。
 * 所有字段均由 ELF 字节解析或符号扫描得出，无法确定的项显式标注，不臆测。
 */
data class ElfSecurityReport(
    val libraryName: String,
    val sizeBytes: Long,
    val elfClass: String,
    val architecture: String,
    val fileType: String,
    /** PIE / DSO / No PIE / Unknown */
    val pie: String,
    /** Full RELRO / Partial RELRO / No RELRO / Unknown */
    val relro: String,
    /** Enabled / Disabled / Unknown（缺失 GNU_STACK 段） */
    val nxStack: String,
    val stackCanary: Boolean,
    val fortifySource: Boolean,
    /** true=已 strip；false=保留 .symtab；null=无节头无法判断 */
    val stripped: Boolean?,
    val hasDebugInfo: Boolean,
    val rweSegmentCount: Int,
    /** 所有 PT_LOAD 段中的最大页对齐（字节）。 */
    val maxLoadAlignment: Long,
    /** 全部加载段按 16KB 及以上对齐，满足 Android 15+ 16KB 页设备要求。 */
    val supports16kPages: Boolean,
    /** ARM BTI 分支目标识别，来自 GNU property note。 */
    val bti: Boolean,
    /** ARM PAC 指针认证，来自 GNU property note。 */
    val pac: Boolean,
    /** LLVM CFI 控制流完整性符号。 */
    val cfi: Boolean,
    /** 检测到的 sanitizer 插桩（ASan/HWASan/TSan/UBSan），无则 null。 */
    val sanitizer: String?,
    val soname: String?,
    val neededLibraries: List<String>,
    val rpathEntries: List<String>,
    val riskySymbols: List<String>,
    val dynamicLoadingSymbols: List<String>,
    val findings: List<String>,
    val parseError: String? = null,
) {
    val hasRwxSegment: Boolean get() = rweSegmentCount > 0
}

/** 单个应用全部 Native 库的审计结果。 */
data class AppNativeAudit(
    val packageName: String,
    val scannedAt: Long,
    val libraries: List<ElfSecurityReport>,
    val issues: List<String>,
) {
    val rwxLibraries: List<ElfSecurityReport> get() = libraries.filter { it.hasRwxSegment }
    val noRelroLibraries: List<ElfSecurityReport> get() = libraries.filter { it.relro == "No RELRO" }
    val nxDisabledLibraries: List<ElfSecurityReport> get() = libraries.filter { it.nxStack == "Disabled" }
    val riskySymbolLibraries: List<ElfSecurityReport> get() = libraries.filter { it.riskySymbols.isNotEmpty() }
}
