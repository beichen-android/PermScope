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
