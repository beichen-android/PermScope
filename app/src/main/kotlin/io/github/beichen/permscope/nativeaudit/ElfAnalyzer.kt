package io.github.beichen.permscope.nativeaudit

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * 零依赖 ELF 安全分析器，在手机上实现 checksec 风格检测。
 *
 * 解析 ELF32/ELF64 头、程序头、动态段与节头，输出编译防护矩阵；
 * 符号检测基于字符串表项边界匹配（前一字节为 NUL、符号后以 NUL 结尾），
 * 属于启发式方法，结论供审计参考。
 */
object ElfAnalyzer {

    private const val PT_LOAD = 1
    private const val PT_DYNAMIC = 2
    private const val PT_GNU_STACK = 0x6474e551L
    private const val PT_GNU_RELRO = 0x6474e552L
    private const val PT_NOTE = 4L
    private const val PT_GNU_PROPERTY = 0x6474e553L

    private const val PF_X = 1
    private const val PF_W = 2

    private const val DT_NULL = 0L
    private const val DT_NEEDED = 1L
    private const val DT_STRTAB = 5L
    private const val DT_SONAME = 14L
    private const val DT_RPATH = 15L
    private const val DT_RUNPATH = 29L
    private const val DT_FLAGS = 30L
    private const val DT_FLAGS_1 = 0x6ffffffbL

    private const val DF_BIND_NOW = 0x8L
    private const val DF_1_NOW = 0x1L
    private const val DF_1_PIE = 0x08000000L

    private const val ET_EXEC = 2
    private const val ET_DYN = 3

    private const val MAX_PROGRAM_HEADERS = 512
    private const val MAX_SECTION_HEADERS = 4096
    private const val MAX_DYNAMIC_ENTRIES = 1024

    private val STACK_CANARY_SYMBOLS = setOf("__stack_chk_fail", "__stack_chk_guard")
    private val FORTIFY_SYMBOLS = setOf(
        "__memcpy_chk", "__memmove_chk", "__memset_chk", "__strcpy_chk", "__strncpy_chk",
        "__strcat_chk", "__strncat_chk", "__sprintf_chk", "__snprintf_chk", "__vsprintf_chk",
        "__vsnprintf_chk", "__strlen_chk", "__strlcpy_chk", "__strlcat_chk",
    )
    private val RISKY_SYMBOLS = setOf(
        "system", "popen", "execve", "execl", "execlp", "execle", "execvp", "execvpe",
        "gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf", "realpath",
        "mprotect", "ptrace",
    )
    private val DYNAMIC_LOADING_SYMBOLS = setOf("dlopen", "dlsym", "dlvsym", "android_dlopen_ext")
    private val SANITIZER_SYMBOLS = mapOf(
        "__asan_init" to "ASan",
        "__hwasan_init" to "HWASan",
        "__tsan_init" to "TSan",
        "__ubsan_handle_add_overflow" to "UBSan",
    )
    private val CFI_SYMBOLS = setOf("__cfi_check", "__cfi_slowpath")

    private data class ProgramHeader(
        val type: Long,
        val flags: Int,
        val offset: Long,
        val vaddr: Long,
        val fileSize: Long,
        val align: Long,
    )

    private data class SectionHeader(val nameOffset: Int, val offset: Long, val size: Long)

    fun analyze(libraryName: String, bytes: ByteArray): ElfSecurityReport {
        return runCatching { parse(libraryName, bytes) }.getOrElse { error ->
            ElfSecurityReport(
                libraryName = libraryName,
                sizeBytes = bytes.size.toLong(),
                elfClass = "Unknown",
                architecture = "Unknown",
                fileType = "Unknown",
                pie = "Unknown",
                relro = "Unknown",
                nxStack = "Unknown",
                stackCanary = false,
                fortifySource = false,
                stripped = null,
                hasDebugInfo = false,
                rweSegmentCount = 0,
                maxLoadAlignment = 0L,
                supports16kPages = false,
                bti = false,
                pac = false,
                cfi = false,
                sanitizer = null,
                soname = null,
                neededLibraries = emptyList(),
                rpathEntries = emptyList(),
                riskySymbols = emptyList(),
                dynamicLoadingSymbols = emptyList(),
                findings = emptyList(),
                parseError = error.message ?: error.javaClass.simpleName,
            )
        }
    }

    private fun parse(libraryName: String, bytes: ByteArray): ElfSecurityReport {
        require(bytes.size >= 64) { "文件过小，不是有效 ELF" }
        require(
            bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte() &&
                bytes[2] == 'L'.code.toByte() && bytes[3] == 'F'.code.toByte(),
        ) { "ELF 魔数不匹配" }

        val is64 = when (bytes[4].toInt()) {
            1 -> false
            2 -> true
            else -> throw IllegalArgumentException("未知 ELF 类别：${bytes[4]}")
        }
        val littleEndian = when (bytes[5].toInt()) {
            1 -> true
            2 -> false
            else -> throw IllegalArgumentException("未知字节序：${bytes[5]}")
        }
        val buffer = ByteBuffer.wrap(bytes).order(
            if (littleEndian) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN,
        )

        fun u16(offset: Int): Int = buffer.getShort(offset).toInt() and 0xffff
        fun u32(offset: Int): Long = buffer.getInt(offset).toLong() and 0xffffffffL
        fun addr(offset: Int): Long = if (is64) buffer.getLong(offset) else u32(offset)

        val eType = u16(16)
        val eMachine = u16(18)
        val phoff = addr(if (is64) 32 else 28).toInt()
        val shoff = addr(if (is64) 40 else 32).toInt()
        val phentsize = u16(if (is64) 54 else 42)
        val phnum = u16(if (is64) 56 else 44).coerceAtMost(MAX_PROGRAM_HEADERS)
        val shentsize = u16(if (is64) 58 else 46)
        val shnum = u16(if (is64) 60 else 48)
        val shstrndx = u16(if (is64) 62 else 50)

        // ---- 程序头 ----
        val programHeaders = (0 until phnum).map { index ->
            val base = phoff + index * phentsize
            if (is64) {
                ProgramHeader(
                    type = u32(base),
                    flags = buffer.getInt(base + 4),
                    offset = addr(base + 8),
                    vaddr = addr(base + 16),
                    fileSize = addr(base + 32),
                    align = addr(base + 48),
                )
            } else {
                ProgramHeader(
                    type = u32(base),
                    flags = buffer.getInt(base + 24),
                    offset = u32(base + 4),
                    vaddr = u32(base + 8),
                    fileSize = u32(base + 16),
                    align = u32(base + 28),
                )
            }
        }
        val loadSegments = programHeaders.filter { it.type == PT_LOAD.toLong() }
        val gnuStack = programHeaders.firstOrNull { it.type == PT_GNU_STACK }
        val hasRelroSegment = programHeaders.any { it.type == PT_GNU_RELRO }
        val rweSegmentCount = loadSegments.count {
            (it.flags and PF_W) != 0 && (it.flags and PF_X) != 0
        }

        // ---- 动态段 ----
        val neededOffsets = mutableListOf<Long>()
        var sonameOffset: Long? = null
        var strtabVaddr: Long? = null
        var dynamicFlags = 0L
        var dynamicFlags1 = 0L
        val rpathOffsets = mutableListOf<Long>()

        programHeaders.firstOrNull { it.type == PT_DYNAMIC.toLong() }?.let { dynamic ->
            val entrySize = if (is64) 16 else 8
            val count = (dynamic.fileSize / entrySize).toInt().coerceIn(0, MAX_DYNAMIC_ENTRIES)
            for (index in 0 until count) {
                val base = (dynamic.offset + index * entrySize).toInt()
                val tag = addr(base)
                val value = addr(base + if (is64) 8 else 4)
                if (tag == DT_NULL) break
                when (tag) {
                    DT_NEEDED -> neededOffsets += value
                    DT_STRTAB -> strtabVaddr = value
                    DT_SONAME -> sonameOffset = value
                    DT_RPATH, DT_RUNPATH -> rpathOffsets += value
                    DT_FLAGS -> dynamicFlags = value
                    DT_FLAGS_1 -> dynamicFlags1 = value
                }
            }
        }

        fun vaddrToOffset(vaddr: Long): Long? =
            loadSegments.firstOrNull { vaddr >= it.vaddr && vaddr < it.vaddr + it.fileSize }
                ?.let { it.offset + (vaddr - it.vaddr) }

        fun cString(offset: Long): String {
            require(offset >= 0 && offset < bytes.size) { "字符串表偏移越界" }
            val start = offset.toInt()
            var end = start
            while (end < bytes.size && bytes[end] != 0.toByte()) end++
            return String(bytes, start, end - start, Charsets.UTF_8)
        }

        val strtabOffset = strtabVaddr?.let { vaddrToOffset(it) }
        val neededLibraries = neededOffsets.map { offset ->
            strtabOffset?.let { runCatching { cString(it + offset) }.getOrNull() } ?: "?"
        }
        val soname = sonameOffset?.let { offset ->
            strtabOffset?.let { runCatching { cString(it + offset) }.getOrNull() }
        }
        val rpathEntries = rpathOffsets.mapNotNull { offset ->
            strtabOffset?.let { runCatching { cString(it + offset) }.getOrNull() }
        }

        // ---- 节头：strip 与调试信息 ----
        var stripped: Boolean? = null
        var hasDebugInfo = false
        if (shoff > 0 && shnum > 0 && shnum <= MAX_SECTION_HEADERS && shstrndx < shnum) {
            fun sectionAt(index: Int): SectionHeader {
                val base = shoff + index * shentsize
                return SectionHeader(
                    nameOffset = buffer.getInt(base),
                    offset = addr(base + if (is64) 24 else 16),
                    size = addr(base + if (is64) 32 else 20),
                )
            }
            val shstrtab = sectionAt(shstrndx)
            val sectionNames = (0 until shnum).map { index ->
                val section = sectionAt(index)
                runCatching { cString(shstrtab.offset + section.nameOffset.toLong()) }
                    .getOrDefault("")
            }
            stripped = !sectionNames.contains(".symtab")
            hasDebugInfo = sectionNames.any { it.startsWith(".debug") }
        }

        // ---- 16KB 页对齐与 GNU property（BTI / PAC） ----
        val maxLoadAlignment = loadSegments.maxOfOrNull { it.align } ?: 0L
        val supports16kPages = loadSegments.isNotEmpty() && loadSegments.all { it.align >= 16384 }
        val gnuFeatures = runCatching {
            parseGnuProperties(programHeaders, buffer, is64)
        }.getOrDefault(emptySet())

        // ---- 符号扫描 ----
        val allSymbols = STACK_CANARY_SYMBOLS + FORTIFY_SYMBOLS + RISKY_SYMBOLS +
            DYNAMIC_LOADING_SYMBOLS + SANITIZER_SYMBOLS.keys + CFI_SYMBOLS
        val foundSymbols = SymbolScanner.scan(bytes, allSymbols)

        // ---- 防护特性判定 ----
        val pie = when {
            eType == ET_DYN && (dynamicFlags1 and DF_1_PIE) != 0L -> "PIE"
            eType == ET_DYN -> "DSO"
            eType == ET_EXEC -> "No PIE"
            else -> "Unknown"
        }
        val bindNow = (dynamicFlags and DF_BIND_NOW) != 0L || (dynamicFlags1 and DF_1_NOW) != 0L
        val relro = when {
            hasRelroSegment && bindNow -> "Full RELRO"
            hasRelroSegment -> "Partial RELRO"
            else -> "No RELRO"
        }
        val nxStack = when {
            gnuStack == null -> "Unknown"
            (gnuStack.flags and PF_X) != 0 -> "Disabled"
            else -> "Enabled"
        }

        val findings = mutableListOf<String>()
        if (rweSegmentCount > 0) findings += "存在 $rweSegmentCount 个可写可执行(RWX)加载段，可被直接注入执行"
        if (relro == "No RELRO") findings += "无 RELRO 保护，GOT 表可被覆写"
        if (nxStack == "Disabled") findings += "栈可执行(NX 关闭)，栈溢出利用门槛显著降低"
        if (pie == "No PIE") findings += "非 PIE 可执行文件，加载基址固定"
        if (foundSymbols.contains("system") || foundSymbols.contains("popen")) {
            findings += "引用命令执行函数 system/popen"
        }
        if (rpathEntries.isNotEmpty()) findings += "残留 RPATH/RUNPATH：${rpathEntries.joinToString()}"
        if (hasDebugInfo) findings += "包含调试信息，发布构建应裁剪"
        if (!supports16kPages) {
            findings += "加载段未按 16KB 对齐（最大对齐 $maxLoadAlignment 字节），" +
                "16KB 页设备上无法加载，Google Play 2025-11 起强制适配"
        }
        val sanitizer = SANITIZER_SYMBOLS.entries.firstOrNull { it.key in foundSymbols }?.value
        if (sanitizer != null) findings += "包含 $sanitizer 插桩，属调试构建特征，不应进入发布包"

        return ElfSecurityReport(
            libraryName = libraryName,
            sizeBytes = bytes.size.toLong(),
            elfClass = if (is64) "ELF64" else "ELF32",
            architecture = architectureName(eMachine),
            fileType = when (eType) {
                ET_DYN -> "DYN"
                ET_EXEC -> "EXEC"
                else -> "type=$eType"
            },
            pie = pie,
            relro = relro,
            nxStack = nxStack,
            stackCanary = foundSymbols.any { it in STACK_CANARY_SYMBOLS },
            fortifySource = foundSymbols.any { it in FORTIFY_SYMBOLS },
            stripped = stripped,
            hasDebugInfo = hasDebugInfo,
            rweSegmentCount = rweSegmentCount,
            maxLoadAlignment = maxLoadAlignment,
            supports16kPages = supports16kPages,
            bti = "BTI" in gnuFeatures,
            pac = "PAC" in gnuFeatures,
            cfi = foundSymbols.any { it in CFI_SYMBOLS },
            sanitizer = sanitizer,
            soname = soname,
            neededLibraries = neededLibraries,
            rpathEntries = rpathEntries,
            riskySymbols = foundSymbols.filter { it in RISKY_SYMBOLS }.sorted(),
            dynamicLoadingSymbols = foundSymbols.filter { it in DYNAMIC_LOADING_SYMBOLS }.sorted(),
            findings = findings,
        )
    }

    /**
     * 解析 PT_NOTE / PT_GNU_PROPERTY 段中的 GNU property note，
     * 提取 AArch64 GNU_PROPERTY_AARCH64_FEATURE_1_AND 的 BTI / PAC 位。
     * note 头按 4 字节对齐，property 项按 ELF 类别 8/4 字节对齐。
     */
    private fun parseGnuProperties(
        programHeaders: List<ProgramHeader>,
        buffer: ByteBuffer,
        is64: Boolean,
    ): Set<String> {
        val features = mutableSetOf<String>()
        val noteSegments = programHeaders.filter { it.type == PT_GNU_PROPERTY || it.type == PT_NOTE }
        for (segment in noteSegments) {
            var offset = segment.offset
            val segmentEnd = (segment.offset + segment.fileSize).coerceAtMost(buffer.capacity().toLong())
            while (offset > 0 && offset + 12 <= segmentEnd) {
                val namesz = buffer.getInt(offset.toInt())
                val descsz = buffer.getInt(offset.toInt() + 4)
                val noteType = buffer.getInt(offset.toInt() + 8)
                if (namesz < 0 || descsz < 0) break
                val nameStart = offset.toInt() + 12
                val isGnu = namesz >= 3 && nameStart + 3 <= buffer.capacity() &&
                    buffer.get(nameStart) == 'G'.code.toByte() &&
                    buffer.get(nameStart + 1) == 'N'.code.toByte() &&
                    buffer.get(nameStart + 2) == 'U'.code.toByte()
                val descStart = (nameStart + namesz + 3) and -4
                val descEnd = descStart + descsz
                if (isGnu && noteType == 5) {
                    val align = if (is64) 8 else 4
                    var p = descStart
                    while (p + 8 <= descEnd && p + 8 <= buffer.capacity()) {
                        val prType = buffer.getInt(p).toLong() and 0xffffffffL
                        val prSize = buffer.getInt(p + 4)
                        if (prType == 0xc0000000L && prSize >= 4 && p + 12 <= buffer.capacity()) {
                            val bits = buffer.getInt(p + 8)
                            if (bits and 0x1 != 0) features += "BTI"
                            if (bits and 0x2 != 0) features += "PAC"
                        }
                        if (prSize < 0) break
                        p += 8 + ((prSize + align - 1) / align) * align
                    }
                }
                if (descsz == 0 && namesz == 0) break
                offset = ((descEnd + 3) and -4).toLong()
            }
        }
        return features
    }

    private fun architectureName(machine: Int): String = when (machine) {
        3 -> "x86"
        8 -> "MIPS"
        40 -> "ARM"
        62 -> "x86_64"
        183 -> "AArch64"
        243 -> "RISC-V"
        else -> "machine=$machine"
    }
}

/** 面向字符串表项的多符号扫描：首字节分桶 + NUL 边界校验，避免逐个符号全文件扫描。 */
private object SymbolScanner {

    fun scan(bytes: ByteArray, symbols: Set<String>): Set<String> {
        val byFirstByte = symbols.groupBy { it[0].code.toByte() }
        val found = mutableSetOf<String>()
        for (index in bytes.indices) {
            val candidates = byFirstByte[bytes[index]] ?: continue
            for (symbol in candidates) {
                if (symbol in found) continue
                val length = symbol.length
                val end = index + length
                if (end >= bytes.size) continue
                if (index > 0 && bytes[index - 1] != 0.toByte()) continue
                if (bytes[end] != 0.toByte()) continue
                var matched = true
                for (offset in 0 until length) {
                    if (bytes[index + offset] != symbol[offset].code.toByte()) {
                        matched = false
                        break
                    }
                }
                if (matched) found += symbol
            }
        }
        return found
    }
}
