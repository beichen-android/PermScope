package io.github.beichen.permscope.nativeaudit

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.util.zip.ZipFile

/**
 * APK Native 库审计：直接读取已安装应用的 APK（含 split APK），
 * 解出 lib/ 下的 .so 逐个交给 [ElfAnalyzer]，全程不解压到磁盘、不需要 root。
 */
class NativeAuditor(private val context: Context) {

    companion object {
        /** 单库读取上限，防止超大 so 撑爆内存；超限记录 issue 而不是硬读。 */
        const val MAX_LIBRARY_BYTES = 32L * 1024 * 1024
    }

    suspend fun auditApp(packageName: String): AppNativeAudit = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val appInfo = pm.getApplicationInfo(packageName, 0)
        val apkPaths = buildList {
            appInfo.sourceDir?.let { add(it) }
            appInfo.splitSourceDirs?.let { addAll(it) }
        }

        val libraries = mutableListOf<ElfSecurityReport>()
        val issues = mutableListOf<String>()

        apkPaths.forEach { apkPath ->
            runCatching {
                ZipFile(apkPath).use { zip ->
                    val entries = zip.entries()
                    while (entries.hasMoreElements()) {
                        val entry = entries.nextElement()
                        if (entry.isDirectory) continue
                        if (!entry.name.startsWith("lib/") || !entry.name.endsWith(".so")) continue

                        val libraryName = entry.name.substringAfterLast('/')
                        if (entry.size > MAX_LIBRARY_BYTES) {
                            issues += "$libraryName 超过 ${MAX_LIBRARY_BYTES / 1024 / 1024}MB，跳过解析"
                            continue
                        }
                        runCatching {
                            val bytes = zip.getInputStream(entry).use { readBounded(it) }
                            if (bytes.size > MAX_LIBRARY_BYTES) {
                                issues += "$libraryName 解压后超过大小上限，跳过解析"
                            } else {
                                libraries += ElfAnalyzer.analyze(libraryName, bytes)
                            }
                        }.onFailure { issues += "$libraryName 解析失败：${it.message}" }
                    }
                }
            }.onFailure {
                issues += "读取 ${apkPath.substringAfterLast('/')} 失败：${it.message}"
            }
        }

        if (libraries.isEmpty() && issues.isEmpty()) {
            issues += "APK 中未发现 lib/ 下的 Native 库"
        }

        AppNativeAudit(
            packageName = packageName,
            scannedAt = System.currentTimeMillis(),
            libraries = libraries.sortedBy { it.libraryName },
            issues = issues,
        )
    }

    private fun readBounded(input: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val chunk = ByteArray(64 * 1024)
        while (true) {
            val read = input.read(chunk)
            if (read < 0) break
            output.write(chunk, 0, read)
            if (output.size() > MAX_LIBRARY_BYTES) break
        }
        return output.toByteArray()
    }
}
