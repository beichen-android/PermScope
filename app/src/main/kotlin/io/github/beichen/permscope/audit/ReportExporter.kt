package io.github.beichen.permscope.audit

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Environment
import android.provider.MediaStore
import io.github.beichen.permscope.nativeaudit.AppNativeAudit
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 报告导出：JSON 供程序 / 大模型批量分析，Markdown 供人阅读。
 * 统一写入系统下载目录 Download/PermScope/，Android 10+ 无需存储权限。
 * 已完成的 Native 库审计结果会一并写入报告。
 */
object ReportExporter {

    fun timestamp(report: AuditReport): String =
        SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(report.generatedAt))

    fun buildJson(
        report: AuditReport,
        nativeAudits: Map<String, AppNativeAudit> = emptyMap(),
    ): String {
        val root = JSONObject()
        root.put("tool", "PermScope")
        root.put("schemaVersion", 1)
        root.put("generatedAt", report.generatedAt)
        root.put(
            "device",
            JSONObject()
                .put("model", report.deviceModel)
                .put("androidRelease", report.androidRelease)
                .put("sdkInt", report.sdkInt),
        )
        root.put(
            "summary",
            JSONObject()
                .put("totalApps", report.totalApps)
                .put("highRiskApps", report.highRiskApps.size)
                .put("grantedDangerousTotal", report.grantedDangerousTotal),
        )

        val apps = JSONArray()
        report.apps.forEach { app ->
            val item = JSONObject()
            item.put("packageName", app.packageName)
            item.put("label", app.label)
            item.put("versionName", app.versionName)
            item.put("isSystem", app.isSystem)
            item.put("riskScore", app.riskScore)
            item.put("riskReasons", JSONArray(app.riskReasons))

            val permissions = JSONArray()
            app.permissions.forEach { p ->
                permissions.put(
                    JSONObject()
                        .put("name", p.name)
                        .put("granted", p.granted)
                        .put("dangerous", p.dangerous),
                )
            }
            item.put("permissions", permissions)

            val privileges = JSONArray()
            app.privileges.forEach { pr ->
                privileges.put(
                    JSONObject()
                        .put("key", pr.key)
                        .put("title", pr.title)
                        .put("declared", pr.declared)
                        .put("active", pr.active?.let { JSONObject.wrap(it) } ?: JSONObject.NULL),
                )
            }
            item.put("privileges", privileges)
            apps.put(item)
        }
        root.put("apps", apps)

        val nativeArray = JSONArray()
        nativeAudits.values.forEach { audit ->
            val auditJson = JSONObject()
            auditJson.put("packageName", audit.packageName)
            auditJson.put("scannedAt", audit.scannedAt)
            auditJson.put("issues", JSONArray(audit.issues))
            val libraries = JSONArray()
            audit.libraries.forEach { lib ->
                libraries.put(
                    JSONObject()
                        .put("libraryName", lib.libraryName)
                        .put("sizeBytes", lib.sizeBytes)
                        .put("elfClass", lib.elfClass)
                        .put("architecture", lib.architecture)
                        .put("fileType", lib.fileType)
                        .put("pie", lib.pie)
                        .put("relro", lib.relro)
                        .put("nxStack", lib.nxStack)
                        .put("stackCanary", lib.stackCanary)
                        .put("fortifySource", lib.fortifySource)
                        .put("stripped", lib.stripped?.let { JSONObject.wrap(it) } ?: JSONObject.NULL)
                        .put("hasDebugInfo", lib.hasDebugInfo)
                        .put("rweSegmentCount", lib.rweSegmentCount)
                        .put("maxLoadAlignment", lib.maxLoadAlignment)
                        .put("supports16kPages", lib.supports16kPages)
                        .put("bti", lib.bti)
                        .put("pac", lib.pac)
                        .put("cfi", lib.cfi)
                        .put("sanitizer", lib.sanitizer ?: JSONObject.NULL)
                        .put("soname", lib.soname ?: JSONObject.NULL)
                        .put("neededLibraries", JSONArray(lib.neededLibraries))
                        .put("rpathEntries", JSONArray(lib.rpathEntries))
                        .put("riskySymbols", JSONArray(lib.riskySymbols))
                        .put("dynamicLoadingSymbols", JSONArray(lib.dynamicLoadingSymbols))
                        .put("findings", JSONArray(lib.findings))
                        .put("parseError", lib.parseError ?: JSONObject.NULL),
                )
            }
            auditJson.put("libraries", libraries)
            nativeArray.put(auditJson)
        }
        root.put("nativeAudits", nativeArray)
        return root.toString(2)
    }

    fun buildMarkdown(
        report: AuditReport,
        nativeAudits: Map<String, AppNativeAudit> = emptyMap(),
    ): String = buildString {
        val generatedAt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault())
            .format(Date(report.generatedAt))

        appendLine("# PermScope 权限与 Native 安全审计报告")
        appendLine()
        appendLine("- 生成时间：$generatedAt")
        appendLine("- 设备：${report.deviceModel}（Android ${report.androidRelease}，API ${report.sdkInt}）")
        appendLine("- 扫描应用：${report.totalApps} 个，其中高风险 ${report.highRiskApps.size} 个")
        appendLine("- 已授权危险权限合计：${report.grantedDangerousTotal} 项")
        appendLine("- 已审计 Native 库：${nativeAudits.values.sumOf { it.libraries.size }} 个")
        appendLine()
        appendLine("## 应用风险清单")
        appendLine()
        appendLine("| 应用 | 包名 | 风险分 | 危险权限(已授权/声明) | 特权状态 |")
        appendLine("| --- | --- | ---: | ---: | --- |")
        report.apps.forEach { app ->
            val privileges = app.involvedPrivileges.joinToString("、") { p ->
                if (p.active == true) "${p.title}(已开启)" else "${p.title}(声明)"
            }
            appendLine(
                "| ${app.label} | `${app.packageName}` | ${app.riskScore} | " +
                    "${app.grantedDangerous}/${app.declaredDangerous} | ${privileges.ifEmpty { "—" }} |",
            )
        }

        if (nativeAudits.isNotEmpty()) {
            appendLine()
            appendLine("## Native 库安全矩阵")
            appendLine()
            appendLine("| 应用 | 库 | 架构 | PIE | RELRO | NX | Canary | Fortify | RWX 段 | 16KB/BTI/PAC | 危险符号 |")
            appendLine("| --- | --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- |")
            nativeAudits.values.forEach { audit ->
                audit.libraries.forEach { lib ->
                    appendLine(
                        "| ${audit.packageName} | ${lib.libraryName} | ${lib.architecture} | " +
                            "${lib.pie} | ${lib.relro} | ${lib.nxStack} | " +
                            "${if (lib.stackCanary) "是" else "否"} | " +
                            "${if (lib.fortifySource) "是" else "否"} | " +
                            "${lib.rweSegmentCount} | " +
                            "${if (lib.supports16kPages) "是" else "否"}/" +
                            "${if (lib.bti) "是" else "否"}/" +
                            "${if (lib.pac) "是" else "否"} | " +
                            "${lib.riskySymbols.joinToString(" ").ifEmpty { "—" }} |",
                    )
                }
                audit.issues.forEach { issue ->
                    appendLine()
                    appendLine("> ${audit.packageName}：$issue")
                }
            }
            appendLine()
            appendLine("### Native 风险明细")
            nativeAudits.values.forEach { audit ->
                audit.libraries.filter { it.findings.isNotEmpty() }.forEach { lib ->
                    appendLine()
                    appendLine("**${audit.packageName} / ${lib.libraryName}**")
                    lib.findings.forEach { appendLine("- $it") }
                }
            }
        }

        appendLine()
        appendLine("## 评分规则")
        appendLine()
        appendLine("- 已授权危险权限：每项 +6")
        appendLine("- 声明但未授权危险权限：每项 +1")
        appendLine("- 已激活特权（无障碍 / 通知读取 / 设备管理器）：每项 +25")
        appendLine("- 声明特权能力（悬浮窗 / 用量访问 / 安装未知应用 / 修改系统设置）：每项 +8")
        appendLine("- 总分封顶 100，≥ ${RiskScorer.HIGH_RISK_THRESHOLD} 记为高风险")
        appendLine()
        appendLine(
            "> 激活状态仅覆盖系统允许普通应用读取的特权；悬浮窗等 AppOps 状态需更高权限核实，" +
                "相应条目按「声明」展示，不代表已开启。",
        )
        appendLine(
            "> Native 符号检测为基于字符串表项边界的启发式方法，NX 显示 Unknown 表示缺失 GNU_STACK 段，" +
                "结论供审计参考。",
        )
    }

    /** 返回展示用相对路径，失败抛异常由调用方提示。 */
    fun saveToDownloads(
        context: Context,
        fileName: String,
        mimeType: String,
        content: String,
    ): String {
        val resolver = context.contentResolver
        val relativePath = Environment.DIRECTORY_DOWNLOADS + "/PermScope/"
        val values = ContentValues().apply {
            put(MediaStore.MediaColumns.DISPLAY_NAME, fileName)
            put(MediaStore.MediaColumns.MIME_TYPE, mimeType)
            put(MediaStore.MediaColumns.RELATIVE_PATH, relativePath)
        }
        val collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY)
        val uri: Uri = resolver.insert(collection, values)
            ?: throw IllegalStateException("无法在下载目录创建文件")
        resolver.openOutputStream(uri, "w")?.use { stream ->
            stream.write(content.toByteArray(Charsets.UTF_8))
        } ?: throw IllegalStateException("无法写入文件内容")
        return relativePath + fileName
    }
}
