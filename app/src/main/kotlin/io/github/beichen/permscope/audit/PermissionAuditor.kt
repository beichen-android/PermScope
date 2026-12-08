package io.github.beichen.permscope.audit

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.PermissionInfo
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * 透明的规则评分：每一分都能对应到具体权限或特权，便于复核。
 * 规则同步写在 README 与导出的 Markdown 报告中。
 */
object RiskScorer {
    const val HIGH_RISK_THRESHOLD = 40

    private const val GRANTED_DANGEROUS_POINTS = 6
    private const val DECLARED_DANGEROUS_POINTS = 1
    private const val ACTIVE_PRIVILEGE_POINTS = 25
    private const val DECLARED_PRIVILEGE_POINTS = 8

    fun score(
        permissions: List<PermissionEntry>,
        privileges: List<PrivilegeEntry>,
    ): Pair<Int, List<String>> {
        var score = 0
        val reasons = mutableListOf<String>()

        val granted = permissions.count { it.dangerous && it.granted }
        if (granted > 0) {
            score += granted * GRANTED_DANGEROUS_POINTS
            reasons += "已授权 $granted 项危险权限"
        }

        val declaredOnly = permissions.count { it.dangerous && !it.granted }
        if (declaredOnly > 0) {
            score += declaredOnly * DECLARED_DANGEROUS_POINTS
        }

        privileges.filter { it.active == true }.forEach {
            score += ACTIVE_PRIVILEGE_POINTS
            reasons += "正在使用特权：${it.title}"
        }
        privileges.filter { it.declared && it.active != true }.forEach {
            score += DECLARED_PRIVILEGE_POINTS
            reasons += "声明特权能力：${it.title}"
        }

        return score.coerceAtMost(100) to reasons
    }
}

/** 全机权限审计器，扫描在 IO 线程执行，结果按风险分降序。 */
class PermissionAuditor(private val context: Context) {

    private val dangerousCache = HashMap<String, Boolean>()

    suspend fun scan(): AuditReport = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val activePrivileges = Privileges.detectActive(context)
        val packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)

        val apps = packages.mapNotNull { info ->
            runCatching { auditApp(pm, info, activePrivileges) }.getOrNull()
        }.sortedWith(
            compareByDescending<AppAudit> { it.riskScore }.thenBy { it.label.lowercase() }
        )

        AuditReport(
            generatedAt = System.currentTimeMillis(),
            deviceModel = "${Build.MANUFACTURER} ${Build.MODEL}",
            androidRelease = Build.VERSION.RELEASE,
            sdkInt = Build.VERSION.SDK_INT,
            apps = apps,
        )
    }

    private fun auditApp(
        pm: PackageManager,
        info: PackageInfo,
        activePrivileges: Map<String, Set<String>>,
    ): AppAudit {
        val packageName = info.packageName
        val appInfo = info.applicationInfo
        val label = appInfo?.let { pm.getApplicationLabel(it).toString() } ?: packageName
        val isSystem = appInfo?.let { (it.flags and ApplicationInfo.FLAG_SYSTEM) != 0 } ?: false

        val requested = info.requestedPermissions ?: emptyArray()
        val flags = info.requestedPermissionsFlags ?: IntArray(0)
        val permissions = requested.mapIndexed { index, name ->
            PermissionEntry(
                name = name,
                granted = flags.getOrElse(index) { 0 } and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0,
                dangerous = isDangerous(pm, name),
            )
        }.sortedWith(compareByDescending<PermissionEntry> { it.dangerous }.thenBy { it.name })

        val privileges = Privileges.all.map { spec ->
            PrivilegeEntry(
                key = spec.key,
                title = spec.title,
                declared = spec.declaredPermission?.let { requested.contains(it) } ?: false,
                active = activePrivileges[spec.key]?.let { packageName in it },
            )
        }

        val (score, reasons) = RiskScorer.score(permissions, privileges)
        return AppAudit(
            packageName = packageName,
            label = label,
            versionName = info.versionName ?: "",
            isSystem = isSystem,
            permissions = permissions,
            privileges = privileges,
            riskScore = score,
            riskReasons = reasons,
        )
    }

    /** 危险级别以系统 PermissionInfo 为准，自定义权限查询失败按非危险处理。 */
    private fun isDangerous(pm: PackageManager, name: String): Boolean =
        dangerousCache.getOrPut(name) {
            runCatching {
                val info = pm.getPermissionInfo(name, 0)
                (info.protectionLevel and PermissionInfo.PROTECTION_MASK_BASE) ==
                    PermissionInfo.PROTECTION_DANGEROUS
            }.getOrDefault(false)
        }
}
