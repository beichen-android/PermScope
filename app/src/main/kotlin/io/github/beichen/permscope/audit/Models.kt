package io.github.beichen.permscope.audit

/** 单个权限在某应用上的声明与授予状态。 */
data class PermissionEntry(
    val name: String,
    val granted: Boolean,
    val dangerous: Boolean,
) {
    val shortName: String get() = name.substringAfterLast('.')
}

/**
 * 一项系统特权在某应用上的状态。
 *
 * active 为三态：true=已确认开启，false=已确认未开启，
 * null=普通应用无权读取该状态（如悬浮窗等 AppOps 项）。
 */
data class PrivilegeEntry(
    val key: String,
    val title: String,
    val declared: Boolean,
    val active: Boolean?,
)

/** 单个应用的完整审计结果。 */
data class AppAudit(
    val packageName: String,
    val label: String,
    val versionName: String,
    val isSystem: Boolean,
    val permissions: List<PermissionEntry>,
    val privileges: List<PrivilegeEntry>,
    val riskScore: Int,
    val riskReasons: List<String>,
) {
    val grantedDangerous: Int get() = permissions.count { it.dangerous && it.granted }
    val declaredDangerous: Int get() = permissions.count { it.dangerous }
    val involvedPrivileges: List<PrivilegeEntry>
        get() = privileges.filter { it.declared || it.active == true }
}

/** 一次全机扫描生成的审计报告。 */
data class AuditReport(
    val generatedAt: Long,
    val deviceModel: String,
    val androidRelease: String,
    val sdkInt: Int,
    val apps: List<AppAudit>,
) {
    val totalApps: Int get() = apps.size
    val highRiskApps: List<AppAudit>
        get() = apps.filter { it.riskScore >= RiskScorer.HIGH_RISK_THRESHOLD }
    val grantedDangerousTotal: Int get() = apps.sumOf { it.grantedDangerous }
}
