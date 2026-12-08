package io.github.beichen.permscope.audit

import android.Manifest
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.provider.Settings

/**
 * 特权能力定义。
 *
 * declaredPermission 非空的项可通过应用清单识别「声明了该能力」；
 * 激活状态能否读取取决于系统开放程度，见 [detectActive]。
 */
data class PrivilegeSpec(
    val key: String,
    val title: String,
    val declaredPermission: String?,
    val description: String,
)

object Privileges {

    val all = listOf(
        PrivilegeSpec(
            key = "accessibility",
            title = "无障碍服务",
            declaredPermission = null,
            description = "可读取屏幕内容并代替用户操作，是被滥用最多的高危特权",
        ),
        PrivilegeSpec(
            key = "notification_listener",
            title = "通知读取",
            declaredPermission = null,
            description = "可读取全部通知内容，包括验证码与私信摘要",
        ),
        PrivilegeSpec(
            key = "device_admin",
            title = "设备管理器",
            declaredPermission = null,
            description = "可锁屏、清除数据、强制执行密码策略",
        ),
        PrivilegeSpec(
            key = "overlay",
            title = "悬浮窗",
            declaredPermission = Manifest.permission.SYSTEM_ALERT_WINDOW,
            description = "可在其他应用之上绘制界面，常被用于覆盖式钓鱼",
        ),
        PrivilegeSpec(
            key = "usage_access",
            title = "用量访问",
            declaredPermission = Manifest.permission.PACKAGE_USAGE_STATS,
            description = "可追踪应用使用习惯与当前前台应用",
        ),
        PrivilegeSpec(
            key = "install_packages",
            title = "安装未知应用",
            declaredPermission = Manifest.permission.REQUEST_INSTALL_PACKAGES,
            description = "可发起 APK 安装请求，需用户确认",
        ),
        PrivilegeSpec(
            key = "write_settings",
            title = "修改系统设置",
            declaredPermission = Manifest.permission.WRITE_SETTINGS,
            description = "可修改系统级设置项",
        ),
    )

    /**
     * 检测「已激活」的特权占用。
     *
     * 无障碍、通知读取、设备管理器的启用列表对普通应用可读；
     * 悬浮窗 / 用量访问等 AppOps 状态普通应用无权核实，不在此处返回，
     * 界面对这些项只展示「声明」，不虚构激活状态。
     */
    fun detectActive(context: Context): Map<String, Set<String>> {
        val result = mutableMapOf<String, Set<String>>()
        val resolver = context.contentResolver

        fun packagesFromComponents(raw: String?): Set<String> =
            raw.orEmpty()
                .split(':')
                .filter { it.isNotBlank() }
                .map { it.substringBefore('/') }
                .toSet()

        result["accessibility"] = runCatching {
            packagesFromComponents(
                Settings.Secure.getString(resolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)
            )
        }.getOrDefault(emptySet())

        result["notification_listener"] = runCatching {
            packagesFromComponents(
                Settings.Secure.getString(resolver, "enabled_notification_listeners")
            )
        }.getOrDefault(emptySet())

        result["device_admin"] = runCatching {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            dpm.activeAdmins?.map { it.packageName }?.toSet().orEmpty()
        }.getOrDefault(emptySet())

        return result
    }
}
