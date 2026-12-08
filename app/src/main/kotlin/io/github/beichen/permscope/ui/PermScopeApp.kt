@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)

package io.github.beichen.permscope.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import io.github.beichen.permscope.audit.AppAudit
import io.github.beichen.permscope.audit.AuditReport
import io.github.beichen.permscope.audit.PermissionAuditor
import io.github.beichen.permscope.audit.PermissionEntry
import io.github.beichen.permscope.audit.Privileges
import io.github.beichen.permscope.audit.ReportExporter
import io.github.beichen.permscope.audit.RiskScorer
import io.github.beichen.permscope.nativeaudit.AppNativeAudit
import io.github.beichen.permscope.nativeaudit.ElfSecurityReport
import io.github.beichen.permscope.nativeaudit.NativeAuditor
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class AppFilter(val label: String) {
    ALL("全部"),
    HIGH_RISK("高风险"),
    PRIVILEGED("含特权"),
}

@Composable
fun PermScopeApp() {
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var report by remember { mutableStateOf<AuditReport?>(null) }
    var scanning by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var selectedTab by remember { mutableStateOf(0) }
    var exportMenuExpanded by remember { mutableStateOf(false) }

    val nativeResults = remember { mutableStateMapOf<String, AppNativeAudit>() }
    val nativeScanning = remember { mutableStateMapOf<String, Boolean>() }

    fun startScan() {
        if (scanning) return
        scanning = true
        errorMessage = null
        scope.launch {
            try {
                report = PermissionAuditor(context).scan()
            } catch (t: Throwable) {
                errorMessage = t.message ?: "扫描失败"
            } finally {
                scanning = false
            }
        }
    }

    fun scanNative(packageName: String) {
        if (nativeScanning[packageName] == true) return
        nativeScanning[packageName] = true
        scope.launch {
            try {
                nativeResults[packageName] = NativeAuditor(context).auditApp(packageName)
            } catch (t: Throwable) {
                snackbarHostState.showSnackbar("Native 扫描失败：${t.message}")
            } finally {
                nativeScanning.remove(packageName)
            }
        }
    }

    fun export(markdown: Boolean) {
        val current = report ?: return
        exportMenuExpanded = false
        val nativeSnapshot = nativeResults.toMap()
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val stamp = ReportExporter.timestamp(current)
                    if (markdown) {
                        ReportExporter.saveToDownloads(
                            context,
                            "permscope-$stamp.md",
                            "text/markdown",
                            ReportExporter.buildMarkdown(current, nativeSnapshot),
                        )
                    } else {
                        ReportExporter.saveToDownloads(
                            context,
                            "permscope-$stamp.json",
                            "application/json",
                            ReportExporter.buildJson(current, nativeSnapshot),
                        )
                    }
                }
            }
            result.onSuccess {
                snackbarHostState.showSnackbar("报告已保存到 $it")
            }.onFailure {
                snackbarHostState.showSnackbar("导出失败：${it.message}")
            }
        }
    }

    LaunchedEffect(Unit) { startScan() }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("PermScope") },
                actions = {
                    IconButton(onClick = { startScan() }, enabled = !scanning) {
                        Icon(Icons.Filled.Refresh, contentDescription = "重新扫描")
                    }
                    Box {
                        IconButton(
                            onClick = { exportMenuExpanded = true },
                            enabled = report != null && !scanning,
                        ) {
                            Icon(Icons.Filled.Share, contentDescription = "导出报告")
                        }
                        DropdownMenu(
                            expanded = exportMenuExpanded,
                            onDismissRequest = { exportMenuExpanded = false },
                        ) {
                            DropdownMenuItem(
                                text = { Text("导出 JSON（供程序 / 大模型分析）") },
                                onClick = { export(false) },
                            )
                            DropdownMenuItem(
                                text = { Text("导出 Markdown（供阅读）") },
                                onClick = { export(true) },
                            )
                        }
                    }
                },
            )
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { innerPadding ->
        Column(Modifier.padding(innerPadding).fillMaxSize()) {
            report?.let { OverviewStrip(it) }

            TabRow(selectedTabIndex = selectedTab) {
                Tab(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    text = { Text("应用清单") },
                )
                Tab(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    text = { Text("特权总览") },
                )
            }

            when {
                scanning -> LoadingBlock()
                errorMessage != null -> ErrorBlock(errorMessage ?: "扫描失败") { startScan() }
                report == null -> LoadingBlock()
                selectedTab == 0 -> AppListTab(
                    report = report!!,
                    nativeResults = nativeResults,
                    nativeScanning = nativeScanning,
                    onScanNative = { scanNative(it) },
                )
                else -> PrivilegeTab(report!!)
            }
        }
    }
}

@Composable
private fun OverviewStrip(report: AuditReport) {
    Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            StatCard("扫描应用", "${report.totalApps}", Modifier.weight(1f))
            StatCard("高风险", "${report.highRiskApps.size}", Modifier.weight(1f))
            StatCard("危险授权", "${report.grantedDangerousTotal}", Modifier.weight(1f))
        }
        val time = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault())
            .format(Date(report.generatedAt))
        Text(
            text = "扫描时间 $time · 高风险阈值 ≥ ${RiskScorer.HIGH_RISK_THRESHOLD} 分",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(top = 4.dp),
        )
    }
}

@Composable
private fun StatCard(title: String, value: String, modifier: Modifier = Modifier) {
    Card(modifier = modifier) {
        Column(
            Modifier.fillMaxWidth().padding(vertical = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text(value, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
            Text(title, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun LoadingBlock() {
    Column(
        Modifier.fillMaxSize(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        CircularProgressIndicator()
        Spacer(Modifier.height(12.dp))
        Text("正在扫描本机应用权限…")
    }
}

@Composable
private fun ErrorBlock(message: String, onRetry: () -> Unit) {
    Column(
        Modifier.fillMaxSize().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text(message, color = MaterialTheme.colorScheme.error)
        Spacer(Modifier.height(12.dp))
        OutlinedButton(onClick = onRetry) { Text("重试") }
    }
}

@Composable
private fun AppListTab(
    report: AuditReport,
    nativeResults: Map<String, AppNativeAudit>,
    nativeScanning: Map<String, Boolean>,
    onScanNative: (String) -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(AppFilter.ALL) }

    val filtered = report.apps.filter { app ->
        val matchesQuery = query.isBlank() ||
            app.label.contains(query, ignoreCase = true) ||
            app.packageName.contains(query, ignoreCase = true)
        val matchesFilter = when (filter) {
            AppFilter.ALL -> true
            AppFilter.HIGH_RISK -> app.riskScore >= RiskScorer.HIGH_RISK_THRESHOLD
            AppFilter.PRIVILEGED -> app.involvedPrivileges.isNotEmpty()
        }
        matchesQuery && matchesFilter
    }

    Column(Modifier.fillMaxSize()) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
            placeholder = { Text("搜索应用名或包名") },
            singleLine = true,
        )
        Row(
            Modifier.padding(horizontal = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            AppFilter.entries.forEach { option ->
                FilterChip(
                    selected = filter == option,
                    onClick = { filter = option },
                    label = { Text(option.label) },
                )
            }
        }
        Text(
            text = "${filtered.size} / ${report.totalApps} 个应用",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 4.dp),
        )
        LazyColumn(
            contentPadding = PaddingValues(12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items(filtered, key = { it.packageName }) { app ->
                AppCard(
                    app = app,
                    nativeAudit = nativeResults[app.packageName],
                    nativeScanning = nativeScanning[app.packageName] == true,
                    onScanNative = { onScanNative(app.packageName) },
                )
            }
        }
    }
}

@Composable
private fun RiskBadge(score: Int) {
    val container = when {
        score >= RiskScorer.HIGH_RISK_THRESHOLD -> MaterialTheme.colorScheme.errorContainer
        score >= 20 -> MaterialTheme.colorScheme.tertiaryContainer
        else -> MaterialTheme.colorScheme.surfaceVariant
    }
    val content = when {
        score >= RiskScorer.HIGH_RISK_THRESHOLD -> MaterialTheme.colorScheme.onErrorContainer
        score >= 20 -> MaterialTheme.colorScheme.onTertiaryContainer
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    Card(
        modifier = Modifier.padding(start = 8.dp),
        colors = androidx.compose.material3.CardDefaults.cardColors(
            containerColor = container,
            contentColor = content,
        ),
    ) {
        Text(
            text = "$score 分",
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
            style = MaterialTheme.typography.labelLarge,
        )
    }
}

@Composable
private fun AppCard(
    app: AppAudit,
    nativeAudit: AppNativeAudit?,
    nativeScanning: Boolean,
    onScanNative: () -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    ElevatedCard(modifier = Modifier.fillMaxWidth(), onClick = { expanded = !expanded }) {
        Column(Modifier.padding(14.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(
                        app.label + if (app.isSystem) "（系统）" else "",
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        app.packageName,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                RiskBadge(app.riskScore)
                Icon(
                    imageVector = if (expanded) Icons.Filled.KeyboardArrowUp else Icons.Filled.KeyboardArrowDown,
                    contentDescription = if (expanded) "收起" else "展开",
                )
            }
            Spacer(Modifier.height(4.dp))
            Text(
                "危险权限已授权 ${app.grantedDangerous}/${app.declaredDangerous} · 涉及特权 ${app.involvedPrivileges.size} 项",
                style = MaterialTheme.typography.bodySmall,
            )
            if (app.riskReasons.isNotEmpty()) {
                Text(
                    app.riskReasons.joinToString("；"),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(top = 2.dp),
                )
            }

            if (expanded) {
                HorizontalDivider(Modifier.padding(vertical = 10.dp))
                Text("权限明细", style = MaterialTheme.typography.titleSmall)
                Spacer(Modifier.height(4.dp))
                app.permissions.forEach { PermissionRow(it) }
                if (app.permissions.isEmpty()) {
                    Text("未声明任何权限", style = MaterialTheme.typography.bodySmall)
                }
                HorizontalDivider(Modifier.padding(vertical = 10.dp))
                NativeSection(app.packageName, nativeAudit, nativeScanning, onScanNative)
            }
        }
    }
}

@Composable
private fun PermissionRow(permission: PermissionEntry) {
    Row(
        Modifier.fillMaxWidth().padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = if (permission.granted) Icons.Filled.Check else Icons.Filled.Close,
            contentDescription = if (permission.granted) "已授权" else "未授权",
            tint = if (permission.granted) MaterialTheme.colorScheme.primary
            else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(16.dp),
        )
        Spacer(Modifier.width(6.dp))
        Text(
            permission.shortName,
            style = MaterialTheme.typography.bodySmall,
            fontFamily = FontFamily.Monospace,
            modifier = Modifier.weight(1f),
        )
        if (permission.dangerous) {
            Text(
                "危险",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
private fun NativeSection(
    packageName: String,
    audit: AppNativeAudit?,
    scanning: Boolean,
    onScan: () -> Unit,
) {
    Column {
        Text("Native 库安全（ELF 静态解析）", style = MaterialTheme.typography.titleSmall)
        Spacer(Modifier.height(6.dp))
        when {
            scanning -> Row(verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
                Text("正在解析 ELF…", style = MaterialTheme.typography.bodySmall)
            }
            audit == null -> OutlinedButton(onClick = onScan) {
                Text("扫描该应用 .so 安全特性")
            }
            else -> {
                Text(
                    "共 ${audit.libraries.size} 个库 · RWX ${audit.rwxLibraries.size} · " +
                        "无 RELRO ${audit.noRelroLibraries.size} · NX 关闭 ${audit.nxDisabledLibraries.size}",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.SemiBold,
                )
                audit.issues.forEach {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
                audit.libraries.forEach { LibraryBlock(it) }
            }
        }
    }
}

@Composable
private fun LibraryBlock(library: ElfSecurityReport) {
    Column(Modifier.padding(vertical = 6.dp)) {
        Text(
            library.libraryName,
            style = MaterialTheme.typography.titleSmall,
            fontFamily = FontFamily.Monospace,
        )
        val parseError = library.parseError
        if (parseError != null) {
            Text(
                "解析失败：$parseError",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
        } else {
            Text(
                "${library.elfClass} · ${library.architecture} · ${library.pie} · " +
                    "${library.relro} · NX ${library.nxStack}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
            )
            Text(
                "Canary ${yesNo(library.stackCanary)} · Fortify ${yesNo(library.fortifySource)} · " +
                    "Stripped ${library.stripped?.let { yesNo(it) } ?: "未知"}",
                style = MaterialTheme.typography.bodySmall,
            )
            Text(
                "16KB 页 ${yesNo(library.supports16kPages)} · BTI ${yesNo(library.bti)} · " +
                    "PAC ${yesNo(library.pac)} · CFI ${yesNo(library.cfi)}" +
                    (library.sanitizer?.let { " · $it 插桩" } ?: ""),
                style = MaterialTheme.typography.bodySmall,
                color = if (library.supports16kPages) MaterialTheme.colorScheme.onSurface
                else MaterialTheme.colorScheme.error,
            )
            if (library.neededLibraries.isNotEmpty()) {
                Text(
                    "依赖：" + library.neededLibraries.joinToString(),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            if (library.riskySymbols.isNotEmpty()) {
                Text(
                    "危险符号：" + library.riskySymbols.joinToString(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            if (library.dynamicLoadingSymbols.isNotEmpty()) {
                Text(
                    "动态加载：" + library.dynamicLoadingSymbols.joinToString(),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            library.findings.forEach {
                Text(
                    "• $it",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun PrivilegeTab(report: AuditReport) {
    LazyColumn(
        contentPadding = PaddingValues(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        items(Privileges.all, key = { it.key }) { spec ->
            val involved = report.apps.filter { app ->
                app.privileges.any { it.key == spec.key && (it.declared || it.active == true) }
            }
            ElevatedCard(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(14.dp)) {
                    Text(spec.title, style = MaterialTheme.typography.titleMedium)
                    Text(
                        spec.description,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        "涉及 ${involved.size} 个应用",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    involved.forEach { app ->
                        val entry = app.privileges.first { it.key == spec.key }
                        Text(
                            "• ${app.label}（${if (entry.active == true) "已开启" else "声明"}）",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }
    }
}

private fun yesNo(value: Boolean): String = if (value) "是" else "否"
