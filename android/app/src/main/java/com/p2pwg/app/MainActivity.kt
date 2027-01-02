package com.p2pwg.app

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import java.net.InetSocketAddress
import java.net.Socket
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject
import java.util.LinkedList

class MainActivity : AppCompatActivity() {

    private lateinit var llConfig: LinearLayout
    private lateinit var btnAbout: Button
    private lateinit var btnToggleConfig: Button
    private lateinit var btnSaveConfig: Button
    private lateinit var etServerUrl: EditText
    private lateinit var etNetwork: EditText
    private lateinit var etNodeId: EditText
    private lateinit var etToken: EditText
    private lateinit var etPsk: EditText
    private lateinit var btnToggle: Button
    private lateinit var tvStatus: TextView
    private var myVirtualIp: String = ""
    private lateinit var tvPeerCount: TextView
    private lateinit var etExtraPorts: EditText
    private lateinit var btnPortHistory: Button
    private lateinit var btnClearExtra: Button
    private lateinit var tvEmptyPeers: TextView
    private lateinit var svPeers: ScrollView
    private lateinit var llPeersContainer: LinearLayout
    private lateinit var cardSpeed: SpeedCardView
    private lateinit var cardQuality: QualityCardView
    private lateinit var cardTraffic: TrafficCardView
    private lateinit var tvToggleLogs: TextView
    private lateinit var svLogs: ScrollView
    private lateinit var tvLogs: TextView

    private val logs = LinkedList<String>()
    private val vpnPermReq = 200
    private var configExpanded = false
    private var logsExpanded = false
    private var lastPeersJson = "[]"
    private val openPortsCache = mutableMapOf<String, String>()
    private val commonPorts = intArrayOf()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        llConfig = findViewById(R.id.llConfig)
        btnAbout = findViewById(R.id.btnAbout)
        btnToggleConfig = findViewById(R.id.btnToggleConfig)
        btnSaveConfig = findViewById(R.id.btnSaveConfig)
        etServerUrl = findViewById(R.id.etServerUrl)
        etNetwork = findViewById(R.id.etNetwork)
        etNodeId = findViewById(R.id.etNodeId)
        etToken = findViewById(R.id.etToken)
        etPsk = findViewById(R.id.etPsk)
        btnToggle = findViewById(R.id.btnToggle)
        tvStatus = findViewById(R.id.tvStatus)
        tvStatus.setOnClickListener {
            if (myVirtualIp.isNotEmpty()) {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("virtual_ip", myVirtualIp))
                Toast.makeText(this, "已复制本机 IP: $myVirtualIp", Toast.LENGTH_SHORT).show()
            }
        }
        tvPeerCount = findViewById(R.id.tvPeerCount)
        etExtraPorts = findViewById(R.id.etExtraPorts)
        btnPortHistory = findViewById(R.id.btnPortHistory)
        btnClearExtra = findViewById(R.id.btnClearExtra)
        tvEmptyPeers = findViewById(R.id.tvEmptyPeers)
        svPeers = findViewById(R.id.svPeers)
        llPeersContainer = findViewById(R.id.llPeersContainer)
        cardSpeed = findViewById(R.id.cardSpeed)
        cardQuality = findViewById(R.id.cardQuality)
        cardTraffic = findViewById(R.id.cardTraffic)
        tvToggleLogs = findViewById(R.id.tvToggleLogs)
        svLogs = findViewById(R.id.svLogs)
        tvLogs = findViewById(R.id.tvLogs)

        requestNotifPermission()
        loadPrefs()

        // Collapse config automatically if already configured so neighbors get maximum space.
        val configured = etServerUrl.text.toString().trim().isNotEmpty() &&
            etServerUrl.text.toString().trim() != "https://vpn.example.com" &&
            etPsk.text.toString().trim().isNotEmpty()
        setConfigExpanded(!configured)
        setLogsExpanded(false)
        refreshButton()

        btnAbout.setOnClickListener { showAboutDialog() }
        btnToggleConfig.setOnClickListener { setConfigExpanded(!configExpanded) }
        btnSaveConfig.setOnClickListener {
            savePrefs()
            setConfigExpanded(false)
            Toast.makeText(this, "配置已保存", Toast.LENGTH_SHORT).show()
        }
        tvToggleLogs.setOnClickListener { setLogsExpanded(!logsExpanded) }
        btnClearExtra.setOnClickListener { etExtraPorts.setText("") }
        btnPortHistory.setOnClickListener { showPortHistoryDialog() }

        P2PVpnService.onLogCallback = { line ->
            runOnUiThread {
                val peerIdx = line.indexOf("[PEERLIST] ")
                if (peerIdx >= 0) {
                    val json = line.substring(peerIdx + "[PEERLIST] ".length).trim()
                    renderPeers(json)
                    return@runOnUiThread
                }
                val statsIdx = line.indexOf("[STATS] ")
                if (statsIdx >= 0) {
                    val json = line.substring(statsIdx + "[STATS] ".length).trim()
                    try {
                        val obj = JSONObject(json)
                        val txBps = obj.optDouble("tx_bps", 0.0)
                        val rxBps = obj.optDouble("rx_bps", 0.0)
                        val txTotal = obj.optLong("tx_total", 0L)
                        val rxTotal = obj.optLong("rx_total", 0L)
                        val rttMs = obj.optLong("rtt_ms", -1L)
                        val lossPct = obj.optDouble("loss_pct", 0.0)
                        val online = obj.optInt("online_peers", 0)
                        val vip = obj.optString("virtual_ip", "")
                        if (vip.isNotEmpty() && vip != myVirtualIp) {
                            myVirtualIp = vip
                            tvStatus.text = "状态：已连接 · $myVirtualIp"
                        }
                        cardSpeed.update(txBps, rxBps, true)
                        cardQuality.update(online > 0 && rttMs >= 0L, rttMs, lossPct)
                        cardTraffic.update(txTotal, rxTotal)
                    } catch (_: Exception) {}
                    return@runOnUiThread
                }
                val nidIdx = line.indexOf("[NODEID] ")
                if (nidIdx >= 0) {
                    val newId = line.substring(nidIdx + "[NODEID] ".length).trim()
                    if (newId.isNotEmpty()) {
                        etNodeId.setText(newId)
                        savePrefs()
                    }
                    return@runOnUiThread
                }
                logs.addFirst(line)
                while (logs.size > 50) logs.removeLast()
                tvLogs.text = logs.joinToString("\n")
                refreshButton()
            }
        }

        btnToggle.setOnClickListener {
            if (isRunning()) {
                val stopIntent = Intent(this, P2PVpnService::class.java).apply {
                    action = P2PVpnService.ACTION_STOP
                }
                startService(stopIntent)
                myVirtualIp = ""
                tvStatus.text = "状态：已断开"
                tvStatus.setTextColor(Color.parseColor("#64748B"))
                btnToggle.text = "连接"
                btnToggle.backgroundTintList = android.content.res.ColorStateList.valueOf(Color.parseColor("#2563EB"))
                renderPeers("[]")
                cardSpeed.reset()
                cardQuality.reset()
                cardTraffic.reset()
            } else {
                if (etServerUrl.text.toString().trim().isEmpty() ||
                    etNodeId.text.toString().trim().isEmpty() ||
                    etPsk.text.toString().trim().isEmpty()
                ) {
                    setConfigExpanded(true)
                    Toast.makeText(this, "请填写中心节点 URL、Node ID 和混淆密钥", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                savePrefs()
                setConfigExpanded(false)
                val prep = VpnService.prepare(this)
                if (prep != null) {
                    startActivityForResult(prep, vpnPermReq)
                } else {
                    startVpnService()
                }
            }
        }
    }

    private fun setConfigExpanded(expanded: Boolean) {
        configExpanded = expanded
        llConfig.visibility = if (expanded) View.VISIBLE else View.GONE
        btnToggleConfig.text = if (expanded) "收起 ▴" else "配置 ▾"
    }

    private fun setLogsExpanded(expanded: Boolean) {
        logsExpanded = expanded
        svLogs.visibility = if (expanded) View.VISIBLE else View.GONE
        tvToggleLogs.text = if (expanded) "运行日志（点击收起） ▾" else "运行日志（点击展开） ▸"
    }

    private fun renderPeers(jsonStr: String) {
        val arr = try {
            JSONArray(jsonStr)
        } catch (_: Throwable) {
            return
        }
        lastPeersJson = jsonStr
        tvPeerCount.text = "在线邻居节点 (${arr.length()})"
        llPeersContainer.removeAllViews()

        if (arr.length() == 0) {
            tvEmptyPeers.visibility = View.VISIBLE
            svPeers.visibility = View.GONE
            return
        }
        tvEmptyPeers.visibility = View.GONE
        svPeers.visibility = View.VISIBLE

        val dp = resources.displayMetrics.density
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val id = obj.optString("id", "")
            val vip = obj.optString("vip", "")
            val mode = obj.optString("mode", "RELAY")
            val direct = obj.optString("direct_addr", "")
            val stun = obj.optString("stun_addr", "")
            val pubAddr = if (direct.isNotEmpty()) direct else stun
            val lanArr = obj.optJSONArray("lan_addrs")
            val lanText = if (lanArr != null && lanArr.length() > 0) {
                (0 until lanArr.length()).mapNotNull { lanArr.optString(it).takeIf { s -> s.isNotEmpty() } }.joinToString(", ")
            } else ""

            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding((12 * dp).toInt(), (10 * dp).toInt(), (12 * dp).toInt(), (10 * dp).toInt())
                background = GradientDrawable().apply {
                    setColor(Color.parseColor("#F8FAFC"))
                    cornerRadius = 10 * dp
                    setStroke((1 * dp).toInt(), Color.parseColor("#E2E8F0"))
                }
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { bottomMargin = (8 * dp).toInt() }
                setOnClickListener {
                    if (vip.isNotEmpty()) {
                        showPeerActionDialog(id, vip)
                    }
                }
            }

            val topRow = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                gravity = Gravity.CENTER_VERTICAL
            }

            val tvName = TextView(this).apply {
                text = id
                textSize = 15f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor("#0F172A"))
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            }

            val isDirect = mode.startsWith("DIRECT")
            val tvMode = TextView(this).apply {
                text = mode
                textSize = 11f
                setTypeface(null, Typeface.BOLD)
                setTextColor(Color.parseColor(if (isDirect) "#166534" else "#92400E"))
                setPadding((8 * dp).toInt(), (2 * dp).toInt(), (8 * dp).toInt(), (2 * dp).toInt())
                background = GradientDrawable().apply {
                    setColor(Color.parseColor(if (isDirect) "#DCFCE7" else "#FEF3C7"))
                    cornerRadius = 999f
                }
            }

            topRow.addView(tvName)
            topRow.addView(tvMode)
            card.addView(topRow)

            val tvVip = TextView(this).apply {
                text = "虚拟 IP: ${if (vip.isNotEmpty()) vip else "分配中..."}"
                textSize = 13f
                setTextColor(Color.parseColor("#2563EB"))
                setTypeface(Typeface.MONOSPACE, Typeface.NORMAL)
                setPadding(0, (4 * dp).toInt(), 0, 0)
            }
            card.addView(tvVip)

            if (pubAddr.isNotEmpty()) {
                val tvPub = TextView(this).apply {
                    text = "${if (direct.isNotEmpty()) "直连" else "STUN"}: $pubAddr"
                    textSize = 12f
                    setTextColor(Color.parseColor("#475569"))
                    setTypeface(Typeface.MONOSPACE, Typeface.NORMAL)
                }
                card.addView(tvPub)
            }
            if (lanText.isNotEmpty()) {
                val tvLan = TextView(this).apply {
                    text = "局域网: $lanText"
                    textSize = 11.5f
                    setTextColor(Color.parseColor("#64748B"))
                    setTypeface(Typeface.MONOSPACE, Typeface.NORMAL)
                }
                card.addView(tvLan)
            }

            val cachedPorts = openPortsCache[vip]
            if (!cachedPorts.isNullOrEmpty()) {
                val tvPorts = TextView(this).apply {
                    text = "开放端口: $cachedPorts"
                    textSize = 12f
                    setTextColor(Color.parseColor("#0F766E"))
                    setTypeface(Typeface.MONOSPACE, Typeface.NORMAL)
                    setPadding(0, (3 * dp).toInt(), 0, 0)
                }
                card.addView(tvPorts)
            }

            llPeersContainer.addView(card)
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == vpnPermReq && resultCode == Activity.RESULT_OK) {
            startVpnService()
        }
    }

    private fun startVpnService() {
        val cfgJson = buildConfigJson()
        val startIntent = Intent(this, P2PVpnService::class.java).apply {
            action = P2PVpnService.ACTION_START
            putExtra(P2PVpnService.EXTRA_CONFIG_JSON, cfgJson)
        }
        ContextCompat.startForegroundService(this, startIntent)
        tvStatus.text = "状态：正在连接..."
        tvStatus.setTextColor(Color.parseColor("#D97706"))
        btnToggle.text = "断开"
        btnToggle.backgroundTintList = android.content.res.ColorStateList.valueOf(Color.parseColor("#DC2626"))
    }

    override fun onResume() {
        super.onResume()
        refreshButton()
    }

    private fun isRunning(): Boolean {
        return try {
            Mobile.isRunning()
        } catch (_: Throwable) {
            false
        }
    }

    private fun refreshButton() {
        val running = isRunning()
        btnToggle.text = if (running) "断开" else "连接"
        btnToggle.backgroundTintList = android.content.res.ColorStateList.valueOf(
            Color.parseColor(if (running) "#DC2626" else "#2563EB")
        )
        if (!running) myVirtualIp = ""
        tvStatus.text = if (running) {
            if (myVirtualIp.isNotEmpty()) "状态：已连接 · $myVirtualIp" else "状态：已连接"
        } else "状态：未连接"
        tvStatus.setTextColor(Color.parseColor(if (running) "#16A34A" else "#64748B"))
    }

    private fun buildConfigJson(): String {
        val stunServers = JSONArray().apply {
            put("stun.miwifi.com:3478")
            put("stun.chat.bilibili.com:3478")
            put("stun.cloudflare.com:3478")
            put("stun.l.google.com:19302")
        }
        return JSONObject().apply {
            put("server_url", etServerUrl.text.toString().trim())
            put("network", etNetwork.text.toString().trim().ifEmpty { "default" })
            put("node_id", etNodeId.text.toString().trim())
            put("token", etToken.text.toString().trim())
            put("obfs_psk", etPsk.text.toString().trim())
            put("stun_servers", stunServers)
        }.toString()
    }

    private fun savePrefs() {
        getSharedPreferences("p2pwg_prefs", Context.MODE_PRIVATE).edit()
            .putString("server_url", etServerUrl.text.toString().trim())
            .putString("network", etNetwork.text.toString().trim())
            .putString("node_id", etNodeId.text.toString().trim())
            .putString("token", etToken.text.toString().trim())
            .putString("obfs_psk", etPsk.text.toString().trim())
            .apply()
    }

    private fun loadPrefs() {
        val p = getSharedPreferences("p2pwg_prefs", Context.MODE_PRIVATE)
        etServerUrl.setText(p.getString("server_url", "https://vpn.example.com"))
        etNetwork.setText(p.getString("network", "my-lan"))
        etNodeId.setText(p.getString("node_id", "android-1"))
        etToken.setText(p.getString("token", ""))
        etPsk.setText(p.getString("obfs_psk", ""))
    }

    private fun requestNotifPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), 100)
            }
        }
    }

    private fun loadPortHistory(): MutableList<String> {
        val raw = getSharedPreferences("p2pwg_prefs", Context.MODE_PRIVATE).getString("port_history", "[]") ?: "[]"
        val list = mutableListOf<String>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "").trim()
                if (s.isNotEmpty() && !list.contains(s)) list.add(s)
            }
        } catch (_: Throwable) { }
        return list
    }

    private fun savePortHistory(list: List<String>) {
        val arr = JSONArray()
        for (s in list.take(20)) arr.put(s)
        getSharedPreferences("p2pwg_prefs", Context.MODE_PRIVATE).edit()
            .putString("port_history", arr.toString())
            .apply()
    }

    private fun rememberPortInput(expr: String) {
        val t = expr.trim()
        if (t.isEmpty()) return
        val list = loadPortHistory()
        list.remove(t)
        list.add(0, t)
        savePortHistory(list)
    }

    private fun showAboutDialog() {
        val repoUrl = "https://github.com/a52948/DF5Cp2pvpn"
        val msg = "DF-5C P2P v1.0.0\n\n" +
            "轻量级跨平台 P2P 加密组网客户端，支持 HTTPS/WSS 信令、STUN 打洞直连、中继回退与实时流量质量监测。\n\n" +
            "项目地址：\n$repoUrl"
        AlertDialog.Builder(this)
            .setTitle("关于 DF-5C P2P")
            .setMessage(msg)
            .setPositiveButton("打开项目主页") { _, _ ->
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(repoUrl)))
                } catch (_: Exception) {
                    Toast.makeText(this, "无法打开浏览器", Toast.LENGTH_SHORT).show()
                }
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    private fun showPortHistoryDialog() {
        val history = loadPortHistory()
        if (history.isEmpty()) {
            Toast.makeText(this, "暂无手动端口记忆", Toast.LENGTH_SHORT).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle("选择历史端口")
            .setItems(history.toTypedArray()) { _, which ->
                etExtraPorts.setText(history[which])
            }
            .setNeutralButton("清空记忆") { _, _ ->
                savePortHistory(emptyList())
                etExtraPorts.setText("")
                Toast.makeText(this, "已清空端口记忆列表", Toast.LENGTH_SHORT).show()
            }
            .setNegativeButton("关闭", null)
            .show()
    }

    private fun showPeerActionDialog(id: String, vip: String) {
        val extraExpr = etExtraPorts.text.toString().trim()
        val extraPorts = parsePortExpression(extraExpr)
        val scanLabel = if (extraPorts.isNotEmpty()) {
            "检测端口（$extraExpr）"
        } else {
            "检测端口（请先输入端口）"
        }
        val items = arrayOf("远程桌面（免确认）", "复制虚拟 IP ($vip)", scanLabel)
        AlertDialog.Builder(this)
            .setTitle(id)
            .setItems(items) { _, which ->
                when (which) {
                    0 -> {
                        if (vip.isBlank()) {
                            Toast.makeText(this, "该节点暂无虚拟 IP", Toast.LENGTH_SHORT).show()
                            return@setItems
                        }
                        val url = "http://$vip:5980/"
                        try {
                            startActivity(Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url)))
                        } catch (ex: Exception) {
                            Toast.makeText(this, "无法打开浏览器: ${ex.message}", Toast.LENGTH_SHORT).show()
                        }
                    }
                    1 -> {
                        val cb = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cb.setPrimaryClip(ClipData.newPlainText("virtual_ip", vip))
                        Toast.makeText(this, "已复制 $id 的虚拟 IP: $vip", Toast.LENGTH_SHORT).show()
                    }
                    2 -> {
                        if (extraPorts.isEmpty()) {
                            Toast.makeText(this, "请先在上方输入要检测的端口（如 22, 3389）", Toast.LENGTH_SHORT).show()
                            return@setItems
                        }
                        rememberPortInput(extraExpr)
                        val scanSet = extraPorts.sorted()
                        scanPeerPorts(id, vip, scanSet)
                    }
                }
            }
            .show()
    }

    private fun parsePortExpression(expr: String): List<Int> {
        val result = mutableListOf<Int>()
        for (rawPart in expr.split(",", ";", " ", "，")) {
            val part = rawPart.trim()
            if (part.isEmpty()) continue
            val dash = part.indexOf('-')
            if (dash > 0) {
                var s = part.substring(0, dash).trim().toIntOrNull() ?: continue
                var e = part.substring(dash + 1).trim().toIntOrNull() ?: continue
                if (s > e) { val t = s; s = e; e = t }
                s = s.coerceIn(1, 65535)
                e = e.coerceIn(1, 65535)
                for (port in s..e) {
                    if (result.size >= 200) break
                    if (!result.contains(port)) result.add(port)
                }
            } else {
                val port = part.toIntOrNull() ?: continue
                if (port in 1..65535 && !result.contains(port)) result.add(port)
            }
        }
        return result
    }

    private fun scanPeerPorts(id: String, vip: String, ports: List<Int>) {
        openPortsCache[vip] = "检测中..."
        renderPeers(lastPeersJson)
        Toast.makeText(this, "正在检测 $id 的 ${ports.size} 个端口...", Toast.LENGTH_SHORT).show()

        Thread {
            val openList = mutableListOf<String>()
            for (port in ports) {
                try {
                    Socket().use { sock ->
                        sock.connect(InetSocketAddress(vip, port), 500)
                        openList.add(port.toString())
                    }
                } catch (_: Throwable) { }
            }
            val result = if (openList.isNotEmpty()) openList.joinToString(",") else "所选未开放"
            runOnUiThread {
                openPortsCache[vip] = result
                renderPeers(lastPeersJson)
                logs.addFirst("[PORT] $id ($vip) 检测结果: $result")
                while (logs.size > 50) logs.removeLast()
                tvLogs.text = logs.joinToString("\n")
            }
        }.start()
    }
}
