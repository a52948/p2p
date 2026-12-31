package com.p2pwg.app

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import mobile.Mobile
import org.json.JSONArray
import org.json.JSONObject
import java.util.LinkedList

class MainActivity : AppCompatActivity() {

    private lateinit var etServerUrl: EditText
    private lateinit var etNetwork: EditText
    private lateinit var etNodeId: EditText
    private lateinit var etToken: EditText
    private lateinit var etPsk: EditText
    private lateinit var btnToggle: Button
    private lateinit var tvStatus: TextView
    private lateinit var tvLogs: TextView

    private val logs = LinkedList<String>()
    private val vpnPermReq = 200

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        etServerUrl = findViewById(R.id.etServerUrl)
        etNetwork = findViewById(R.id.etNetwork)
        etNodeId = findViewById(R.id.etNodeId)
        etToken = findViewById(R.id.etToken)
        etPsk = findViewById(R.id.etPsk)
        btnToggle = findViewById(R.id.btnToggle)
        tvStatus = findViewById(R.id.tvStatus)
        tvLogs = findViewById(R.id.tvLogs)

        requestNotifPermission()
        loadPrefs()
        refreshButton()

        P2PVpnService.onLogCallback = { line ->
            runOnUiThread {
                logs.addFirst(line)
                while (logs.size > 40) logs.removeLast()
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
                tvStatus.text = "状态：已断开"
                btnToggle.text = "连接 VPN"
            } else {
                savePrefs()
                val prep = VpnService.prepare(this)
                if (prep != null) {
                    startActivityForResult(prep, vpnPermReq)
                } else {
                    startVpnService()
                }
            }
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
        btnToggle.text = "断开 VPN"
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
        btnToggle.text = if (running) "断开 VPN" else "连接 VPN"
        tvStatus.text = if (running) "状态：已连接" else "状态：未连接"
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
}
