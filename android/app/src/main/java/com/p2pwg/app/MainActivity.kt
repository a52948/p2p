package com.p2pwg.app

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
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
    private lateinit var etPeerId: EditText
    private lateinit var etLocalPort: EditText
    private lateinit var etWgPort: EditText
    private lateinit var btnToggle: Button
    private lateinit var tvStatus: TextView
    private lateinit var tvLogs: TextView

    private val logs = LinkedList<String>()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        etServerUrl = findViewById(R.id.etServerUrl)
        etNetwork = findViewById(R.id.etNetwork)
        etNodeId = findViewById(R.id.etNodeId)
        etToken = findViewById(R.id.etToken)
        etPsk = findViewById(R.id.etPsk)
        etPeerId = findViewById(R.id.etPeerId)
        etLocalPort = findViewById(R.id.etLocalPort)
        etWgPort = findViewById(R.id.etWgPort)
        btnToggle = findViewById(R.id.btnToggle)
        tvStatus = findViewById(R.id.tvStatus)
        tvLogs = findViewById(R.id.tvLogs)

        requestNotifPermission()
        loadPrefs()
        refreshButton()

        P2PForegroundService.onLogCallback = { line ->
            runOnUiThread {
                logs.addFirst(line)
                while (logs.size > 40) logs.removeLast()
                tvLogs.text = logs.joinToString("\n")
                refreshButton()
            }
        }

        btnToggle.setOnClickListener {
            if (Mobile.isRunning()) {
                val stopIntent = Intent(this, P2PForegroundService::class.java).apply {
                    action = P2PForegroundService.ACTION_STOP
                }
                startService(stopIntent)
                tvStatus.text = "状态：已停止"
                btnToggle.text = "启动代理"
            } else {
                savePrefs()
                val cfgJson = buildConfigJson()
                val startIntent = Intent(this, P2PForegroundService::class.java).apply {
                    action = P2PForegroundService.ACTION_START
                    putExtra(P2PForegroundService.EXTRA_CONFIG_JSON, cfgJson)
                }
                ContextCompat.startForegroundService(this, startIntent)
                tvStatus.text = "状态：正在启动..."
                btnToggle.text = "停止代理"
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshButton()
    }

    private fun refreshButton() {
        val running = try {
            Mobile.isRunning()
        } catch (_: Throwable) {
            false
        }
        btnToggle.text = if (running) "停止代理" else "启动代理"
        tvStatus.text = if (running) "状态：运行中" else "状态：未运行"
    }

    private fun buildConfigJson(): String {
        val peer = JSONObject().apply {
            put("peer_id", etPeerId.text.toString().trim())
            put("local_port", etLocalPort.text.toString().trim().toIntOrNull() ?: 40001)
        }
        val stunServers = JSONArray().apply {
            put("stun.cloudflare.com:3478")
            put("stun.l.google.com:19302")
            put("stun.miwifi.com:3478")
        }
        return JSONObject().apply {
            put("server_url", etServerUrl.text.toString().trim())
            put("network", etNetwork.text.toString().trim().ifEmpty { "default" })
            put("node_id", etNodeId.text.toString().trim())
            put("token", etToken.text.toString().trim())
            put("obfs_psk", etPsk.text.toString().trim())
            put("wg_listen_port", etWgPort.text.toString().trim().toIntOrNull() ?: 51820)
            put("stun_servers", stunServers)
            put("peers", JSONArray().put(peer))
        }.toString()
    }

    private fun savePrefs() {
        getSharedPreferences("p2pwg_prefs", Context.MODE_PRIVATE).edit()
            .putString("server_url", etServerUrl.text.toString().trim())
            .putString("network", etNetwork.text.toString().trim())
            .putString("node_id", etNodeId.text.toString().trim())
            .putString("token", etToken.text.toString().trim())
            .putString("obfs_psk", etPsk.text.toString().trim())
            .putString("peer_id", etPeerId.text.toString().trim())
            .putString("local_port", etLocalPort.text.toString().trim())
            .putString("wg_port", etWgPort.text.toString().trim())
            .apply()
    }

    private fun loadPrefs() {
        val p = getSharedPreferences("p2pwg_prefs", Context.MODE_PRIVATE)
        etServerUrl.setText(p.getString("server_url", "https://vpn.example.com"))
        etNetwork.setText(p.getString("network", "my-lan"))
        etNodeId.setText(p.getString("node_id", "android-1"))
        etToken.setText(p.getString("token", ""))
        etPsk.setText(p.getString("obfs_psk", ""))
        etPeerId.setText(p.getString("peer_id", "node-a"))
        etLocalPort.setText(p.getString("local_port", "40001"))
        etWgPort.setText(p.getString("wg_port", "51820"))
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
