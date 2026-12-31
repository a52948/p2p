package com.p2pwg.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import mobile.LogSink
import mobile.Mobile
import mobile.SocketProtector
import mobile.TunnelCallback

class P2PVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.p2pwg.app.START"
        const val ACTION_STOP = "com.p2pwg.app.STOP"
        const val EXTRA_CONFIG_JSON = "config_json"
        private const val CHANNEL_ID = "p2p_wg_vpn"
        private const val NOTIF_ID = 1001

        @Volatile
        var onLogCallback: ((String) -> Unit)? = null
    }

    private var vpnInterface: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val cfgJson = intent.getStringExtra(EXTRA_CONFIG_JSON) ?: return START_NOT_STICKY
                startForeground(NOTIF_ID, buildNotification("正在连接中心节点..."))
                Thread {
                    try {
                        val protector = object : SocketProtector {
                            override fun protect(fd: Int): Boolean {
                                return this@P2PVpnService.protect(fd)
                            }
                        }
                        val sink = object : LogSink {
                            override fun onLog(line: String?) {
                                if (line != null) {
                                    onLogCallback?.invoke(line)
                                    if (line.contains("mode=DIRECT")) {
                                        updateNotification("P2P 直连已建立")
                                    } else if (line.contains("[WG] embedded WireGuard UP")) {
                                        updateNotification("VPN 已连接")
                                    }
                                }
                            }
                        }
                        val tunCb = object : TunnelCallback {
                            override fun onTunnelReady(virtualIP: String?, subnet: String?) {
                                if (virtualIP.isNullOrEmpty()) return
                                establishTunnel(virtualIP, subnet ?: "10.10.0.0/24")
                            }
                        }
                        Mobile.start(cfgJson, protector, sink, tunCb)
                    } catch (e: Exception) {
                        onLogCallback?.invoke("[ERROR] ${e.message}")
                        stopVpn()
                    }
                }.start()
            }
        }
        return START_STICKY
    }

    private fun establishTunnel(virtualIP: String, subnet: String) {
        try {
            val parts = subnet.split("/")
            val netAddr = parts.getOrNull(0) ?: "10.10.0.0"
            val prefixLen = parts.getOrNull(1)?.toIntOrNull() ?: 24

            val builder = Builder()
                .setSession("P2P WG VPN")
                .addAddress(virtualIP, prefixLen)
                .addRoute(netAddr, prefixLen)
                .setMtu(1280)
                .addDisallowedApplication(packageName)

            val pfd = builder.establish()
                ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            vpnInterface = pfd
            Mobile.attachTunFD(pfd.fd)
            onLogCallback?.invoke("[VPN] TUN established ($virtualIP/$prefixLen)")
            updateNotification("VPN 已连接 ($virtualIP)")
        } catch (e: Exception) {
            onLogCallback?.invoke("[ERROR] establish VPN failed: ${e.message}")
            stopVpn()
        }
    }

    private fun stopVpn() {
        Mobile.stop()
        try {
            vpnInterface?.close()
        } catch (_: Exception) {
        }
        vpnInterface = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "P2P WG VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            getSystemService(NotificationManager::class.java).createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java)
        val pi = PendingIntent.getActivity(
            this, 0, openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("P2P WG VPN")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(text))
    }
}
