package com.p2pwg.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import mobile.LogSink
import mobile.Mobile

class P2PForegroundService : Service() {

    companion object {
        const val ACTION_START = "com.p2pwg.app.START"
        const val ACTION_STOP = "com.p2pwg.app.STOP"
        const val EXTRA_CONFIG_JSON = "config_json"
        private const val CHANNEL_ID = "p2p_wg_agent"
        private const val NOTIF_ID = 1001

        @Volatile
        var onLogCallback: ((String) -> Unit)? = null
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                Mobile.stop()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val cfgJson = intent.getStringExtra(EXTRA_CONFIG_JSON) ?: return START_NOT_STICKY
                startForeground(NOTIF_ID, buildNotification("运行中 - 正在连接中心节点..."))
                Thread {
                    try {
                        Mobile.start(cfgJson, null, object : LogSink {
                            override fun onLog(line: String?) {
                                if (line != null) {
                                    onLogCallback?.invoke(line)
                                    if (line.contains("mode=DIRECT")) {
                                        updateNotification("P2P 直连已建立")
                                    } else if (line.contains("[RELAY] connected")) {
                                        updateNotification("已连接 WSS 中继，正在尝试 P2P 打洞...")
                                    }
                                }
                            }
                        })
                    } catch (e: Exception) {
                        onLogCallback?.invoke("[ERROR] ${e.message}")
                        stopSelf()
                    }
                }.start()
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        Mobile.stop()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "P2P WG Agent",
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
            .setContentTitle("P2P WG Agent")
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
