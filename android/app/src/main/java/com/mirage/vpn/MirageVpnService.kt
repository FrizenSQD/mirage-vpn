package com.mirage.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class MirageVpnService : VpnService() {

    companion object {
        private const val TAG = "MirageVpnService"
        private const val CHANNEL_ID = "mirage_vpn_channel"
        private const val NOTIF_ID = 1001

        const val ACTION_CONNECT = "com.mirage.vpn.CONNECT"
        const val ACTION_DISCONNECT = "com.mirage.vpn.DISCONNECT"
        const val EXTRA_LINK = "extra_link"
        const val EXTRA_MODE = "extra_mode"
        const val EXTRA_BYPASS_RU = "extra_bypass_ru"

        // Major Russian banks, marketplaces, gov portals and domestic services routed directly
        // to protect the VPN exit IP from domestic VPN-detection telemetry (D9).
        private val RU_BYPASS_PACKAGES = listOf(
            "ru.sberbankmobile",
            "com.idamob.tinkoff.android",
            "ru.alfabank.mobile.android",
            "ru.vtb24.mobilebanking.android",
            "ru.rostel", // Госуслуги
            "ru.ozon.app.android",
            "com.wildberries.ru",
            "ru.yandex.searchplugin",
            "ru.yandex.taxi",
            "ru.yandex.yandexmaps",
            "ru.yandex.mail",
            "ru.yandex.music",
            "ru.kinopoisk",
            "com.vkontakte.android",
            "com.vk.im",
            "ru.ok.android",
            "com.avito.android",
            "ru.vkusvill",
            "com.lenta.app",
            "ru.dublgis.dgismobile",
            "ru.russianpost.client",
            "ru.mts.mymts",
            "ru.megafon.mlk",
            "ru.beeline.services",
            "ru.tele2.mytele2",
            "ru.rutube.app",
            "ru.tutu.tutu_trains"
        )

        private val _status = MutableStateFlow(CoreStatus())
        val status: StateFlow<CoreStatus> = _status.asStateFlow()
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var vpnInterface: ParcelFileDescriptor? = null
    private var pollJob: Job? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopVpnTunnel()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val link = intent.getStringExtra(EXTRA_LINK).orEmpty()
                val mode = intent.getStringExtra(EXTRA_MODE).orEmpty()
                val bypassRu = intent.getBooleanExtra(EXTRA_BYPASS_RU, true)
                if (link.isBlank()) {
                    _status.value = CoreStatus(state = "error", lastError = "Ссылка подключения не задана")
                    stopSelf()
                    return START_NOT_STICKY
                }
                startForegroundCompat("Подключение MIRAGE…")
                startVpnTunnel(link, mode, bypassRu)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startVpnTunnel(link: String, mode: String, bypassRu: Boolean) {
        scope.launch {
            try {
                _status.value = CoreStatus(state = "connecting")
                stopTunnelInternal()

                val builder = Builder()
                    .setSession("MIRAGE v4.1")
                    .setMtu(1500)
                    .addAddress("10.19.0.2", 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("8.8.8.8")

                // IPv6 leak protection: capture ALL IPv6 into the TUN as well. The Go core answers
                // AAAA queries with empty results and drops IPv6 flows, so apps use IPv4 via MIRAGE
                // instead of silently leaking over the operator's native IPv6 path.
                runCatching {
                    builder.addAddress("fd19:6d69:7261::2", 126)
                    builder.addRoute("::", 0)
                }.onFailure { Log.w(TAG, "IPv6 capture unavailable on this device: ${it.message}") }

                // Exclude our own app so Go sockets dial the physical mobile/Wi-Fi network directly!
                runCatching { builder.addDisallowedApplication(packageName) }

                // Split-tunnel Russian domestic apps directly (only adds apps actually installed on device).
                if (bypassRu) {
                    var bypassed = 0
                    for (pkg in RU_BYPASS_PACKAGES) {
                        runCatching {
                            builder.addDisallowedApplication(pkg)
                            bypassed++
                        }
                    }
                    Log.i(TAG, "RU split-tunnel enabled: excluded $bypassed installed domestic apps")
                }

                val pfd = builder.establish()
                if (pfd == null) {
                    _status.value = CoreStatus(state = "error", lastError = "Система не выдала разрешение на VPN")
                    stopSelfCompat()
                    return@launch
                }
                vpnInterface = pfd

                val err = MirageCore.nativeStart(pfd.fd, link, mode)
                if (err.isNotEmpty()) {
                    Log.e(TAG, "nativeStart error: $err")
                    stopTunnelInternal()
                    _status.value = MirageCore.getStatus().copy(state = "error", lastError = err)
                    stopSelfCompat()
                    return@launch
                }

                val st = MirageCore.getStatus()
                _status.value = st
                updateNotification("Подключено · ${st.server} (${st.mode})")
                startPolling()
            } catch (e: Exception) {
                Log.e(TAG, "startVpnTunnel exception", e)
                stopTunnelInternal()
                _status.value = CoreStatus(state = "error", lastError = e.message ?: "Ошибка запуска VPN")
                stopSelfCompat()
            }
        }
    }

    private fun startPolling() {
        pollJob?.cancel()
        pollJob = scope.launch {
            while (isActive) {
                val st = MirageCore.getStatus()
                _status.value = st
                if (!st.connected && st.state != "connecting") {
                    break
                }
                delay(1000)
            }
        }
    }

    private fun stopTunnelInternal() {
        pollJob?.cancel()
        pollJob = null
        runCatching { MirageCore.nativeStop() }
        runCatching { vpnInterface?.close() }
        vpnInterface = null
    }

    private fun stopVpnTunnel() {
        scope.launch {
            stopTunnelInternal()
            _status.value = MirageCore.getStatus().copy(connected = false, state = "disconnected")
            stopSelfCompat()
        }
    }

    private fun stopSelfCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        stopSelf()
    }

    override fun onRevoke() {
        stopVpnTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnelInternal()
        scope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.notif_channel_name),
                NotificationManager.IMPORTANCE_LOW
            )
            ch.setShowBadge(false)
            getSystemService(NotificationManager::class.java)?.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, MirageVpnService::class.java).setAction(ACTION_DISCONNECT),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_mirage_notif)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, getString(R.string.btn_disconnect), stopIntent)
            .build()
    }

    private fun startForegroundCompat(text: String) {
        val notif = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotification(text: String) {
        getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, buildNotification(text))
    }
}
