package com.mirage.vpn

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import com.google.android.material.button.MaterialButton
import com.google.android.material.button.MaterialButtonToggleGroup
import com.google.android.material.materialswitch.MaterialSwitch
import com.google.android.material.textfield.TextInputEditText
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : AppCompatActivity() {

    companion object {
        private const val PREFS_NAME = "mirage_vpn_prefs"
        private const val KEY_LINK = "saved_link"
        private const val KEY_MODE = "saved_mode"
        private const val KEY_BYPASS_RU = "saved_bypass_ru"
    }

    private lateinit var txtStatus: TextView
    private lateinit var txtProfileMeta: TextView
    private lateinit var txtStats: TextView
    private lateinit var txtProbeInfo: TextView
    private lateinit var txtIpResult: TextView
    private lateinit var txtLogs: TextView
    private lateinit var btnToggleVpn: MaterialButton
    private lateinit var toggleTransport: MaterialButtonToggleGroup
    private lateinit var switchBypassRu: MaterialSwitch
    private lateinit var btnCheckIp: MaterialButton
    private lateinit var btnPasteLink: MaterialButton
    private lateinit var btnSaveLink: MaterialButton
    private lateinit var editLink: TextInputEditText

    private var currentState: CoreStatus = CoreStatus()

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            launchVpnService()
        } else {
            Toast.makeText(this, "Разрешение на VPN отклонено", Toast.LENGTH_SHORT).show()
        }
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional notification permission */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        txtStatus = findViewById(R.id.txtStatus)
        txtProfileMeta = findViewById(R.id.txtProfileMeta)
        txtStats = findViewById(R.id.txtStats)
        txtProbeInfo = findViewById(R.id.txtProbeInfo)
        txtIpResult = findViewById(R.id.txtIpResult)
        txtLogs = findViewById(R.id.txtLogs)
        btnToggleVpn = findViewById(R.id.btnToggleVpn)
        toggleTransport = findViewById(R.id.toggleTransport)
        switchBypassRu = findViewById(R.id.switchBypassRu)
        btnCheckIp = findViewById(R.id.btnCheckIp)
        btnPasteLink = findViewById(R.id.btnPasteLink)
        btnSaveLink = findViewById(R.id.btnSaveLink)
        editLink = findViewById(R.id.editLink)

        requestNotificationPermissionIfNeeded()
        restoreSavedProfile()
        handleIncomingIntent(intent)
        setupListeners()
        observeVpnStatus()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun prefs() = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private fun saveLinkSecure(raw: String) {
        prefs().edit().putString(KEY_LINK, SecureStore.encrypt(raw)).apply()
    }

    private fun restoreSavedProfile() {
        val stored = prefs().getString(KEY_LINK, "").orEmpty()
        val savedLink = SecureStore.decrypt(stored)
        // Migrate legacy plaintext links (v4.0.0) to Keystore-encrypted storage.
        if (savedLink.isNotBlank() && !SecureStore.isEncrypted(stored)) {
            saveLinkSecure(savedLink)
        }
        val savedMode = prefs().getString(KEY_MODE, "tls-mimic").orEmpty()
        val savedBypassRu = prefs().getBoolean(KEY_BYPASS_RU, true)
        if (savedLink.isNotBlank()) {
            editLink.setText(savedLink)
            parseAndPreviewLink(savedLink, showToast = false)
        }
        toggleTransport.check(if (savedMode == "h2") R.id.btnModeH2 else R.id.btnModeTls)
        switchBypassRu.isChecked = savedBypassRu
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val uri = intent?.data ?: return
        if (uri.scheme == "mirage") {
            val fullLink = uri.toString()
            editLink.setText(fullLink)
            saveAndParseLink(fullLink)
        }
    }

    private fun selectedMode(): String {
        return if (toggleTransport.checkedButtonId == R.id.btnModeH2) "h2" else "tls-mimic"
    }

    private fun setupListeners() {
        btnToggleVpn.setOnClickListener {
            if (currentState.connected || currentState.state == "connecting") {
                val stopIntent = Intent(this, MirageVpnService::class.java)
                    .setAction(MirageVpnService.ACTION_DISCONNECT)
                startService(stopIntent)
            } else {
                val rawLink = editLink.text?.toString()?.trim().orEmpty()
                if (rawLink.isBlank()) {
                    Toast.makeText(this, "Сначала вставьте ссылку mirage://v1/...", Toast.LENGTH_SHORT).show()
                    return@setOnClickListener
                }
                saveLinkSecure(rawLink)
                prefs().edit()
                    .putString(KEY_MODE, selectedMode())
                    .apply()

                val prepIntent = VpnService.prepare(this)
                if (prepIntent != null) {
                    vpnPermissionLauncher.launch(prepIntent)
                } else {
                    launchVpnService()
                }
            }
        }

        toggleTransport.addOnButtonCheckedListener { _, _, isChecked ->
            if (isChecked) {
                prefs().edit().putString(KEY_MODE, selectedMode()).apply()
            }
        }

        switchBypassRu.setOnCheckedChangeListener { _, isChecked ->
            prefs().edit().putBoolean(KEY_BYPASS_RU, isChecked).apply()
        }

        btnPasteLink.setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clipText = cm?.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
            if (clipText.isBlank()) {
                Toast.makeText(this, "Буфер обмена пуст", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            editLink.setText(clipText)
            saveAndParseLink(clipText)
        }

        btnSaveLink.setOnClickListener {
            val raw = editLink.text?.toString()?.trim().orEmpty()
            if (raw.isBlank()) {
                Toast.makeText(this, "Поле ссылки пусто", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            saveAndParseLink(raw)
        }

        btnCheckIp.setOnClickListener {
            btnCheckIp.isEnabled = false
            txtIpResult.visibility = View.VISIBLE
            txtIpResult.text = "Проверяем внешний IP и задержку…"
            lifecycleScope.launch {
                val res = withContext(Dispatchers.IO) { MirageCore.checkIp() }
                btnCheckIp.isEnabled = true
                txtIpResult.text = if (res.ok) {
                    val via = if (res.viaVpn) "Через MIRAGE VPN" else "Напрямую (без VPN)"
                    val loc = listOf(res.city, res.country).filter { it.isNotBlank() }.joinToString(", ")
                    "$via\nIP: ${res.ip} ($loc) · ${res.rttMs} мс\n${res.org}"
                } else {
                    "Ошибка проверки IP: ${res.error}"
                }
            }
        }
    }

    private fun saveAndParseLink(raw: String) {
        saveLinkSecure(raw)
        parseAndPreviewLink(raw, showToast = true)
    }

    private fun parseAndPreviewLink(raw: String, showToast: Boolean) {
        lifecycleScope.launch {
            val parsed = withContext(Dispatchers.IO) { MirageCore.parseLink(raw) }
            if (parsed.ok) {
                val badge = if (parsed.multiUser) "Multi-User 40B" else "PSK"
                txtProfileMeta.text = "${parsed.name}\n${parsed.serverAddr} · SNI: ${parsed.decoyHost} · $badge"
                if (showToast) {
                    Toast.makeText(this@MainActivity, "Профиль «${parsed.name}» сохранён", Toast.LENGTH_SHORT).show()
                }
            } else {
                txtProfileMeta.text = "Ошибка ссылки: ${parsed.error}"
                if (showToast) {
                    Toast.makeText(this@MainActivity, "Некорректная ссылка", Toast.LENGTH_SHORT).show()
                }
            }
        }
    }

    private fun launchVpnService() {
        val rawLink = editLink.text?.toString()?.trim().orEmpty()
        val intent = Intent(this, MirageVpnService::class.java)
            .setAction(MirageVpnService.ACTION_CONNECT)
            .putExtra(MirageVpnService.EXTRA_LINK, rawLink)
            .putExtra(MirageVpnService.EXTRA_MODE, selectedMode())
            .putExtra(MirageVpnService.EXTRA_BYPASS_RU, switchBypassRu.isChecked)
        ContextCompat.startForegroundService(this, intent)
    }

    private fun observeVpnStatus() {
        lifecycleScope.launch {
            MirageVpnService.status.collect { st ->
                currentState = st
                renderState(st)
            }
        }
    }

    private fun renderState(st: CoreStatus) {
        when {
            st.connected -> {
                txtStatus.text = getString(R.string.status_connected)
                txtStatus.setTextColor(ContextCompat.getColor(this, R.color.mirage_connected))
                btnToggleVpn.text = getString(R.string.btn_disconnect)
                btnToggleVpn.backgroundTintList =
                    ColorStateList.valueOf(ContextCompat.getColor(this, R.color.mirage_danger))
            }
            st.state == "connecting" -> {
                txtStatus.text = getString(R.string.status_connecting)
                txtStatus.setTextColor(ContextCompat.getColor(this, R.color.mirage_connecting))
                btnToggleVpn.text = getString(R.string.btn_connecting)
                btnToggleVpn.backgroundTintList =
                    ColorStateList.valueOf(ContextCompat.getColor(this, R.color.mirage_connecting))
            }
            st.state == "error" -> {
                txtStatus.text = "Ошибка: ${st.lastError.ifBlank { "нет связи" }}"
                txtStatus.setTextColor(ContextCompat.getColor(this, R.color.mirage_danger))
                btnToggleVpn.text = getString(R.string.btn_connect)
                btnToggleVpn.backgroundTintList =
                    ColorStateList.valueOf(ContextCompat.getColor(this, R.color.mirage_accent))
            }
            else -> {
                txtStatus.text = getString(R.string.status_disconnected)
                txtStatus.setTextColor(ContextCompat.getColor(this, R.color.mirage_text_primary))
                btnToggleVpn.text = getString(R.string.btn_connect)
                btnToggleVpn.backgroundTintList =
                    ColorStateList.valueOf(ContextCompat.getColor(this, R.color.mirage_accent))
            }
        }

        if (st.profileName.isNotBlank() && st.server.isNotBlank()) {
            txtProfileMeta.text = "${st.profileName}\n${st.server} · режим: ${st.mode}"
        }

        txtStats.text = "↑ ${formatBytes(st.txBytes)}  ·  ↓ ${formatBytes(st.rxBytes)}  ·  ${formatDuration(st.uptimeSec)}  ·  потоков: ${st.activeConns}"

        if (st.probeInfo.isNotBlank()) {
            txtProbeInfo.visibility = View.VISIBLE
            txtProbeInfo.text = "Калибровка канала: ${st.probeInfo}"
        } else {
            txtProbeInfo.visibility = View.GONE
        }

        if (st.logs.isNotEmpty()) {
            txtLogs.text = st.logs.takeLast(14).joinToString("\n")
        }
    }

    private fun formatBytes(bytes: Long): String {
        return when {
            bytes >= 1024 * 1024 -> String.format("%.2f МБ", bytes / (1024.0 * 1024.0))
            bytes >= 1024 -> String.format("%.1f КБ", bytes / 1024.0)
            else -> "$bytes Б"
        }
    }

    private fun formatDuration(sec: Long): String {
        val m = sec / 60
        val s = sec % 60
        return String.format("%02d:%02d", m, s)
    }
}
