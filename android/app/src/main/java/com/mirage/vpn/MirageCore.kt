package com.mirage.vpn

import org.json.JSONObject

data class CoreStatus(
    val connected: Boolean = false,
    val state: String = "disconnected",
    val server: String = "",
    val mode: String = "",
    val profileName: String = "",
    val probeInfo: String = "",
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val activeConns: Long = 0L,
    val uptimeSec: Long = 0L,
    val logs: List<String> = emptyList(),
    val lastError: String = ""
)

data class ParsedProfile(
    val ok: Boolean,
    val name: String = "",
    val serverAddr: String = "",
    val carrierMode: String = "",
    val decoyHost: String = "",
    val multiUser: Boolean = false,
    val error: String = ""
)

data class IpCheckResult(
    val ok: Boolean,
    val viaVpn: Boolean = false,
    val ip: String = "",
    val city: String = "",
    val country: String = "",
    val org: String = "",
    val rttMs: Long = 0L,
    val error: String = ""
)

object MirageCore {
    init {
        System.loadLibrary("mirage")
    }

    @JvmStatic
    external fun nativeStart(tunFd: Int, linkOrJson: String, modeOverride: String): String

    @JvmStatic
    external fun nativeStop()

    @JvmStatic
    external fun nativeGetStatus(): String

    @JvmStatic
    external fun nativeParseLink(linkOrJson: String): String

    @JvmStatic
    external fun nativeCheckIP(): String

    fun getStatus(): CoreStatus {
        return runCatching {
            val j = JSONObject(nativeGetStatus())
            val logArr = j.optJSONArray("logs")
            val logList = mutableListOf<String>()
            if (logArr != null) {
                for (i in 0 until logArr.length()) {
                    logList.add(logArr.optString(i))
                }
            }
            CoreStatus(
                connected = j.optBoolean("connected", false),
                state = j.optString("state", "disconnected"),
                server = j.optString("server", ""),
                mode = j.optString("mode", ""),
                profileName = j.optString("profile_name", ""),
                probeInfo = j.optString("probe_info", ""),
                txBytes = j.optLong("tx_bytes", 0L),
                rxBytes = j.optLong("rx_bytes", 0L),
                activeConns = j.optLong("active_conns", 0L),
                uptimeSec = j.optLong("uptime_sec", 0L),
                logs = logList
            )
        }.getOrElse { CoreStatus(state = "disconnected") }
    }

    fun parseLink(raw: String): ParsedProfile {
        return runCatching {
            val j = JSONObject(nativeParseLink(raw))
            ParsedProfile(
                ok = j.optBoolean("ok", false),
                name = j.optString("name", ""),
                serverAddr = j.optString("server_addr", ""),
                carrierMode = j.optString("carrier_mode", ""),
                decoyHost = j.optString("decoy_host", ""),
                multiUser = j.optBoolean("multi_user", false),
                error = j.optString("error", "")
            )
        }.getOrElse { ParsedProfile(ok = false, error = it.message ?: "parse error") }
    }

    fun checkIp(): IpCheckResult {
        return runCatching {
            val j = JSONObject(nativeCheckIP())
            IpCheckResult(
                ok = j.optBoolean("ok", false),
                viaVpn = j.optBoolean("via_vpn", false),
                ip = j.optString("ip", ""),
                city = j.optString("city", ""),
                country = j.optString("country", ""),
                org = j.optString("org", ""),
                rttMs = j.optLong("rtt_ms", 0L),
                error = j.optString("error", "")
            )
        }.getOrElse { IpCheckResult(ok = false, error = it.message ?: "check failed") }
    }
}
