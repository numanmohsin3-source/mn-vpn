package com.mn.vpn.network

import android.content.Context
import android.util.Base64
import com.mn.vpn.model.DnsShieldMode
import com.mn.vpn.model.OpenVpnRelay
import com.mn.vpn.model.PublicIpInfo
import com.mn.vpn.model.VpnEngineMode
import com.mn.vpn.model.VpnGateway
import com.mn.vpn.model.VpnGateways
import com.wireguard.crypto.KeyPair
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import kotlin.math.roundToInt

data class ProvisionedWarpCreds(
    val privateKey: String,
    val clientIpv4: String,
    val peerPublicKey: String,
    val defaultEndpoint: String
)

class WarpProvisioner(context: Context) {

    private val prefs = context.getSharedPreferences("mn_vpn_secure_prefs", Context.MODE_PRIVATE)

    @Volatile
    private var cachedRelays: List<OpenVpnRelay> = emptyList()

    suspend fun fetchLiveCountryRelays(forceRefresh: Boolean = false): List<OpenVpnRelay> =
        withContext(Dispatchers.IO) {
            if (!forceRefresh && cachedRelays.isNotEmpty()) {
                return@withContext cachedRelays
            }

            // Use disk cache if < 20 min old unless user forced refresh
            val cachedAt = prefs.getLong("vpngate_csv_ts", 0L)
            val cachedCsv = prefs.getString("vpngate_csv", null)
            if (!forceRefresh && !cachedCsv.isNullOrBlank() && System.currentTimeMillis() - cachedAt < 20 * 60 * 1000L) {
                val parsed = parseVpnGateCsv(cachedCsv)
                if (parsed.isNotEmpty()) {
                    cachedRelays = parsed
                    return@withContext parsed
                }
            }

            val fetched = runCatching {
                httpGet("https://www.vpngate.net/api/iphone/", timeoutMs = 14000)
            }.getOrNull()

            if (!fetched.isNullOrBlank()) {
                val parsed = parseVpnGateCsv(fetched)
                if (parsed.isNotEmpty()) {
                    cachedRelays = parsed
                    prefs.edit()
                        .putString("vpngate_csv", fetched)
                        .putLong("vpngate_csv_ts", System.currentTimeMillis())
                        .apply()
                    return@withContext parsed
                }
            }

            // Fallback to stale disk cache if offline
            if (!cachedCsv.isNullOrBlank()) {
                val parsed = parseVpnGateCsv(cachedCsv)
                if (parsed.isNotEmpty()) {
                    cachedRelays = parsed
                    return@withContext parsed
                }
            }
            emptyList()
        }

    fun buildCountryGateways(relays: List<OpenVpnRelay>): List<VpnGateway> {
        if (relays.isEmpty()) return VpnGateways.staticDefaults

        val grouped = relays.groupBy { it.countryShort.uppercase() }
        val countryCards = grouped.entries
            .mapNotNull { (cc, list) ->
                val best = list.sortedWith(
                    compareByDescending<OpenVpnRelay> { it.score }
                        .thenBy { if (it.pingMs > 0) it.pingMs else 999 }
                ).firstOrNull() ?: return@mapNotNull null

                val mbps = (best.speedBps / 1_000_000.0).roundToInt().coerceAtLeast(1)
                val pingTxt = if (best.pingMs in 1..900) "${best.pingMs}ms" else "Online"
                VpnGateway(
                    id = "country_${cc.lowercase()}",
                    name = best.countryLong,
                    region = "$pingTxt • ~$mbps Mbps • ${list.size} server(s)",
                    flagEmoji = VpnGateways.flagForCode(cc),
                    countryCode = cc,
                    engineMode = VpnEngineMode.OPENVPN_COUNTRY,
                    endpointHostPort = best.ip,
                    protocolLabel = "OpenVPN 3 Encrypted",
                    speedLabel = "$mbps Mbps",
                    relayCount = list.size
                )
            }
            .sortedByDescending { gw ->
                relays.filter { it.countryShort.equals(gw.countryCode, ignoreCase = true) }
                    .maxOfOrNull { it.score } ?: 0L
            }

        return VpnGateways.staticDefaults + countryCards
    }

    fun getOrderedRelaysForGateway(gateway: VpnGateway, relays: List<OpenVpnRelay>): List<OpenVpnRelay> {
        val candidates = if (gateway.engineMode == VpnEngineMode.AUTO_SMART || gateway.countryCode == "AUTO") {
            relays
        } else {
            relays.filter { it.countryShort.equals(gateway.countryCode, ignoreCase = true) }
        }
        return candidates.sortedWith(
            compareBy<OpenVpnRelay> {
                val ping = if (it.pingMs in 1..800) it.pingMs else 400
                ping
            }.thenByDescending { it.score }
        )
    }

    fun decodeAndPatchOvpn(relay: OpenVpnRelay, dns: DnsShieldMode): String? {
        return runCatching {
            val rawBytes = Base64.decode(relay.ovpnBase64, Base64.DEFAULT)
            val rawText = String(rawBytes, Charsets.UTF_8)
            if (!rawText.contains("<ca>")) return@runCatching null

            val dnsIps = dns.dnsIp.split(",").map { it.trim() }.filter { it.isNotBlank() }
            val filtered = rawText.lineSequence()
                .map { it.trimEnd() }
                .filterNot { line ->
                    val lower = line.trim().lowercase()
                    lower.startsWith("resolv-retry") ||
                        lower.startsWith("connect-retry-max") ||
                        lower.startsWith("dhcp-option dns") ||
                        lower.startsWith("reneg-sec")
                }
                .toMutableList()

            // Fast failover & zero idle keepalive overhead
            filtered.add(0, "resolv-retry 4")
            filtered.add(1, "connect-retry 1 5")
            filtered.add(2, "connect-retry-max 2")
            filtered.add(3, "server-poll-timeout 6")
            filtered.add(4, "reneg-sec 0")
            dnsIps.forEach { ip ->
                filtered.add(5, "dhcp-option DNS $ip")
            }
            filtered.joinToString("\n")
        }.getOrNull()
    }

    private fun parseVpnGateCsv(csvText: String): List<OpenVpnRelay> {
        val list = ArrayList<OpenVpnRelay>(128)
        for (line in csvText.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("*") || trimmed.startsWith("#")) continue
            val cols = trimmed.split(',')
            if (cols.size < 15) continue
            val ovpnB64 = cols[14].trim()
            if (ovpnB64.length < 40) continue

            val ip = cols[1].trim()
            val countryLong = cols[5].trim()
            val countryShort = cols[6].trim().uppercase()
            if (ip.isBlank() || countryLong.isBlank() || countryShort.length != 2) continue

            val score = cols[2].trim().toLongOrNull() ?: 0L
            val ping = cols[3].trim().toIntOrNull() ?: 999
            val speed = cols[4].trim().toLongOrNull() ?: 0L

            list.add(
                OpenVpnRelay(
                    hostName = cols[0].trim(),
                    ip = ip,
                    score = score,
                    pingMs = ping,
                    speedBps = speed,
                    countryLong = countryLong,
                    countryShort = countryShort,
                    ovpnBase64 = ovpnB64
                )
            )
        }
        return list
    }

    suspend fun getOrCreateWarpCreds(): ProvisionedWarpCreds = withContext(Dispatchers.IO) {
        val savedPriv = prefs.getString("wg_priv", null)
        val savedV4 = prefs.getString("wg_v4", null)
        val savedPeer = prefs.getString("wg_peer_pub", null)
        val savedEndpoint = prefs.getString("wg_endpoint", null)

        if (!savedPriv.isNullOrBlank() && !savedV4.isNullOrBlank() && !savedPeer.isNullOrBlank() &&
            !savedEndpoint.isNullOrBlank() && !savedEndpoint.endsWith(":0")
        ) {
            return@withContext ProvisionedWarpCreds(
                privateKey = savedPriv,
                clientIpv4 = normalizeCidr(savedV4),
                peerPublicKey = savedPeer,
                defaultEndpoint = savedEndpoint
            )
        }

        val keyPair = KeyPair()
        val privB64 = keyPair.privateKey.toBase64()
        val pubB64 = keyPair.publicKey.toBase64()

        val installId = randomAlphaNum(22)
        val payload = JSONObject().apply {
            put("key", pubB64)
            put("install_id", installId)
            put("fcm_token", "$installId:APA91b" + randomAlphaNum(24))
            put("tos", "2026-01-01T00:00:00.000Z")
            put("model", "Android")
            put("type", "Android")
            put("locale", "en_US")
        }.toString()

        val url = URL("https://api.cloudflareclient.com/v0a2158/reg")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 10000
            readTimeout = 10000
            doOutput = true
            setRequestProperty("User-Agent", "okhttp/4.12.0")
            setRequestProperty("CF-Client-Version", "a-6.10-2158")
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
        }

        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { writer ->
            writer.write(payload)
            writer.flush()
        }

        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val body = BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
        conn.disconnect()

        if (code !in 200..299) {
            error("WARP registration failed (HTTP $code)")
        }

        val json = JSONObject(body)
        val cfg = json.getJSONObject("config")
        val iface = cfg.getJSONObject("interface")
        val addrs = iface.getJSONObject("addresses")
        val v4Raw = addrs.getString("v4")
        val peers = cfg.getJSONArray("peers")
        val peer0 = peers.getJSONObject(0)
        val peerPub = peer0.getString("public_key")
        val epObj = peer0.optJSONObject("endpoint")
        val epHost = epObj?.optString("host")?.takeIf { it.contains(":") && !it.endsWith(":0") }
        val epV4 = epObj?.optString("v4")?.takeIf { it.contains(":") && !it.endsWith(":0") }
        val resolvedEp = epV4 ?: epHost ?: "162.159.192.1:2408"

        val normalizedV4 = normalizeCidr(v4Raw)
        prefs.edit()
            .putString("wg_priv", privB64)
            .putString("wg_v4", normalizedV4)
            .putString("wg_peer_pub", peerPub)
            .putString("wg_endpoint", resolvedEp)
            .apply()

        ProvisionedWarpCreds(
            privateKey = privB64,
            clientIpv4 = normalizedV4,
            peerPublicKey = peerPub,
            defaultEndpoint = resolvedEp
        )
    }

    fun getWarpFallbackEndpoints(primary: String): List<String> =
        listOf(
            primary,
            "engage.cloudflareclient.com:2408",
            "162.159.192.1:4500",
            "162.159.193.1:500",
            "162.159.195.1:1701"
        ).distinct().filter { it.contains(":") && !it.endsWith(":0") }

    /**
     * Builds zero-idle-battery WireGuard config: omits PersistentKeepalive so mobile radio stays
     * asleep (0% idle wakeups) whenever screen is off or no background traffic flows.
     */
    fun buildWireGuardConfig(
        creds: ProvisionedWarpCreds,
        endpointOverride: String,
        dns: DnsShieldMode
    ): String {
        val endpoint = endpointOverride.ifBlank { creds.defaultEndpoint }
        return """
            [Interface]
            PrivateKey = ${creds.privateKey}
            Address = ${creds.clientIpv4}
            DNS = ${dns.dnsIp}
            MTU = 1280

            [Peer]
            PublicKey = ${creds.peerPublicKey}
            Endpoint = $endpoint
            AllowedIPs = 0.0.0.0/0
        """.trimIndent()
    }

    fun saveCustomConfig(confText: String) {
        prefs.edit().putString("custom_wg_conf", confText).apply()
    }

    fun loadCustomConfig(): String = prefs.getString("custom_wg_conf", "") ?: ""

    fun clearProvisionedCache() {
        prefs.edit()
            .remove("wg_priv")
            .remove("wg_v4")
            .remove("wg_peer_pub")
            .remove("wg_endpoint")
            .apply()
    }

    suspend fun fetchPublicIpInfo(): PublicIpInfo = withContext(Dispatchers.IO) {
        runCatching {
            val body = httpGet("https://ipwho.is/", timeoutMs = 8000)
            val obj = JSONObject(body)
            if (obj.optBoolean("success", true)) {
                val ip = obj.optString("ip", "")
                if (ip.isNotBlank()) {
                    val connObj = obj.optJSONObject("connection")
                    val isp = connObj?.optString("isp") ?: connObj?.optString("org") ?: "Encrypted Network"
                    return@withContext PublicIpInfo(
                        ip = ip,
                        country = obj.optString("country", "Unknown"),
                        city = obj.optString("city", ""),
                        isp = isp,
                        isLoaded = true
                    )
                }
            }
        }

        runCatching {
            val body = httpGet("https://api.ipify.org?format=json", timeoutMs = 7000)
            val ip = JSONObject(body).optString("ip", "")
            if (ip.isNotBlank()) {
                return@withContext PublicIpInfo(ip = ip, country = "Protected Edge", isp = "VPN Tunnel", isLoaded = true)
            }
        }

        PublicIpInfo(ip = "Checking...", country = "Verifying Route", isLoaded = false)
    }

    private fun httpGet(urlStr: String, timeoutMs: Int): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = timeoutMs
            readTimeout = timeoutMs
            setRequestProperty("User-Agent", "MNSecureVPN/2.0")
        }
        return try {
            BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun normalizeCidr(ip: String): String {
        val trimmed = ip.trim()
        return if (trimmed.contains("/")) trimmed else "$trimmed/32"
    }

    private fun randomAlphaNum(len: Int): String {
        val chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        val rnd = SecureRandom()
        return buildString(len) {
            repeat(len) { append(chars[rnd.nextInt(chars.length)]) }
        }
    }
}
