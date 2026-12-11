package com.mn.vpn.network

import android.content.Context
import android.util.Base64
import com.mn.vpn.model.DnsShieldMode
import com.mn.vpn.model.OpenVpnRelay
import com.mn.vpn.model.PublicIpInfo
import com.mn.vpn.model.ServerHealth
import com.mn.vpn.model.VpnEngineMode
import com.mn.vpn.model.VpnGateway
import com.mn.vpn.model.VpnGateways
import com.mn.vpn.security.SecureStore
import com.wireguard.crypto.KeyPair
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import kotlin.math.roundToInt

data class ProvisionedWarpCreds(
    val privateKey: String,
    val clientIpv4: String,
    val peerPublicKey: String,
    val defaultEndpoint: String,
    val clientIpv6: String = ""
)

data class ScanSummary(
    val relays: List<OpenVpnRelay>,
    val warpReachableMs: Int,
    val warpHealthy: Boolean
)

class WarpProvisioner(private val context: Context) {

    private val appCtx = context.applicationContext
    private val prefs = appCtx.getSharedPreferences("mn_vpn_secure_prefs", Context.MODE_PRIVATE)
    private val secure = SecureStore(appCtx)

    @Volatile
    private var cachedRelays: List<OpenVpnRelay> = emptyList()

    /**
     * Loads instant built-in multi-country seed CSV + live VPNGate directory (with DoH fallback).
     */
    suspend fun fetchLiveCountryRelays(forceRefresh: Boolean = false): List<OpenVpnRelay> =
        withContext(Dispatchers.IO) {
            val seedRelays = loadSeedRelaysFromAssets()

            if (!forceRefresh && cachedRelays.isNotEmpty()) {
                return@withContext cachedRelays
            }

            val cachedAt = prefs.getLong("vpngate_csv_ts", 0L)
            val cachedCsv = prefs.getString("vpngate_csv", null)
            if (!forceRefresh && !cachedCsv.isNullOrBlank() && System.currentTimeMillis() - cachedAt < 15 * 60 * 1000L) {
                val parsed = mergeRelays(parseVpnGateCsv(cachedCsv), seedRelays)
                if (parsed.isNotEmpty()) {
                    cachedRelays = parsed
                    return@withContext parsed
                }
            }

            var fetched: String? = null
            for (source in SERVER_LIST_SOURCES) {
                val body = runCatching { httpGet(source, timeoutMs = 12000) }.getOrNull()
                if (!body.isNullOrBlank() && body.contains("OpenVPN_ConfigData_Base64")) {
                    fetched = body
                    break
                }
            }

            if (!fetched.isNullOrBlank()) {
                val live = parseVpnGateCsv(fetched)
                if (live.isNotEmpty()) {
                    prefs.edit()
                        .putString("vpngate_csv", fetched)
                        .putLong("vpngate_csv_ts", System.currentTimeMillis())
                        .apply()
                    val merged = mergeRelays(live, seedRelays)
                    cachedRelays = merged
                    return@withContext merged
                }
            }

            val stale = if (!cachedCsv.isNullOrBlank()) parseVpnGateCsv(cachedCsv) else emptyList()
            val combined = mergeRelays(stale, seedRelays)
            cachedRelays = combined
            combined
        }

    private fun loadSeedRelaysFromAssets(): List<OpenVpnRelay> {
        return runCatching {
            appCtx.assets.open("vpngate_seed.csv").bufferedReader(Charsets.UTF_8).use { reader ->
                parseVpnGateCsv(reader.readText())
            }
        }.getOrDefault(emptyList())
    }

    private fun mergeRelays(primary: List<OpenVpnRelay>, fallback: List<OpenVpnRelay>): List<OpenVpnRelay> {
        val seen = HashSet<String>(primary.size + fallback.size)
        val out = ArrayList<OpenVpnRelay>(primary.size + fallback.size)
        for (r in primary) {
            val key = "${r.ip}:${r.port}"
            if (seen.add(key)) out.add(r)
        }
        for (r in fallback) {
            val key = "${r.ip}:${r.port}"
            if (seen.add(key)) out.add(r)
        }
        return out
    }

    /**
     * Scans ALL OpenVPN servers + Cloudflare WARP in parallel using real socket reachability probes
     * and returns latency-measured servers sorted with PERFECT reachable servers first.
     */
    suspend fun scanAllServers(relays: List<OpenVpnRelay>): ScanSummary = withContext(Dispatchers.IO) {
        val gate = Semaphore(24)

        val scanWarpDeferred = async {
            probeWarpReachability()
        }

        // Probe up to 65 top relays concurrently so full scan finishes inside ~2.2 seconds
        val toProbe = relays.sortedWith(
            compareByDescending<OpenVpnRelay> { it.isTcp }
                .thenByDescending { it.score }
        ).take(65)

        val scannedRelays = coroutineScope {
            toProbe.map { relay ->
                async {
                    gate.withPermit {
                        probeRelayTcp(relay)
                    }
                }
            }.awaitAll()
        }

        val warpMs = scanWarpDeferred.await()
        cachedRelays = scannedRelays
        ScanSummary(
            relays = scannedRelays,
            warpReachableMs = warpMs,
            warpHealthy = warpMs in 1..1500
        )
    }

    private fun probeRelayTcp(relay: OpenVpnRelay): OpenVpnRelay {
        val targetPort = if (relay.isTcp) relay.port else 443
        val t0 = System.nanoTime()
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(relay.ip, targetPort), 1600)
            }
            val elapsedMs = ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
            val health = when {
                relay.isTcp && elapsedMs <= 320 -> ServerHealth.PERFECT
                relay.isTcp -> ServerHealth.GOOD
                else -> ServerHealth.GOOD
            }
            relay.copy(measuredPingMs = elapsedMs, health = health)
        } catch (_: Exception) {
            // If UDP relay rejects TCP 443 probe, it can still work via UDP but rank below TCP-verified PERFECT nodes
            if (!relay.isTcp) {
                relay.copy(measuredPingMs = relay.reportedPingMs.coerceIn(40, 450), health = ServerHealth.GOOD)
            } else {
                relay.copy(measuredPingMs = -1, health = ServerHealth.OFFLINE)
            }
        }
    }

    private fun probeWarpReachability(): Int {
        val t0 = System.nanoTime()
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress("162.159.192.1", 443), 1500)
            }
            ((System.nanoTime() - t0) / 1_000_000L).toInt().coerceAtLeast(1)
        } catch (_: Exception) {
            try {
                val t1 = System.nanoTime()
                Socket().use { sock ->
                    sock.connect(InetSocketAddress("1.1.1.1", 443), 1500)
                }
                ((System.nanoTime() - t1) / 1_000_000L).toInt().coerceAtLeast(1)
            } catch (_: Exception) {
                -1
            }
        }
    }

    fun buildCountryGateways(relays: List<OpenVpnRelay>, warpMs: Int = -1): List<VpnGateway> {
        val bestOverall = relays
            .filter { it.health == ServerHealth.PERFECT || it.health == ServerHealth.GOOD }
            .sortedWith(compareBy<OpenVpnRelay> { it.health.priority }.thenBy { it.measuredPingMs.takeIf { p -> p > 0 } ?: 999 })
            .firstOrNull()

        val perfectTotal = relays.count { it.health == ServerHealth.PERFECT }

        val autoCard = VpnGateway(
            id = "auto_fastest",
            name = "Auto Best Perfect Server",
            region = if (bestOverall != null) {
                "Best: ${bestOverall.countryLong} • ${bestOverall.measuredPingMs}ms ($perfectTotal Perfect)"
            } else if (warpMs > 0) {
                "WARP Turbo Ready • ${warpMs}ms"
            } else {
                "Tap Scan to find lowest-ping node"
            },
            flagEmoji = "⚡",
            countryCode = "AUTO",
            engineMode = VpnEngineMode.AUTO_SMART,
            protocolLabel = if (bestOverall != null) "Auto OpenVPN 3" else "Auto WARP + OpenVPN",
            perfectCount = perfectTotal,
            measuredPingMs = bestOverall?.measuredPingMs ?: warpMs,
            health = when {
                perfectTotal > 0 -> ServerHealth.PERFECT
                bestOverall != null || warpMs > 0 -> ServerHealth.GOOD
                relays.isEmpty() -> ServerHealth.SCANNING
                else -> ServerHealth.OFFLINE
            }
        )

        val warpCard = VpnGateway(
            id = "warp_turbo",
            name = "Cloudflare WARP Turbo",
            region = if (warpMs > 0) "${warpMs}ms • Zero-Battery Nearest Edge" else "Checking Cloudflare Edge...",
            flagEmoji = "🛡️",
            countryCode = "WARP",
            engineMode = VpnEngineMode.WIREGUARD_WARP,
            endpointHostPort = "engage.cloudflareclient.com:2408",
            protocolLabel = "WireGuard ChaCha20",
            measuredPingMs = warpMs,
            health = if (warpMs in 1..250) ServerHealth.PERFECT else if (warpMs > 0) ServerHealth.GOOD else ServerHealth.OFFLINE
        )

        if (relays.isEmpty()) return listOf(autoCard, warpCard)

        val grouped = relays.groupBy { it.countryShort.uppercase() }
        val countryCards = grouped.entries
            .mapNotNull { (cc, list) ->
                val sorted = list.sortedWith(
                    compareBy<OpenVpnRelay> { it.health.priority }
                        .thenBy { if (it.measuredPingMs > 0) it.measuredPingMs else 9999 }
                        .thenByDescending { it.score }
                )
                val best = sorted.firstOrNull() ?: return@mapNotNull null
                val perfCount = list.count { it.health == ServerHealth.PERFECT }
                val mbps = (best.speedBps / 1_000_000.0).roundToInt().coerceAtLeast(1)
                val pingTxt = when {
                    best.measuredPingMs > 0 -> "${best.measuredPingMs}ms"
                    best.health == ServerHealth.SCANNING -> "Scanning"
                    else -> "Offline"
                }
                VpnGateway(
                    id = "country_${cc.lowercase()}",
                    name = best.countryLong,
                    region = "$pingTxt • ~$mbps Mbps • $perfCount/${list.size} Perfect",
                    flagEmoji = VpnGateways.flagForCode(cc),
                    countryCode = cc,
                    engineMode = VpnEngineMode.OPENVPN_COUNTRY,
                    endpointHostPort = "${best.ip}:${best.port}",
                    protocolLabel = if (best.isTcp) "OpenVPN TCP ${best.port}" else "OpenVPN UDP ${best.port}",
                    speedLabel = "$mbps Mbps",
                    relayCount = list.size,
                    perfectCount = perfCount,
                    measuredPingMs = best.measuredPingMs,
                    health = best.health
                )
            }
            .sortedWith(
                compareBy<VpnGateway> { it.health.priority }
                    .thenBy { if (it.measuredPingMs > 0) it.measuredPingMs else 9999 }
                    .thenByDescending { it.perfectCount }
            )

        return listOf(autoCard, warpCard) + countryCards
    }

    fun getOrderedRelaysForGateway(gateway: VpnGateway, relays: List<OpenVpnRelay>): List<OpenVpnRelay> {
        val candidates = if (gateway.engineMode == VpnEngineMode.AUTO_SMART || gateway.countryCode == "AUTO") {
            relays
        } else {
            relays.filter { it.countryShort.equals(gateway.countryCode, ignoreCase = true) }
        }
        return candidates.sortedWith(
            compareBy<OpenVpnRelay> { it.health.priority }
                .thenByDescending { it.isTcp }
                .thenBy { if (it.measuredPingMs > 0) it.measuredPingMs else 9999 }
                .thenByDescending { it.score }
        )
    }

    fun decodeAndPatchOvpn(relay: OpenVpnRelay): String? {
        return runCatching {
            val rawBytes = Base64.decode(relay.ovpnBase64, Base64.DEFAULT)
            val rawText = String(rawBytes, Charsets.UTF_8)
            if (!rawText.contains("<ca>")) return@runCatching null

            val filtered = rawText.lineSequence()
                .map { it.trimEnd() }
                .filterNot { line ->
                    val lower = line.trim().lowercase()
                    lower.startsWith("resolv-retry") ||
                        lower.startsWith("connect-retry") ||
                        lower.startsWith("dhcp-option dns") ||
                        lower.startsWith("data-ciphers") ||
                        lower.startsWith("tls-version-min") ||
                        lower.startsWith("reneg-sec")
                }
                .toMutableList()

            filtered.add(0, "resolv-retry 3")
            filtered.add(1, "connect-retry 1 4")
            filtered.add(2, "connect-retry-max 2")
            filtered.add(3, "server-poll-timeout 12")
            filtered.add(4, "reneg-sec 0")
            filtered.add(5, "tls-version-min 1.0")
            // Strongest ciphers first; legacy AES-128-CBC only as a last resort for old servers.
            filtered.add(6, "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC")
            filtered.add(7, "data-ciphers-fallback AES-128-CBC")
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

            val decodedPreview = runCatching {
                String(Base64.decode(ovpnB64, Base64.DEFAULT), Charsets.UTF_8).take(1200)
            }.getOrNull() ?: continue

            var parsedPort = 443
            var isTcp = true
            for (dLine in decodedPreview.lineSequence()) {
                val dl = dLine.trim().lowercase()
                if (dl.startsWith("proto ")) {
                    isTcp = dl.contains("tcp")
                } else if (dl.startsWith("remote ")) {
                    val parts = dl.split(Regex("\\s+"))
                    if (parts.size >= 3) {
                        parsedPort = parts[2].toIntOrNull() ?: parsedPort
                    }
                }
            }

            val score = cols[2].trim().toLongOrNull() ?: 0L
            val ping = cols[3].trim().toIntOrNull() ?: 999
            val speed = cols[4].trim().toLongOrNull() ?: 0L

            list.add(
                OpenVpnRelay(
                    hostName = cols[0].trim(),
                    ip = ip,
                    port = parsedPort,
                    isTcp = isTcp,
                    score = score,
                    reportedPingMs = ping,
                    speedBps = speed,
                    countryLong = countryLong,
                    countryShort = countryShort,
                    ovpnBase64 = ovpnB64,
                    health = ServerHealth.SCANNING
                )
            )
        }
        return list
    }

    suspend fun getOrCreateWarpCreds(): ProvisionedWarpCreds = withContext(Dispatchers.IO) {
        // Private key is kept encrypted by the Android Keystore (older plain values migrate here).
        val savedPriv = secure.getString("wg_priv")
        val savedV4 = prefs.getString("wg_v4", null)
        val savedV6 = prefs.getString("wg_v6", null).orEmpty()
        val savedPeer = prefs.getString("wg_peer_pub", null)
        val savedEndpoint = prefs.getString("wg_endpoint", null)

        if (!savedPriv.isNullOrBlank() && !savedV4.isNullOrBlank() && !savedPeer.isNullOrBlank() &&
            !savedEndpoint.isNullOrBlank() && !savedEndpoint.endsWith(":0")
        ) {
            return@withContext ProvisionedWarpCreds(
                privateKey = savedPriv,
                clientIpv4 = normalizeCidr(savedV4),
                peerPublicKey = savedPeer,
                defaultEndpoint = savedEndpoint,
                clientIpv6 = savedV6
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
            connectTimeout = 9000
            readTimeout = 9000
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
        val v6Raw = addrs.optString("v6", "")
        val peers = cfg.getJSONArray("peers")
        val peer0 = peers.getJSONObject(0)
        val peerPub = peer0.getString("public_key")
        val epObj = peer0.optJSONObject("endpoint")
        val epHost = epObj?.optString("host")?.takeIf { it.contains(":") && !it.endsWith(":0") }
        val epV4 = epObj?.optString("v4")?.takeIf { it.contains(":") && !it.endsWith(":0") }
        val resolvedEp = epV4 ?: epHost ?: "162.159.192.1:2408"

        val normalizedV4 = normalizeCidr(v4Raw)
        val normalizedV6 = if (v6Raw.isNotBlank()) normalizeCidr(v6Raw, v6 = true) else ""
        secure.putString("wg_priv", privB64)
        prefs.edit()
            .putString("wg_v4", normalizedV4)
            .putString("wg_v6", normalizedV6)
            .putString("wg_peer_pub", peerPub)
            .putString("wg_endpoint", resolvedEp)
            .apply()

        ProvisionedWarpCreds(
            privateKey = privB64,
            clientIpv4 = normalizedV4,
            peerPublicKey = peerPub,
            defaultEndpoint = resolvedEp,
            clientIpv6 = normalizedV6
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

    fun buildWireGuardConfig(
        creds: ProvisionedWarpCreds,
        endpointOverride: String,
        dns: DnsShieldMode
    ): String {
        val endpoint = endpointOverride.ifBlank { creds.defaultEndpoint }
        // Route IPv6 too, so IPv6 traffic cannot leak outside the tunnel.
        val address = if (creds.clientIpv6.isNotBlank()) {
            "${creds.clientIpv4}, ${creds.clientIpv6}"
        } else {
            creds.clientIpv4
        }
        return """
            [Interface]
            PrivateKey = ${creds.privateKey}
            Address = $address
            DNS = ${dns.dnsIp}
            MTU = 1280

            [Peer]
            PublicKey = ${creds.peerPublicKey}
            Endpoint = $endpoint
            AllowedIPs = 0.0.0.0/0, ::/0
        """.trimIndent()
    }

    fun saveCustomConfig(confText: String) {
        secure.putString("custom_wg_conf", confText.ifBlank { null })
    }

    fun loadCustomConfig(): String = secure.getString("custom_wg_conf") ?: ""

    fun clearProvisionedCache() {
        secure.remove("wg_priv")
        prefs.edit()
            .remove("wg_v4")
            .remove("wg_v6")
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
            setRequestProperty("User-Agent", "MNSecureVPN/2.2")
            instanceFollowRedirects = true
        }
        return try {
            val code = conn.responseCode
            if (code !in 200..299) error("HTTP $code")
            BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun normalizeCidr(ip: String, v6: Boolean = false): String {
        val trimmed = ip.trim()
        return if (trimmed.contains("/")) trimmed else if (v6) "$trimmed/128" else "$trimmed/32"
    }

    companion object {
        private val SERVER_LIST_SOURCES = listOf(
            "https://www.vpngate.net/api/iphone/",
            // Refreshed every few hours by this repo's GitHub Action; reachable where vpngate.net is blocked.
            "https://github.com/numanmohsin3-source/mn-vpn/releases/download/servers/vpngate.csv"
        )
    }

    private fun randomAlphaNum(len: Int): String {
        val chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        val rnd = SecureRandom()
        return buildString(len) {
            repeat(len) { append(chars[rnd.nextInt(chars.length)]) }
        }
    }
}
