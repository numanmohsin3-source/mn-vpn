package com.mn.vpn.network

import android.content.Context
import com.mn.vpn.model.DnsShieldMode
import com.mn.vpn.model.PublicIpInfo
import com.mn.vpn.model.VpnGateway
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

data class ProvisionedWarpCreds(
    val privateKey: String,
    val clientIpv4: String,
    val peerPublicKey: String,
    val defaultEndpoint: String
)

class WarpProvisioner(context: Context) {

    private val prefs = context.getSharedPreferences("mn_vpn_secure_prefs", Context.MODE_PRIVATE)

    suspend fun getOrCreateWarpCreds(): ProvisionedWarpCreds = withContext(Dispatchers.IO) {
        val savedPriv = prefs.getString("wg_priv", null)
        val savedV4 = prefs.getString("wg_v4", null)
        val savedPeer = prefs.getString("wg_peer_pub", null)
        val savedEndpoint = prefs.getString("wg_endpoint", null)

        if (!savedPriv.isNullOrBlank() && !savedV4.isNullOrBlank() && !savedPeer.isNullOrBlank()) {
            return@withContext ProvisionedWarpCreds(
                privateKey = savedPriv,
                clientIpv4 = normalizeCidr(savedV4),
                peerPublicKey = savedPeer,
                defaultEndpoint = savedEndpoint ?: "162.159.192.1:2408"
            )
        }

        // Generate fresh WireGuard Curve25519 keypair strictly on-device (private key never leaves device)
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
            connectTimeout = 12000
            readTimeout = 12000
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
            error("Gateway registration failed (HTTP $code)")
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
        val epV4 = epObj?.optString("v4")?.takeIf { it.contains(":") } ?: "162.159.192.1:2408"

        val normalizedV4 = normalizeCidr(v4Raw)
        prefs.edit()
            .putString("wg_priv", privB64)
            .putString("wg_v4", normalizedV4)
            .putString("wg_peer_pub", peerPub)
            .putString("wg_endpoint", epV4)
            .apply()

        ProvisionedWarpCreds(
            privateKey = privB64,
            clientIpv4 = normalizedV4,
            peerPublicKey = peerPub,
            defaultEndpoint = epV4
        )
    }

    fun buildWireGuardConfig(
        creds: ProvisionedWarpCreds,
        gateway: VpnGateway,
        dns: DnsShieldMode
    ): String {
        val endpoint = gateway.endpointHostPort.ifBlank { creds.defaultEndpoint }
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
            PersistentKeepalive = 25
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
        // Primary: ipwho.is (HTTPS JSON with IP, country, city, ISP)
        runCatching {
            val body = httpGet("https://ipwho.is/")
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

        // Fallback: ipify.org
        runCatching {
            val body = httpGet("https://api.ipify.org?format=json")
            val ip = JSONObject(body).optString("ip", "")
            if (ip.isNotBlank()) {
                return@withContext PublicIpInfo(ip = ip, country = "Protected Edge", isp = "Cloudflare / ISP", isLoaded = true)
            }
        }

        PublicIpInfo(ip = "Unavailable", country = "Check Connection", isLoaded = false)
    }

    private fun httpGet(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 8000
            readTimeout = 8000
            setRequestProperty("User-Agent", "MNSecureVPN/1.0")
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
