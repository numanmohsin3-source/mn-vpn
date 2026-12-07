package com.mn.vpn.model

enum class VpnStatus {
    DISCONNECTED,
    PROVISIONING,
    CONNECTING,
    CONNECTED,
    ERROR
}

enum class VpnEngineMode {
    AUTO_SMART,
    OPENVPN_COUNTRY,
    WIREGUARD_WARP,
    WIREGUARD_CUSTOM
}

enum class ServerHealth(val label: String, val priority: Int) {
    PERFECT("PERFECT", 0),
    GOOD("READY", 1),
    SCANNING("SCANNING", 2),
    OFFLINE("OFFLINE", 3)
}

enum class DnsShieldMode(val label: String, val dnsIp: String, val subtitle: String) {
    FAST_SECURE("Cloudflare 1.1.1.1", "1.1.1.1, 1.0.0.1", "Ultra-fast encrypted DNS"),
    MALWARE_BLOCK("Anti-Malware Shield", "1.1.1.2, 1.0.0.2", "Blocks phishing & malware domains"),
    FAMILY_SAFE("Family & Ad Safe", "1.1.1.3, 1.0.0.3", "Blocks adult & malicious sites"),
    QUAD9_SEC("Quad9 Security", "9.9.9.9, 149.112.112.112", "Threat-intelligence blocked DNS")
}

data class OpenVpnRelay(
    val hostName: String,
    val ip: String,
    val port: Int,
    val isTcp: Boolean,
    val score: Long,
    val reportedPingMs: Int,
    val speedBps: Long,
    val countryLong: String,
    val countryShort: String,
    val ovpnBase64: String,
    val measuredPingMs: Int = -1,
    val health: ServerHealth = ServerHealth.SCANNING
)

data class VpnGateway(
    val id: String,
    val name: String,
    val region: String,
    val flagEmoji: String,
    val countryCode: String,
    val engineMode: VpnEngineMode,
    val endpointHostPort: String = "",
    val protocolLabel: String = "OpenVPN 3 Encrypted",
    val speedLabel: String = "",
    val relayCount: Int = 0,
    val perfectCount: Int = 0,
    val measuredPingMs: Int = -1,
    val health: ServerHealth = ServerHealth.SCANNING
)

data class PublicIpInfo(
    val ip: String = "Checking...",
    val country: String = "",
    val city: String = "",
    val isp: String = "",
    val isLoaded: Boolean = false
)

object VpnGateways {
    val staticDefaults = listOf(
        VpnGateway(
            id = "auto_fastest",
            name = "Auto Best Perfect Server",
            region = "Picks #1 Verified Reachable Node",
            flagEmoji = "⚡",
            countryCode = "AUTO",
            engineMode = VpnEngineMode.AUTO_SMART,
            protocolLabel = "Auto Scanner + Failover",
            health = ServerHealth.SCANNING
        ),
        VpnGateway(
            id = "warp_turbo",
            name = "Cloudflare WARP Turbo",
            region = "Zero-Battery Nearest Edge",
            flagEmoji = "🛡️",
            countryCode = "WARP",
            engineMode = VpnEngineMode.WIREGUARD_WARP,
            endpointHostPort = "engage.cloudflareclient.com:2408",
            protocolLabel = "WireGuard ChaCha20",
            health = ServerHealth.SCANNING
        )
    )

    fun flagForCode(code: String): String {
        val cc = code.trim().uppercase()
        if (cc.length != 2 || !cc[0].isLetter() || !cc[1].isLetter()) return "🌍"
        val first = Character.codePointAt(cc, 0) - 'A'.code + 0x1F1E6
        val second = Character.codePointAt(cc, 1) - 'A'.code + 0x1F1E6
        return String(Character.toChars(first)) + String(Character.toChars(second))
    }
}
