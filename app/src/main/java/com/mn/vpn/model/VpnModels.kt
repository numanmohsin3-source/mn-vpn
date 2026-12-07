package com.mn.vpn.model

enum class VpnStatus {
    DISCONNECTED,
    PROVISIONING,
    CONNECTING,
    CONNECTED,
    ERROR
}

enum class DnsShieldMode(val label: String, val dnsIp: String, val subtitle: String) {
    FAST_SECURE("Cloudflare 1.1.1.1", "1.1.1.1, 1.0.0.1", "Ultra-fast encrypted DNS"),
    MALWARE_BLOCK("Anti-Malware Shield", "1.1.1.2, 1.0.0.2", "Blocks phishing & malware domains"),
    FAMILY_SAFE("Family & Ad Safe", "1.1.1.3, 1.0.0.3", "Blocks adult & malicious sites"),
    QUAD9_SEC("Quad9 Security", "9.9.9.9, 149.112.112.112", "Threat-intelligence blocked DNS")
}

data class VpnGateway(
    val id: String,
    val name: String,
    val region: String,
    val flagEmoji: String,
    val endpointHostPort: String,
    val protocolLabel: String = "WireGuard ChaCha20",
    val isCustom: Boolean = false
)

data class PublicIpInfo(
    val ip: String = "Checking...",
    val country: String = "",
    val city: String = "",
    val isp: String = "",
    val isLoaded: Boolean = false
)

object VpnGateways {
    val builtIn = listOf(
        VpnGateway("warp_auto", "Auto Fastest Edge", "Global Anycast (Nearest)", "⚡", "162.159.192.1:2408"),
        VpnGateway("warp_sg", "Singapore / Asia Edge", "Low-Latency Asia Node", "🇸🇬", "162.159.193.1:2408"),
        VpnGateway("warp_eu", "Europe Edge (Frankfurt)", "Encrypted EU Anycast", "🇩🇪", "162.159.195.1:2408"),
        VpnGateway("warp_us", "USA Edge (Port 4500)", "North America Anycast", "🇺🇸", "162.159.192.1:4500"),
        VpnGateway("warp_uk", "UK / Stealth Port 500", "Firewall-Bypass UDP 500", "🇬🇧", "162.159.193.1:500"),
        VpnGateway("warp_alt", "Cloudflare Core Edge", "High-Speed Direct Route", "🌐", "188.114.96.1:2408")
    )
}
