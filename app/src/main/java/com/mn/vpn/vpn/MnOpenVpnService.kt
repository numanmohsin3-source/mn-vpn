package com.mn.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.ServiceCompat
import com.mn.vpn.MainActivity
import com.mn.vpn.R
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import net.openvpn.ovpn3.ClientAPI_Config
import net.openvpn.ovpn3.ClientAPI_Event
import net.openvpn.ovpn3.ClientAPI_LogInfo
import net.openvpn.ovpn3.ClientAPI_OpenVPNClient
import net.openvpn.ovpn3.ClientAPI_StringVec
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

enum class OvpnState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    ERROR
}

data class OvpnBusSnapshot(
    val state: OvpnState = OvpnState.DISCONNECTED,
    val phaseText: String = "",
    val lastError: String = "",
    val bytesIn: Long = 0L,
    val bytesOut: Long = 0L
)

object MnOpenVpnBus {
    private val _snapshot = MutableStateFlow(OvpnBusSnapshot())
    val snapshot: StateFlow<OvpnBusSnapshot> = _snapshot.asStateFlow()

    @Volatile
    var activeClient: MnOpenVpnClient? = null

    private val recentLog = ArrayDeque<String>()

    @Synchronized
    fun appendLog(line: String) {
        if (line.isBlank()) return
        if (recentLog.size >= 40) recentLog.removeFirst()
        recentLog.addLast(line.trim())
    }

    @Synchronized
    fun lastLogLines(n: Int = 3): String = recentLog.toList().takeLast(n).joinToString(" | ")

    @Synchronized
    fun clearLog() = recentLog.clear()

    fun publish(state: OvpnState, phase: String = "", error: String = "") {
        _snapshot.value = _snapshot.value.copy(
            state = state,
            phaseText = phase,
            lastError = error
        )
    }

    fun readStats(): Pair<Long, Long> {
        val c = activeClient ?: return 0L to 0L
        return runCatching {
            val stats = c.transport_stats()
            stats.bytesIn to stats.bytesOut
        }.getOrDefault(0L to 0L)
    }
}

class MnOpenVpnService : VpnService() {

    private var vpnThread: Thread? = null
    private var activeClient: MnOpenVpnClient? = null
    private var tunFd: ParcelFileDescriptor? = null

    // Every engine start gets a new generation. A finished old engine thread must not
    // stop the service or close the tunnel of a newer engine (this used to kill failover).
    @Volatile
    private var generation: Int = 0
    private var forcedDns: List<String> = emptyList()
    private var sessionName: String = "MN Secure VPN"

    private data class RouteCidr(val ip: String, val prefix: Int, val include: Boolean)

    @Volatile
    private var mtu: Int = 1450
    private var domain: String? = null
    private var localIp: RouteCidr? = null
    private var localIpv6: String? = null
    private val dnsList = mutableListOf<String>()
    private val routesV4 = mutableListOf<RouteCidr>()
    private val routesV6 = mutableListOf<RouteCidr>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        if (action == ACTION_STOP) {
            stopEngineAndSelf()
            return START_NOT_STICKY
        }

        val configText = intent?.getStringExtra(EXTRA_CONFIG).orEmpty()
        val serverName = intent?.getStringExtra(EXTRA_SERVER_NAME) ?: "MN Secure VPN"
        forcedDns = intent?.getStringArrayListExtra(EXTRA_DNS).orEmpty()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (configText.isBlank()) {
            MnOpenVpnBus.publish(OvpnState.ERROR, "Empty config", "Missing OpenVPN profile")
            stopSelf()
            return START_NOT_STICKY
        }

        startForegroundCompat("Connecting to $serverName...")
        startEngine(serverName, configText)
        return START_NOT_STICKY
    }

    private fun startEngine(serverName: String, configText: String) {
        stopActiveEngineOnly()
        resetTunParams()

        MnOpenVpnBus.clearLog()
        MnOpenVpnBus.publish(OvpnState.CONNECTING, "Initializing OpenVPN 3 ($serverName)...")
        val myGen = ++generation
        val client = MnOpenVpnClient(this, serverName, configText)
        activeClient = client
        MnOpenVpnBus.activeClient = client

        vpnThread = Thread({
            try {
                client.runLoop()
            } catch (t: Throwable) {
                MnOpenVpnBus.publish(OvpnState.ERROR, "Engine error", t.message ?: t.javaClass.simpleName)
            } finally {
                // Only the current engine may tear the service down.
                if (myGen == generation) {
                    MnOpenVpnBus.activeClient = null
                    activeClient = null
                    runCatching { tunFd?.close() }
                    tunFd = null
                    if (MnOpenVpnBus.snapshot.value.state != OvpnState.ERROR) {
                        MnOpenVpnBus.publish(OvpnState.DISCONNECTED, "Disconnected")
                    }
                    stopForegroundCompat()
                    stopSelf()
                }
            }
        }, "MnOvpn3Thread").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopActiveEngineOnly() {
        generation++
        runCatching { activeClient?.stop() }
        MnOpenVpnBus.activeClient = null
        activeClient = null
        runCatching { vpnThread?.join(1200) }
        vpnThread = null
        runCatching { tunFd?.close() }
        tunFd = null
    }

    private fun stopEngineAndSelf() {
        stopActiveEngineOnly()
        MnOpenVpnBus.publish(OvpnState.DISCONNECTED, "Disconnected")
        stopForegroundCompat()
        stopSelf()
    }

    override fun onRevoke() {
        stopEngineAndSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopActiveEngineOnly()
        stopForegroundCompat()
        super.onDestroy()
    }

    private fun resetTunParams() {
        mtu = 1450
        domain = null
        localIp = null
        localIpv6 = null
        dnsList.clear()
        routesV4.clear()
        routesV6.clear()
    }

    internal fun setTunMtu(value: Int) {
        if (value in 1000..1500) mtu = value
    }

    internal fun setTunDomain(d: String) {
        domain = d
    }

    internal fun addTunDns(ip: String) {
        if (ip.isNotBlank() && !dnsList.contains(ip)) {
            dnsList.add(ip)
        }
    }

    internal fun setLocalIpv4(address: String, prefix: Int) {
        localIp = RouteCidr(address, prefix, true)
    }

    internal fun setLocalIpv6Addr(cidr: String) {
        localIpv6 = cidr
    }

    internal fun addTunRouteV4(address: String, prefix: Int, include: Boolean) {
        routesV4.add(RouteCidr(address, prefix.coerceIn(0, 32), include))
    }

    internal fun addTunRouteV4ByMask(dest: String, mask: String) {
        val prefix = subnetMaskToPrefix(mask)
        routesV4.add(RouteCidr(dest, prefix, true))
    }

    private fun subnetMaskToPrefix(mask: String): Int {
        if (!mask.contains(".")) return mask.toIntOrNull()?.coerceIn(0, 32) ?: 32
        return runCatching {
            val bytes = InetAddress.getByName(mask).address
            var bits = 0
            for (b in bytes) {
                bits += Integer.bitCount(b.toInt() and 0xFF)
            }
            bits.coerceIn(0, 32)
        }.getOrDefault(32)
    }

    internal fun addTunRouteV6(cidr: String, include: Boolean) {
        val parts = cidr.split("/")
        if (parts.size != 2) return
        val prefix = parts[1].toIntOrNull()?.coerceIn(0, 128) ?: return
        routesV6.add(RouteCidr(parts[0], prefix, include))
    }

    internal fun setSessionName(name: String) {
        if (name.isNotBlank()) sessionName = name.take(60)
    }

    internal fun getLocalNetworksVec(ipv6: Boolean): ClientAPI_StringVec {
        val vec = ClientAPI_StringVec()
        runCatching {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            for (net in cm.allNetworks) {
                val nc = cm.getNetworkCapabilities(net) ?: continue
                if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) continue
                val lp: LinkProperties = cm.getLinkProperties(net) ?: continue
                for (la in lp.linkAddresses) {
                    if ((la.address is Inet4Address && !ipv6) || (la.address is Inet6Address && ipv6)) {
                        val ipStr = la.address.hostAddress ?: continue
                        vec.add("$ipStr/${la.prefixLength}")
                    }
                }
            }
        }
        return vec
    }

    internal fun establishTunFd(): Int {
        val builder = Builder()
        localIp?.let { builder.addAddress(it.ip, it.prefix) }
        localIpv6?.let {
            val parts = it.split("/")
            if (parts.size == 2) {
                runCatching { builder.addAddress(parts[0], parts[1].toInt()) }
            }
        }

        // DNS Shield: the user's chosen resolvers always win over server-pushed DNS (no DNS leaks).
        val dnsToUse = forcedDns.ifEmpty { dnsList.toList() }.ifEmpty { listOf("1.1.1.1", "1.0.0.1") }
        dnsToUse.forEach { dns ->
            runCatching { builder.addDnsServer(dns) }
        }
        builder.setMtu(mtu)

        val positiveV4 = routesV4.filter { it.include }
        if (positiveV4.isEmpty()) {
            builder.addRoute("0.0.0.0", 0)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            for (r in positiveV4) {
                runCatching { builder.addRoute(IpPrefix(InetAddress.getByName(r.ip), r.prefix)) }
            }
            for (exc in routesV4.filter { !it.include }) {
                runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName(exc.ip), exc.prefix)) }
            }
        } else {
            for (r in positiveV4) {
                if (!r.ip.startsWith("224.") && !r.ip.startsWith("239.")) {
                    runCatching { builder.addRoute(r.ip, r.prefix) }
                }
            }
        }

        // IPv6 leak protection: send IPv6 into the tunnel. If the server gives no IPv6,
        // the tunnel drops it, so no IPv6 traffic can escape outside the VPN.
        val v6Includes = routesV6.filter { it.include }
        if (localIpv6 != null && v6Includes.isNotEmpty()) {
            for (r in v6Includes) runCatching { builder.addRoute(r.ip, r.prefix) }
        } else {
            runCatching { builder.addRoute("::", 0) }
        }

        domain?.let { builder.addSearchDomain(it) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            builder.setUnderlyingNetworks(null)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        // OpenVPN's own sockets are protected via socket_protect(), so this app's other
        // traffic (IP check, server list) goes through the tunnel like every other app.
        builder.setSession(sessionName)

        val pfd = builder.establish() ?: return -1
        tunFd = pfd
        return pfd.detachFd()
    }

    private fun startForegroundCompat(text: String) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(CHANNEL_ID, "MN Secure VPN", NotificationManager.IMPORTANCE_LOW).apply {
                setSound(null, null)
                enableVibration(false)
            }
            nm.createNotificationChannel(ch)
        }
        val launchIntent = Intent(this, MainActivity::class.java)
        val pi = PendingIntent.getActivity(
            this, 0, launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle("MN Secure VPN")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(pi)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceCompat.startForeground(
                this,
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        runCatching {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
            getSystemService(NotificationManager::class.java).cancel(NOTIF_ID)
        }
    }

    companion object {
        const val ACTION_START = "com.mn.vpn.OVPN_START"
        const val ACTION_STOP = "com.mn.vpn.OVPN_STOP"
        const val EXTRA_CONFIG = "extra_ovpn_cfg"
        const val EXTRA_SERVER_NAME = "extra_server_name"
        const val EXTRA_DNS = "extra_dns_list"
        private const val CHANNEL_ID = "mn_vpn_channel"
        private const val NOTIF_ID = 4412

        fun start(context: Context, serverName: String, ovpnConfig: String, dns: List<String>) {
            MnOpenVpnBus.publish(OvpnState.CONNECTING, "Starting $serverName...")
            val intent = Intent(context, MnOpenVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_SERVER_NAME, serverName)
                putExtra(EXTRA_CONFIG, ovpnConfig)
                putStringArrayListExtra(EXTRA_DNS, ArrayList(dns))
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, MnOpenVpnService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching { context.startService(intent) }
        }
    }
}

class MnOpenVpnClient(
    private val service: MnOpenVpnService,
    private val serverName: String,
    private val configText: String
) : ClientAPI_OpenVPNClient() {

    companion object {
        init {
            System.loadLibrary("ovpn3")
        }
    }

    fun runLoop() {
        val cfg = ClientAPI_Config().apply {
            content = configText
            tunPersist = true
            compressionMode = "asym"
            info = true
            allowLocalLanAccess = false
            retryOnAuthFailed = false
            enableRouteEmulation = false
            // Crucial for VPNGate / public OpenVPN compatibility (AES-128-CBC / SHA1)
            enableLegacyAlgorithms = true
            enableNonPreferredDCAlgorithms = true
            tlsCertProfileOverride = "legacy"
            googleDnsFallback = false
            connTimeout = 20
        }

        val eval = eval_config(cfg)
        if (eval.error) {
            MnOpenVpnBus.publish(
                OvpnState.ERROR,
                "Config error",
                eval.message ?: "Invalid OpenVPN config"
            )
            return
        }

        MnOpenVpnBus.publish(OvpnState.CONNECTING, "Dialing $serverName...")
        val status = connect()
        if (status.error) {
            val detail = MnOpenVpnBus.lastLogLines(2)
            val base = status.message ?: "Handshake failed"
            val msg = if (detail.isNotBlank()) "$base ($detail)" else base
            MnOpenVpnBus.publish(OvpnState.ERROR, "Failed: $base", msg)
        }
    }

    override fun socket_protect(socket: Int, remote: String?, ipv6: Boolean): Boolean {
        return service.protect(socket)
    }

    override fun tun_builder_new(): Boolean = true

    override fun tun_builder_set_layer(layer: Int): Boolean = layer == 3

    override fun tun_builder_set_remote_address(address: String?, ipv6: Boolean): Boolean = true

    override fun tun_builder_set_mtu(mtu: Int): Boolean {
        service.setTunMtu(mtu)
        return true
    }

    override fun tun_builder_add_dns_server(address: String?, ipv6: Boolean): Boolean {
        if (!address.isNullOrBlank()) service.addTunDns(address)
        return true
    }

    override fun tun_builder_add_search_domain(domain: String?): Boolean {
        if (!domain.isNullOrBlank()) service.setTunDomain(domain)
        return true
    }

    override fun tun_builder_add_address(
        address: String?,
        prefixLength: Int,
        gateway: String?,
        ipv6: Boolean,
        net30: Boolean
    ): Boolean {
        if (address.isNullOrBlank()) return false
        if (!ipv6) {
            service.setLocalIpv4(address, prefixLength)
        } else {
            service.setLocalIpv6Addr("$address/$prefixLength")
        }
        return true
    }

    override fun tun_builder_add_route(
        address: String?,
        prefixLength: Int,
        metric: Int,
        ipv6: Boolean
    ): Boolean {
        if (address.isNullOrBlank() || address == "remote_host") return false
        if (ipv6) {
            service.addTunRouteV6("$address/$prefixLength", true)
        } else {
            service.addTunRouteV4(address, prefixLength, true)
        }
        return true
    }

    override fun tun_builder_exclude_route(
        address: String?,
        prefixLength: Int,
        metric: Int,
        ipv6: Boolean
    ): Boolean {
        if (address.isNullOrBlank()) return false
        if (ipv6) {
            service.addTunRouteV6("$address/$prefixLength", false)
        } else {
            service.addTunRouteV4(address, prefixLength, false)
        }
        return true
    }

    override fun tun_builder_reroute_gw(ipv4: Boolean, ipv6: Boolean, flags: Long): Boolean {
        val emulateExclude = 1L shl 16
        if ((flags and emulateExclude) != 0L) return true
        if (ipv4) service.addTunRouteV4ByMask("0.0.0.0", "0.0.0.0")
        if (ipv6) service.addTunRouteV6("::/0", true)
        return true
    }

    // OpenVPN core 3.8 calls these while building the tunnel. Their library defaults return
    // false, which aborted every connection with "tun_builder_set_session_name failed".
    override fun tun_builder_set_session_name(name: String?): Boolean {
        if (!name.isNullOrBlank()) service.setSessionName(name)
        return true
    }

    override fun tun_builder_set_route_metric_default(metric: Int): Boolean = true

    override fun tun_builder_set_allow_family(af: Int, allow: Boolean): Boolean = true

    override fun tun_builder_set_adapter_domain_suffix(name: String?): Boolean = true

    override fun tun_builder_add_wins_server(address: String?): Boolean = true

    override fun tun_builder_add_proxy_bypass(bypassHost: String?): Boolean = true

    override fun tun_builder_set_proxy_auto_config_url(url: String?): Boolean = true

    override fun tun_builder_set_proxy_http(host: String?, port: Int): Boolean = true

    override fun tun_builder_set_proxy_https(host: String?, port: Int): Boolean = true

    override fun tun_builder_establish(): Int {
        return service.establishTunFd()
    }

    override fun tun_builder_get_local_networks(ipv6: Boolean): ClientAPI_StringVec {
        return service.getLocalNetworksVec(ipv6)
    }

    override fun pause_on_connection_timeout(): Boolean = false

    override fun event(event: ClientAPI_Event) {
        val name = event.name ?: ""
        val info = event.info ?: ""
        when (name) {
            "RESOLVE" -> MnOpenVpnBus.publish(OvpnState.CONNECTING, "Resolving $serverName...")
            "WAIT" -> MnOpenVpnBus.publish(OvpnState.CONNECTING, "Handshaking $serverName...")
            "CONNECTING" -> MnOpenVpnBus.publish(OvpnState.CONNECTING, "Securing TLS ($serverName)...")
            "GET_CONFIG" -> MnOpenVpnBus.publish(OvpnState.CONNECTING, "Configuring IP route...")
            "ASSIGN_IP" -> MnOpenVpnBus.publish(OvpnState.CONNECTING, "Assigning virtual IP...")
            "CONNECTED" -> MnOpenVpnBus.publish(OvpnState.CONNECTED, "Connected ($serverName)")
            "DISCONNECTED" -> {
                if (MnOpenVpnBus.snapshot.value.state != OvpnState.ERROR) {
                    MnOpenVpnBus.publish(OvpnState.DISCONNECTED, "Disconnected")
                }
            }
            else -> {
                if (event.error) {
                    val errText = "$name: $info".trim(':', ' ')
                    MnOpenVpnBus.publish(OvpnState.ERROR, "Error", errText)
                }
            }
        }
    }

    override fun log(arg0: ClientAPI_LogInfo?) {
        // Kept in memory only (never written to disk) so failures can show a real reason.
        arg0?.text?.let { MnOpenVpnBus.appendLog(it) }
    }
}
