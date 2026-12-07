package com.mn.vpn.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.ServiceCompat
import com.mn.vpn.MainActivity
import com.mn.vpn.R
import com.tim.openvpn.model.CIDRIP
import com.tim.openvpn.utils.NetworkSpace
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

    @Volatile
    private var mtu: Int = 1450
    private var domain: String? = null
    private var localIp: CIDRIP? = null
    private var localIpv6: String? = null
    private val dnsList = mutableListOf<String>()
    private val routesV4 = NetworkSpace()
    private val routesV6 = NetworkSpace()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: ACTION_START
        if (action == ACTION_STOP) {
            stopEngineAndSelf()
            return START_NOT_STICKY
        }

        val configText = intent?.getStringExtra(EXTRA_CONFIG).orEmpty()
        val serverName = intent?.getStringExtra(EXTRA_SERVER_NAME) ?: "MN Secure VPN"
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

        MnOpenVpnBus.publish(OvpnState.CONNECTING, "Initializing OpenVPN 3 ($serverName)...")
        val client = MnOpenVpnClient(this, serverName, configText)
        activeClient = client
        MnOpenVpnBus.activeClient = client

        vpnThread = Thread({
            try {
                client.runLoop()
            } finally {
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
        }, "MnOvpn3Thread").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopActiveEngineOnly() {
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
        localIp = CIDRIP(address, prefix)
    }

    internal fun setLocalIpv6Addr(cidr: String) {
        localIpv6 = cidr
    }

    internal fun addTunRouteV4(cidrip: CIDRIP, include: Boolean) {
        routesV4.addIP(cidrip, include)
    }

    internal fun addTunRouteV4(dest: String, mask: String, gateway: String) {
        val route = CIDRIP(dest, mask)
        var include = true
        val curLocal = localIp
        if (curLocal != null) {
            val gwIp = NetworkSpace.IpAddress(CIDRIP(gateway, 32), false)
            val localNet = NetworkSpace.IpAddress(curLocal, true)
            if (localNet.containsNet(gwIp) || gateway == "255.255.255.255") {
                include = true
            }
        }
        route.normalise()
        routesV4.addIP(route, include)
    }

    internal fun addTunRouteV6(cidr: String, include: Boolean) {
        val parts = cidr.split("/")
        if (parts.size != 2) return
        runCatching {
            val addr = InetAddress.getAllByName(parts[0]).firstOrNull() as? Inet6Address ?: return
            val mask = parts[1].toInt()
            routesV6.addIPv6(addr, mask, include)
        }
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
                        if (!ipv6) {
                            val addr = NetworkSpace.IpAddress(CIDRIP(ipStr, la.prefixLength), true)
                            vec.add(addr.toString())
                        } else if (la.address is Inet6Address) {
                            val addr = NetworkSpace.IpAddress(la.address as Inet6Address, la.prefixLength, true)
                            vec.add(addr.toString())
                        }
                    }
                }
            }
        }
        return vec
    }

    internal fun establishTunFd(): Int {
        val builder = Builder()
        localIp?.let { builder.addAddress(it.ip, it.len) }
        localIpv6?.let {
            val parts = it.split("/")
            if (parts.size == 2) {
                runCatching { builder.addAddress(parts[0], parts[1].toInt()) }
            }
        }

        if (dnsList.isEmpty()) {
            dnsList.add("1.1.1.1")
            dnsList.add("1.0.0.1")
        }
        dnsList.forEach { dns ->
            runCatching { builder.addDnsServer(dns) }
        }
        builder.setMtu(mtu)

        val positiveV4 = routesV4.getPositiveIPList()
        if (positiveV4.isEmpty()) {
            builder.addRoute("0.0.0.0", 0)
        } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            for (inc in routesV4.getNetworks(true)) {
                runCatching { builder.addRoute(inc.prefix) }
            }
            for (exc in routesV4.getNetworks(false)) {
                runCatching { builder.excludeRoute(exc.prefix) }
            }
        } else {
            val multicast = NetworkSpace.IpAddress(CIDRIP("224.0.0.0", 3), true)
            for (r in positiveV4) {
                if (!multicast.containsNet(r)) {
                    runCatching { builder.addRoute(r.getIPv4Address(), r.networkMask) }
                }
            }
        }

        domain?.let { builder.addSearchDomain(it) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1) {
            builder.setUnderlyingNetworks(null)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }
        // Keep self out of VPN socket loop
        runCatching { builder.addDisallowedApplication(packageName) }
        builder.setSession("MN Secure VPN")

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
        private const val CHANNEL_ID = "mn_vpn_channel"
        private const val NOTIF_ID = 4412

        fun start(context: Context, serverName: String, ovpnConfig: String) {
            val intent = Intent(context, MnOpenVpnService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_SERVER_NAME, serverName)
                putExtra(EXTRA_CONFIG, ovpnConfig)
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
            googleDnsFallback = true
            connTimeout = 10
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
            val msg = status.message ?: "Handshake failed"
            MnOpenVpnBus.publish(OvpnState.ERROR, "Failed: $msg", msg)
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
            service.addTunRouteV4(CIDRIP(address, prefixLength), true)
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
            service.addTunRouteV4(CIDRIP(address, prefixLength), false)
        }
        return true
    }

    override fun tun_builder_reroute_gw(ipv4: Boolean, ipv6: Boolean, flags: Long): Boolean {
        val emulateExclude = 1L shl 16
        if ((flags and emulateExclude) != 0L) return true
        if (ipv4) service.addTunRouteV4("0.0.0.0", "0.0.0.0", "127.0.0.1")
        if (ipv6) service.addTunRouteV6("::/0", true)
        return true
    }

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
        // Silent in production; events report all needed lifecycle steps cleanly
    }
}
