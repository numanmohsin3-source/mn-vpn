package com.mn.vpn.ui

import android.app.Application
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mn.vpn.model.DnsShieldMode
import com.mn.vpn.model.OpenVpnRelay
import com.mn.vpn.model.PublicIpInfo
import com.mn.vpn.model.ServerHealth
import com.mn.vpn.model.VpnEngineMode
import com.mn.vpn.model.VpnGateway
import com.mn.vpn.model.VpnGateways
import com.mn.vpn.model.VpnStatus
import com.mn.vpn.network.WarpProvisioner
import com.mn.vpn.vpn.MnOpenVpnBus
import com.mn.vpn.vpn.OpenVpnManager
import com.mn.vpn.vpn.OvpnState
import com.mn.vpn.vpn.WireGuardManager
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class VpnUiState(
    val status: VpnStatus = VpnStatus.DISCONNECTED,
    val gateways: List<VpnGateway> = VpnGateways.staticDefaults,
    val selectedGateway: VpnGateway = VpnGateways.staticDefaults.first(),
    val selectedDns: DnsShieldMode = DnsShieldMode.MALWARE_BLOCK,
    val useCustomConfig: Boolean = false,
    val customConfigText: String = "",
    val publicIpInfo: PublicIpInfo = PublicIpInfo(),
    val originalIp: String = "",
    val activeNodeLabel: String = "",
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val elapsedSeconds: Long = 0L,
    val isScanning: Boolean = false,
    val autoScanEnabled: Boolean = true,
    val scanSummaryText: String = "Scanning available servers...",
    val perfectServerCount: Int = 0,
    val errorMessage: String? = null,
    val statusNote: String = "Ready • Auto-Scan finds Perfect servers"
)

class VpnViewModel(application: Application) : AndroidViewModel(application) {

    private val provisioner = WarpProvisioner(application)
    private val wgManager = WireGuardManager(application)
    private val openVpnManager = OpenVpnManager(application)

    private val _uiState = MutableStateFlow(
        VpnUiState(
            customConfigText = provisioner.loadCustomConfig(),
            status = if (wgManager.isRunning()) VpnStatus.CONNECTED else VpnStatus.DISCONNECTED
        )
    )
    val uiState: StateFlow<VpnUiState> = _uiState.asStateFlow()

    private var cachedRelays: List<OpenVpnRelay> = emptyList()
    private var lastWarpMs: Int = -1
    private var connectJob: Job? = null
    private var statsJob: Job? = null
    private var autoScanJob: Job? = null
    private var isUiInForeground: Boolean = true
    private var activeBackendIsOpenVpn: Boolean = false
    private var connectedAtMs: Long = 0L

    init {
        if (MnOpenVpnBus.snapshot.value.state == OvpnState.CONNECTED) {
            activeBackendIsOpenVpn = true
            connectedAtMs = System.currentTimeMillis()
            _uiState.update {
                it.copy(status = VpnStatus.CONNECTED, statusNote = MnOpenVpnBus.snapshot.value.phaseText)
            }
        }
        observeOpenVpnBus()
        refreshPublicIp(isInitial = true)
        scanAllServers(forceDirectoryRefresh = true)
    }

    private fun observeOpenVpnBus() {
        viewModelScope.launch {
            openVpnManager.busState.collect { snap ->
                if (!activeBackendIsOpenVpn) return@collect
                when (snap.state) {
                    OvpnState.CONNECTING -> {
                        if (_uiState.value.status == VpnStatus.CONNECTING && snap.phaseText.isNotBlank()) {
                            _uiState.update { it.copy(statusNote = snap.phaseText) }
                        }
                    }
                    OvpnState.CONNECTED -> {
                        if (_uiState.value.status == VpnStatus.CONNECTING) {
                            val label = _uiState.value.activeNodeLabel.ifBlank { _uiState.value.selectedGateway.name }
                            onTunnelConnected(label = label, isOpenVpn = true)
                        }
                    }
                    OvpnState.DISCONNECTED -> {
                        if (_uiState.value.status == VpnStatus.CONNECTED) {
                            markDisconnected("VPN Disconnected")
                        }
                    }
                    OvpnState.ERROR -> {
                        if (_uiState.value.status == VpnStatus.CONNECTED) {
                            markDisconnected(snap.lastError.ifBlank { "Tunnel closed" })
                        }
                    }
                }
            }
        }
    }

    fun prepareVpnPermission(): Intent? {
        return VpnService.prepare(getApplication())
    }

    fun setUiForeground(foreground: Boolean) {
        isUiInForeground = foreground
        if (foreground) {
            if (_uiState.value.status == VpnStatus.CONNECTED) {
                startStatsLoop()
            } else if (_uiState.value.autoScanEnabled) {
                startAutoScanLoop()
            }
        } else {
            // Stop ALL timers & background scans when minimized/screen off -> 0% battery wakeups
            statsJob?.cancel()
            statsJob = null
            autoScanJob?.cancel()
            autoScanJob = null
        }
    }

    fun toggleAutoScan(enabled: Boolean) {
        _uiState.update { it.copy(autoScanEnabled = enabled) }
        if (enabled && isUiInForeground && _uiState.value.status == VpnStatus.DISCONNECTED) {
            scanAllServers(forceDirectoryRefresh = false)
            startAutoScanLoop()
        } else {
            autoScanJob?.cancel()
            autoScanJob = null
        }
    }

    private fun startAutoScanLoop() {
        autoScanJob?.cancel()
        if (!isUiInForeground || !_uiState.value.autoScanEnabled) return
        autoScanJob = viewModelScope.launch {
            while (isUiInForeground && _uiState.value.autoScanEnabled) {
                delay(22000L)
                if (_uiState.value.status == VpnStatus.DISCONNECTED && !_uiState.value.isScanning) {
                    scanAllServers(forceDirectoryRefresh = false)
                }
            }
        }
    }

    fun scanAllServers(forceDirectoryRefresh: Boolean = true) {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isScanning = true,
                    scanSummaryText = "Scanning live servers & ping..."
                )
            }
            val rawRelays = provisioner.fetchLiveCountryRelays(forceRefresh = forceDirectoryRefresh)
            // Show countries immediately while scanning
            if (rawRelays.isNotEmpty() && cachedRelays.isEmpty()) {
                val quickCards = provisioner.buildCountryGateways(rawRelays, lastWarpMs)
                _uiState.update { it.copy(gateways = quickCards) }
            }

            val summary = provisioner.scanAllServers(rawRelays)
            cachedRelays = summary.relays
            lastWarpMs = summary.warpReachableMs

            val cards = provisioner.buildCountryGateways(summary.relays, summary.warpReachableMs)
            val perfectNodes = summary.relays.count { it.health == ServerHealth.PERFECT }
            val readyNodes = summary.relays.count { it.health == ServerHealth.PERFECT || it.health == ServerHealth.GOOD }
            val bestNode = summary.relays
                .filter { it.health == ServerHealth.PERFECT || it.health == ServerHealth.GOOD }
                .minByOrNull { if (it.measuredPingMs > 0) it.measuredPingMs else 9999 }

            val banner = when {
                perfectNodes > 0 && bestNode != null ->
                    "$perfectNodes PERFECT servers online • Best: ${bestNode.countryLong} (${bestNode.measuredPingMs}ms)"
                readyNodes > 0 && bestNode != null ->
                    "$readyNodes servers reachable • Best: ${bestNode.countryLong} (${bestNode.measuredPingMs}ms)"
                summary.warpHealthy ->
                    "WARP Edge reachable (${summary.warpReachableMs}ms) • Tap Connect"
                else ->
                    "Could not reach servers right now. Check mobile data/Wi-Fi & tap Scan."
            }

            _uiState.update { cur ->
                val updatedSelected = cards.firstOrNull { it.id == cur.selectedGateway.id } ?: cards.first()
                cur.copy(
                    gateways = cards,
                    selectedGateway = updatedSelected,
                    isScanning = false,
                    perfectServerCount = perfectNodes,
                    scanSummaryText = banner
                )
            }
            if (isUiInForeground && _uiState.value.autoScanEnabled && _uiState.value.status == VpnStatus.DISCONNECTED) {
                startAutoScanLoop()
            }
        }
    }

    fun selectGateway(gateway: VpnGateway) {
        val wasConnected = _uiState.value.status == VpnStatus.CONNECTED
        _uiState.update {
            it.copy(
                selectedGateway = gateway,
                useCustomConfig = false,
                statusNote = "Selected: ${gateway.name}"
            )
        }
        if (wasConnected) {
            reconnect()
        }
    }

    fun selectDns(dns: DnsShieldMode) {
        val wasConnected = _uiState.value.status == VpnStatus.CONNECTED
        _uiState.update { it.copy(selectedDns = dns) }
        if (wasConnected) {
            reconnect()
        }
    }

    fun saveAndUseCustomConfig(confText: String) {
        val clean = confText.trim()
        provisioner.saveCustomConfig(clean)
        _uiState.update {
            it.copy(
                customConfigText = clean,
                useCustomConfig = clean.isNotBlank(),
                statusNote = if (clean.isNotBlank()) "Custom WireGuard profile selected" else "Auto mode selected"
            )
        }
    }

    fun toggleCustomMode(enabled: Boolean) {
        if (enabled && _uiState.value.customConfigText.isBlank()) return
        _uiState.update { it.copy(useCustomConfig = enabled) }
    }

    fun connectBestPerfectAuto() {
        val autoGw = _uiState.value.gateways.firstOrNull { it.engineMode == VpnEngineMode.AUTO_SMART }
            ?: VpnGateways.staticDefaults.first()
        _uiState.update { it.copy(selectedGateway = autoGw, useCustomConfig = false) }
        connect()
    }

    fun connect() {
        val curStatus = _uiState.value.status
        if (curStatus == VpnStatus.CONNECTING || curStatus == VpnStatus.PROVISIONING) return

        autoScanJob?.cancel()
        connectJob?.cancel()
        connectJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    status = VpnStatus.PROVISIONING,
                    errorMessage = null,
                    activeNodeLabel = "",
                    statusNote = "Preparing fastest verified route..."
                )
            }

            try {
                val cur = _uiState.value
                wgManager.disconnect()
                openVpnManager.stop()

                if (cur.useCustomConfig && cur.customConfigText.isNotBlank()) {
                    connectWireGuardVerified(listOf(cur.customConfigText), "Custom WireGuard")
                    return@launch
                }

                // Ensure relays are scanned once if user clicked Connect before first scan finished
                if (cachedRelays.isEmpty()) {
                    val fetched = provisioner.fetchLiveCountryRelays(forceRefresh = false)
                    val summary = provisioner.scanAllServers(fetched)
                    cachedRelays = summary.relays
                    lastWarpMs = summary.warpReachableMs
                    val cards = provisioner.buildCountryGateways(summary.relays, summary.warpReachableMs)
                    _uiState.update { it.copy(gateways = cards) }
                }

                when (cur.selectedGateway.engineMode) {
                    VpnEngineMode.WIREGUARD_WARP -> {
                        val warpOk = tryConnectWarpMultiPort(cur.selectedDns)
                        if (!warpOk) {
                            connectBestOpenVpnWithFailover(cur.selectedGateway, cur.selectedDns)
                        }
                    }

                    VpnEngineMode.OPENVPN_COUNTRY -> {
                        connectBestOpenVpnWithFailover(cur.selectedGateway, cur.selectedDns)
                    }

                    VpnEngineMode.AUTO_SMART, VpnEngineMode.WIREGUARD_CUSTOM -> {
                        val ovpnOk = runCatching {
                            connectBestOpenVpnWithFailover(cur.selectedGateway, cur.selectedDns)
                            true
                        }.getOrDefault(false)

                        if (!ovpnOk) {
                            val warpOk = tryConnectWarpMultiPort(cur.selectedDns)
                            if (!warpOk) {
                                error("No reachable VPN server responded. Tap 'Scan Now' or switch Wi-Fi/Data.")
                            }
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                wgManager.disconnect()
                openVpnManager.stop()
                _uiState.update {
                    it.copy(
                        status = VpnStatus.ERROR,
                        errorMessage = e.message ?: "Connection failed. Check internet and tap Scan.",
                        statusNote = "Connection failed"
                    )
                }
            }
        }
    }

    private suspend fun tryConnectWarpMultiPort(dns: DnsShieldMode): Boolean {
        _uiState.update {
            it.copy(
                status = VpnStatus.PROVISIONING,
                statusNote = "Registering Cloudflare WARP keys..."
            )
        }
        val creds = runCatching { provisioner.getOrCreateWarpCreds() }.getOrElse {
            provisioner.clearProvisionedCache()
            return false
        }
        val endpoints = provisioner.getWarpFallbackEndpoints(creds.defaultEndpoint)
        val configs = endpoints.map { ep -> provisioner.buildWireGuardConfig(creds, ep, dns) }
        return runCatching {
            connectWireGuardVerified(configs, "Cloudflare WARP Edge")
            true
        }.getOrDefault(false)
    }

    private suspend fun connectWireGuardVerified(configCandidates: List<String>, label: String) {
        activeBackendIsOpenVpn = false
        for ((idx, cfgText) in configCandidates.withIndex()) {
            _uiState.update {
                it.copy(
                    status = VpnStatus.CONNECTING,
                    statusNote = "Testing WireGuard port ${idx + 1}/${configCandidates.size}..."
                )
            }
            wgManager.disconnect()
            wgManager.connect("mn_secure_wg", cfgText) { newState ->
                if (newState == Tunnel.State.DOWN &&
                    !activeBackendIsOpenVpn &&
                    _uiState.value.status == VpnStatus.CONNECTED
                ) {
                    markDisconnected("Tunnel disconnected")
                }
            }

            var handshakeOk = false
            for (step in 0 until 16) {
                delay(500L)
                val rx = wgManager.getStatistics()?.totalRx() ?: 0L
                if (rx > 0L) {
                    handshakeOk = true
                    break
                }
            }

            if (handshakeOk) {
                onTunnelConnected(label = label, isOpenVpn = false)
                return
            }
        }
        wgManager.disconnect()
        error("WireGuard server did not answer (UDP may be blocked on this network).")
    }

    private suspend fun connectBestOpenVpnWithFailover(gateway: VpnGateway, dns: DnsShieldMode) {
        activeBackendIsOpenVpn = true
        val ordered = provisioner.getOrderedRelaysForGateway(gateway, cachedRelays)
            .filter { it.health != ServerHealth.OFFLINE }
            .ifEmpty { provisioner.getOrderedRelaysForGateway(gateway, cachedRelays) }
            .take(6)
        val dnsServers = dns.dnsIp.split(",").map { it.trim() }.filter { it.isNotEmpty() }
        var lastError = ""

        if (ordered.isEmpty()) {
            error("No servers available for ${gateway.name}. Tap 'Scan Now'.")
        }

        for ((idx, relay) in ordered.withIndex()) {
            val ovpnText = provisioner.decodeAndPatchOvpn(relay) ?: continue
            val pingTag = if (relay.measuredPingMs > 0) "${relay.measuredPingMs}ms" else "live"
            val nodeTitle = "${relay.countryLong} • ${relay.ip} ($pingTag)"
            _uiState.update {
                it.copy(
                    status = VpnStatus.CONNECTING,
                    activeNodeLabel = nodeTitle,
                    statusNote = "Connecting $nodeTitle [${idx + 1}/${ordered.size}]..."
                )
            }

            openVpnManager.stop()
            delay(600L)
            openVpnManager.start(relay.countryLong, ovpnText, dnsServers)

            // Volunteer servers can need 10-20s for the TLS handshake. Only the engine's own
            // CONNECTED event counts (another VPN app being active must not look like success).
            var connected = false
            for (step in 0 until 50) {
                delay(500L)
                val busSnap = openVpnManager.busState.value
                if (busSnap.state == OvpnState.CONNECTED) {
                    connected = true
                    break
                }
                if (busSnap.state == OvpnState.ERROR) {
                    lastError = busSnap.lastError
                    break
                }
                if (busSnap.state == OvpnState.DISCONNECTED && step >= 6) {
                    break
                }
            }

            if (connected) {
                if (_uiState.value.status != VpnStatus.CONNECTED) {
                    onTunnelConnected(label = nodeTitle, isOpenVpn = true)
                }
                return
            }
        }

        openVpnManager.stop()
        val reason = if (lastError.isNotBlank()) " Last error: ${lastError.take(160)}" else ""
        error("Servers did not respond. Tap 'Scan Now' or try another country.$reason")
    }

    private fun onTunnelConnected(label: String, isOpenVpn: Boolean) {
        connectedAtMs = System.currentTimeMillis()
        _uiState.update {
            it.copy(
                status = VpnStatus.CONNECTED,
                activeNodeLabel = label,
                elapsedSeconds = 0L,
                rxBytes = 0L,
                txBytes = 0L,
                statusNote = if (isOpenVpn) {
                    "PROTECTED • $label • 0% Idle Battery"
                } else {
                    "WireGuard Connected • $label"
                }
            )
        }
        if (isUiInForeground) {
            startStatsLoop()
        }
        viewModelScope.launch {
            delay(1000L)
            refreshPublicIp(isInitial = false)
        }
    }

    fun disconnect() {
        connectJob?.cancel()
        viewModelScope.launch {
            statsJob?.cancel()
            wgManager.disconnect()
            openVpnManager.stop()
            markDisconnected("Disconnected • 0% Battery Usage")
            delay(700L)
            refreshPublicIp(isInitial = false)
            if (isUiInForeground && _uiState.value.autoScanEnabled) {
                startAutoScanLoop()
            }
        }
    }

    private fun markDisconnected(note: String) {
        statsJob?.cancel()
        statsJob = null
        _uiState.update {
            it.copy(
                status = VpnStatus.DISCONNECTED,
                rxBytes = 0L,
                txBytes = 0L,
                elapsedSeconds = 0L,
                activeNodeLabel = "",
                statusNote = note
            )
        }
    }

    private fun reconnect() {
        connectJob?.cancel()
        viewModelScope.launch {
            wgManager.disconnect()
            openVpnManager.stop()
            delay(400L)
            connect()
        }
    }

    fun refreshPublicIp(isInitial: Boolean = false) {
        viewModelScope.launch {
            val info = provisioner.fetchPublicIpInfo()
            _uiState.update { cur ->
                val orig = if (isInitial || (cur.originalIp.isBlank() && cur.status == VpnStatus.DISCONNECTED && info.isLoaded)) {
                    info.ip
                } else {
                    cur.originalIp
                }
                cur.copy(publicIpInfo = info, originalIp = orig)
            }
        }
    }

    fun clearError() {
        _uiState.update {
            it.copy(
                errorMessage = null,
                status = VpnStatus.DISCONNECTED
            )
        }
    }

    private fun startStatsLoop() {
        statsJob?.cancel()
        if (!isUiInForeground) return
        statsJob = viewModelScope.launch {
            while (_uiState.value.status == VpnStatus.CONNECTED && isUiInForeground) {
                val (rx, tx) = if (!activeBackendIsOpenVpn) {
                    val s = wgManager.getStatistics()
                    (s?.totalRx() ?: 0L) to (s?.totalTx() ?: 0L)
                } else {
                    openVpnManager.readBytes()
                }
                val secs = ((System.currentTimeMillis() - connectedAtMs) / 1000L).coerceAtLeast(0L)
                _uiState.update { cur ->
                    cur.copy(
                        rxBytes = rx,
                        txBytes = tx,
                        elapsedSeconds = secs
                    )
                }
                delay(2000L)
            }
        }
    }

    override fun onCleared() {
        connectJob?.cancel()
        statsJob?.cancel()
        autoScanJob?.cancel()
        super.onCleared()
    }
}
