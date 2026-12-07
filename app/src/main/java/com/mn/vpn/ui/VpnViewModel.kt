package com.mn.vpn.ui

import android.app.Application
import android.content.Intent
import android.net.TrafficStats
import android.net.VpnService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mn.vpn.model.DnsShieldMode
import com.mn.vpn.model.OpenVpnRelay
import com.mn.vpn.model.PublicIpInfo
import com.mn.vpn.model.VpnEngineMode
import com.mn.vpn.model.VpnGateway
import com.mn.vpn.model.VpnGateways
import com.mn.vpn.model.VpnStatus
import com.mn.vpn.network.WarpProvisioner
import com.mn.vpn.vpn.OpenVpnManager
import com.mn.vpn.vpn.WireGuardManager
import com.tim.basevpn.state.ConnectionState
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
    val isLoadingServers: Boolean = false,
    val errorMessage: String? = null,
    val statusNote: String = "Ready • Zero-Battery Idle • Multi-Country"
)

class VpnViewModel(application: Application) : AndroidViewModel(application) {

    private val provisioner = WarpProvisioner(application)
    private val wgManager = WireGuardManager(application)

    private var openVpnState: ConnectionState = ConnectionState.DISCONNECTED
    private val openVpnManager = OpenVpnManager(application) { state ->
        openVpnState = state
        handleOpenVpnStateCallback(state)
    }

    private val _uiState = MutableStateFlow(
        VpnUiState(
            customConfigText = provisioner.loadCustomConfig(),
            status = if (wgManager.isRunning()) VpnStatus.CONNECTED else VpnStatus.DISCONNECTED
        )
    )
    val uiState: StateFlow<VpnUiState> = _uiState.asStateFlow()

    private var cachedRelays: List<OpenVpnRelay> = emptyList()
    private var connectJob: Job? = null
    private var statsJob: Job? = null
    private var isUiInForeground: Boolean = true
    private var activeBackendIsOpenVpn: Boolean = false
    private var baselineTotalRx: Long = 0L
    private var baselineTotalTx: Long = 0L
    private var connectedAtMs: Long = 0L

    init {
        openVpnManager.bind()
        refreshPublicIp(isInitial = true)
        refreshServerDirectory(forceRefresh = false)
    }

    fun prepareVpnPermission(): Intent? {
        return VpnService.prepare(getApplication())
    }

    fun setUiForeground(foreground: Boolean) {
        isUiInForeground = foreground
        if (foreground && _uiState.value.status == VpnStatus.CONNECTED) {
            startStatsLoop()
        } else {
            // Stop UI polling completely when screen is off or backgrounded -> 0% battery wakeups
            statsJob?.cancel()
            statsJob = null
        }
    }

    fun refreshServerDirectory(forceRefresh: Boolean = true) {
        viewModelScope.launch {
            _uiState.update { it.copy(isLoadingServers = true) }
            val relays = provisioner.fetchLiveCountryRelays(forceRefresh = forceRefresh)
            cachedRelays = relays
            val cards = provisioner.buildCountryGateways(relays)
            _uiState.update { cur ->
                val updatedSelected = cards.firstOrNull { it.id == cur.selectedGateway.id } ?: cards.first()
                cur.copy(
                    gateways = cards,
                    selectedGateway = updatedSelected,
                    isLoadingServers = false
                )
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

    fun connect() {
        val curStatus = _uiState.value.status
        if (curStatus == VpnStatus.CONNECTING || curStatus == VpnStatus.PROVISIONING) return

        connectJob?.cancel()
        connectJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    status = VpnStatus.PROVISIONING,
                    errorMessage = null,
                    activeNodeLabel = "",
                    statusNote = "Preparing fastest encrypted server..."
                )
            }

            try {
                val cur = _uiState.value
                // Ensure both previous tunnels are stopped cleanly
                wgManager.disconnect()
                openVpnManager.stop()

                if (cur.useCustomConfig && cur.customConfigText.isNotBlank()) {
                    connectWireGuardVerified(listOf(cur.customConfigText), "Custom WireGuard")
                    return@launch
                }

                when (cur.selectedGateway.engineMode) {
                    VpnEngineMode.WIREGUARD_WARP -> {
                        val warpOk = tryConnectWarpMultiPort(cur.selectedDns)
                        if (!warpOk) {
                            // Auto fallback to best OpenVPN server if ISP blocks WARP UDP
                            connectBestOpenVpnWithFailover(cur.selectedGateway, cur.selectedDns)
                        }
                    }

                    VpnEngineMode.OPENVPN_COUNTRY -> {
                        connectBestOpenVpnWithFailover(cur.selectedGateway, cur.selectedDns)
                    }

                    VpnEngineMode.AUTO_SMART, VpnEngineMode.WIREGUARD_CUSTOM -> {
                        // Try best low-ping OpenVPN country server first (changes real IP globally),
                        // and fall back to Cloudflare WARP WireGuard if OpenVPN directory is unreachable.
                        val relays = if (cachedRelays.isNotEmpty()) cachedRelays else {
                            provisioner.fetchLiveCountryRelays(forceRefresh = true).also { cachedRelays = it }
                        }
                        if (relays.isNotEmpty()) {
                            connectBestOpenVpnWithFailover(cur.selectedGateway, cur.selectedDns)
                        } else {
                            val warpOk = tryConnectWarpMultiPort(cur.selectedDns)
                            if (!warpOk) error("No reachable VPN server. Check internet and retry.")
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
                        errorMessage = e.message ?: "Connection failed. Check internet and retry.",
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
                statusNote = "Registering WireGuard Curve25519 keys..."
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
                    statusNote = "Testing WireGuard route ${idx + 1}/${configCandidates.size}..."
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

            // Wait briefly and verify ACTUAL handshake RX bytes > 0 (not fake silent UP!)
            var handshakeOk = false
            repeat(8) {
                delay(500L)
                val rx = wgManager.getStatistics()?.totalRx() ?: 0L
                if (rx > 0L) {
                    handshakeOk = true
                    return@repeat
                }
            }

            if (handshakeOk || configCandidates.size == 1) {
                onTunnelConnected(label = label, isOpenVpn = false)
                return
            }
        }
        wgManager.disconnect()
        error("ISP blocked UDP ports. Switching automatically...")
    }

    private suspend fun connectBestOpenVpnWithFailover(gateway: VpnGateway, dns: DnsShieldMode) {
        activeBackendIsOpenVpn = true
        val relays = if (cachedRelays.isNotEmpty()) cachedRelays else {
            provisioner.fetchLiveCountryRelays(forceRefresh = true).also { cachedRelays = it }
        }
        val candidates = provisioner.getOrderedRelaysForGateway(gateway, relays).take(4)
        if (candidates.isEmpty()) {
            error("No servers online for ${gateway.name} right now. Tap Refresh.")
        }

        for ((idx, relay) in candidates.withIndex()) {
            val ovpnText = provisioner.decodeAndPatchOvpn(relay, dns) ?: continue
            val nodeTitle = "${relay.countryLong} (${relay.ip})"
            _uiState.update {
                it.copy(
                    status = VpnStatus.CONNECTING,
                    activeNodeLabel = nodeTitle,
                    statusNote = "Connecting $nodeTitle [${idx + 1}/${candidates.size}]..."
                )
            }

            openVpnState = ConnectionState.CONNECTING
            openVpnManager.stop()
            delay(350L)
            openVpnManager.start(relay.countryLong, ovpnText)

            // Wait up to 11 seconds per server for real CONNECTED handshake before auto-failover
            var connected = false
            repeat(22) {
                delay(500L)
                if (openVpnState == ConnectionState.CONNECTED) {
                    connected = true
                    return@repeat
                }
                if (openVpnState == ConnectionState.DISCONNECTED && it > 2) {
                    return@repeat
                }
            }

            if (connected) {
                onTunnelConnected(label = nodeTitle, isOpenVpn = true)
                return
            }
        }

        openVpnManager.stop()
        error("Servers in ${gateway.name} are busy. Try Refresh or Auto Fastest.")
    }

    private fun handleOpenVpnStateCallback(state: ConnectionState) {
        if (!activeBackendIsOpenVpn) return
        when (state) {
            ConnectionState.CONNECTED -> {
                if (_uiState.value.status == VpnStatus.CONNECTING) {
                    val label = _uiState.value.activeNodeLabel.ifBlank { _uiState.value.selectedGateway.name }
                    onTunnelConnected(label = label, isOpenVpn = true)
                }
            }
            ConnectionState.DISCONNECTED -> {
                if (_uiState.value.status == VpnStatus.CONNECTED) {
                    markDisconnected("VPN Disconnected")
                }
            }
            ConnectionState.PERMISSION_NOT_GRANTED -> {
                _uiState.update {
                    it.copy(status = VpnStatus.ERROR, errorMessage = "VPN permission required.")
                }
            }
            else -> Unit
        }
    }

    private fun onTunnelConnected(label: String, isOpenVpn: Boolean) {
        connectedAtMs = System.currentTimeMillis()
        baselineTotalRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
        baselineTotalTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
        _uiState.update {
            it.copy(
                status = VpnStatus.CONNECTED,
                activeNodeLabel = label,
                elapsedSeconds = 0L,
                rxBytes = 0L,
                txBytes = 0L,
                statusNote = if (isOpenVpn) {
                    "Connected • $label • Zero-Battery Idle"
                } else {
                    "WireGuard Connected • $label • 0% Idle Wakeup"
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
                    val curRx = TrafficStats.getTotalRxBytes().coerceAtLeast(baselineTotalRx) - baselineTotalRx
                    val curTx = TrafficStats.getTotalTxBytes().coerceAtLeast(baselineTotalTx) - baselineTotalTx
                    curRx to curTx
                }
                val secs = ((System.currentTimeMillis() - connectedAtMs) / 1000L).coerceAtLeast(0L)
                _uiState.update { cur ->
                    cur.copy(
                        rxBytes = rx,
                        txBytes = tx,
                        elapsedSeconds = secs
                    )
                }
                // 2-second lightweight foreground-only tick (stops completely in background)
                delay(2000L)
            }
        }
    }

    override fun onCleared() {
        connectJob?.cancel()
        statsJob?.cancel()
        openVpnManager.release()
        super.onCleared()
    }
}
