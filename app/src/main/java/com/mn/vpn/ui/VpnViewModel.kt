package com.mn.vpn.ui

import android.app.Application
import android.content.Intent
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.mn.vpn.model.DnsShieldMode
import com.mn.vpn.model.PublicIpInfo
import com.mn.vpn.model.VpnGateway
import com.mn.vpn.model.VpnGateways
import com.mn.vpn.model.VpnStatus
import com.mn.vpn.network.WarpProvisioner
import com.mn.vpn.vpn.WireGuardManager
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class VpnUiState(
    val status: VpnStatus = VpnStatus.DISCONNECTED,
    val selectedGateway: VpnGateway = VpnGateways.builtIn.first(),
    val selectedDns: DnsShieldMode = DnsShieldMode.MALWARE_BLOCK,
    val useCustomConfig: Boolean = false,
    val customConfigText: String = "",
    val publicIpInfo: PublicIpInfo = PublicIpInfo(),
    val originalIp: String = "",
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val elapsedSeconds: Long = 0L,
    val errorMessage: String? = null,
    val statusNote: String = "Ready • Zero Ads • WireGuard ChaCha20"
)

class VpnViewModel(application: Application) : AndroidViewModel(application) {

    private val provisioner = WarpProvisioner(application)
    private val wgManager = WireGuardManager(application)

    private val _uiState = MutableStateFlow(
        VpnUiState(
            customConfigText = provisioner.loadCustomConfig(),
            status = if (wgManager.isRunning()) VpnStatus.CONNECTED else VpnStatus.DISCONNECTED
        )
    )
    val uiState: StateFlow<VpnUiState> = _uiState.asStateFlow()

    private var statsJob: Job? = null

    init {
        refreshPublicIp(isInitial = true)
    }

    fun prepareVpnPermission(): Intent? {
        return GoBackend.VpnService.prepare(getApplication())
    }

    fun selectGateway(gateway: VpnGateway) {
        val wasConnected = _uiState.value.status == VpnStatus.CONNECTED
        _uiState.update {
            it.copy(
                selectedGateway = gateway,
                useCustomConfig = false,
                statusNote = "Gateway: ${gateway.name}"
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
                statusNote = if (clean.isNotBlank()) "Custom WireGuard profile selected" else "Built-in WARP selected"
            )
        }
    }

    fun toggleCustomMode(enabled: Boolean) {
        if (enabled && _uiState.value.customConfigText.isBlank()) return
        _uiState.update { it.copy(useCustomConfig = enabled) }
    }

    fun connect() {
        if (_uiState.value.status == VpnStatus.CONNECTING || _uiState.value.status == VpnStatus.PROVISIONING) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    status = VpnStatus.PROVISIONING,
                    errorMessage = null,
                    statusNote = "Generating Curve25519 keys & encrypted route..."
                )
            }

            try {
                val cur = _uiState.value
                val configText = if (cur.useCustomConfig && cur.customConfigText.isNotBlank()) {
                    cur.customConfigText
                } else {
                    val creds = provisioner.getOrCreateWarpCreds()
                    provisioner.buildWireGuardConfig(creds, cur.selectedGateway, cur.selectedDns)
                }

                _uiState.update {
                    it.copy(
                        status = VpnStatus.CONNECTING,
                        statusNote = "Establishing WireGuard TUN tunnel..."
                    )
                }

                wgManager.connect("mn_secure_wg", configText) { newState ->
                    if (newState == Tunnel.State.DOWN && _uiState.value.status == VpnStatus.CONNECTED) {
                        _uiState.update {
                            it.copy(
                                status = VpnStatus.DISCONNECTED,
                                statusNote = "Tunnel disconnected",
                                elapsedSeconds = 0L,
                                rxBytes = 0L,
                                txBytes = 0L
                            )
                        }
                        statsJob?.cancel()
                    }
                }

                _uiState.update {
                    it.copy(
                        status = VpnStatus.CONNECTED,
                        elapsedSeconds = 0L,
                        statusNote = "Encrypted & Protected (${cur.selectedDns.label})"
                    )
                }
                startStatsLoop()
                delay(1200)
                refreshPublicIp(isInitial = false)
            } catch (e: Exception) {
                provisioner.clearProvisionedCache()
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

    fun disconnect() {
        viewModelScope.launch {
            statsJob?.cancel()
            wgManager.disconnect()
            _uiState.update {
                it.copy(
                    status = VpnStatus.DISCONNECTED,
                    rxBytes = 0L,
                    txBytes = 0L,
                    elapsedSeconds = 0L,
                    statusNote = "Disconnected • Tap shield to protect"
                )
            }
            delay(800)
            refreshPublicIp(isInitial = false)
        }
    }

    private fun reconnect() {
        viewModelScope.launch {
            wgManager.disconnect()
            delay(400)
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
                status = if (wgManager.isRunning()) VpnStatus.CONNECTED else VpnStatus.DISCONNECTED
            )
        }
    }

    private fun startStatsLoop() {
        statsJob?.cancel()
        statsJob = viewModelScope.launch {
            while (_uiState.value.status == VpnStatus.CONNECTED) {
                val stats = wgManager.getStatistics()
                _uiState.update { cur ->
                    cur.copy(
                        rxBytes = stats?.totalRx() ?: cur.rxBytes,
                        txBytes = stats?.totalTx() ?: cur.txBytes,
                        elapsedSeconds = cur.elapsedSeconds + 1L
                    )
                }
                delay(1000L)
            }
        }
    }

    override fun onCleared() {
        statsJob?.cancel()
        super.onCleared()
    }
}
