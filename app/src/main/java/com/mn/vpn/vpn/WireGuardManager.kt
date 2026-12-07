package com.mn.vpn.vpn

import android.content.Context
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Statistics
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.StringReader

class WireGuardManager(context: Context) {

    private val backend: GoBackend = GoBackend(context.applicationContext)
    private var activeTunnel: MnTunnel? = null

    fun parseConfig(configText: String): Config {
        return BufferedReader(StringReader(configText)).use { reader ->
            Config.parse(reader)
        }
    }

    suspend fun connect(
        tunnelName: String,
        configText: String,
        onStateChanged: (Tunnel.State) -> Unit
    ) = withContext(Dispatchers.IO) {
        val parsed = parseConfig(configText)
        val tunnel = activeTunnel ?: MnTunnel(tunnelName, onStateChanged).also { activeTunnel = it }
        backend.setState(tunnel, Tunnel.State.UP, parsed)
    }

    suspend fun disconnect() = withContext(Dispatchers.IO) {
        val tunnel = activeTunnel ?: return@withContext
        runCatching {
            backend.setState(tunnel, Tunnel.State.DOWN, null)
        }
    }

    fun getStatistics(): Statistics? {
        val tunnel = activeTunnel ?: return null
        return runCatching { backend.getStatistics(tunnel) }.getOrNull()
    }

    fun isRunning(): Boolean {
        val tunnel = activeTunnel ?: return false
        return runCatching { backend.getState(tunnel) == Tunnel.State.UP }.getOrDefault(false)
    }

    private class MnTunnel(
        private val tunnelName: String,
        private val callback: (Tunnel.State) -> Unit
    ) : Tunnel {
        override fun getName(): String = tunnelName
        override fun onStateChange(newState: Tunnel.State) {
            callback(newState)
        }
    }
}
