package com.mn.vpn.vpn

import android.content.Context
import com.tim.basevpn.state.ConnectionState
import com.tim.openvpn.configuration.OpenVPNConfig
import com.tim.openvpn.connection.OpenVPNConnection
import com.tim.openvpn.service.OpenVPNService

class OpenVpnManager(
    context: Context,
    private val onStateChanged: (ConnectionState) -> Unit
) {
    private val appCtx = context.applicationContext

    private val connection = OpenVPNConnection(
        context = appCtx,
        stateListener = { state ->
            onStateChanged(state)
        }
    )

    fun bind() {
        runCatching { connection.bindService(true) }
    }

    fun start(serverLabel: String, rawOvpnConfig: String) {
        val cfg = OpenVPNConfig(
            name = serverLabel,
            configuration = rawOvpnConfig
        )
        OpenVPNService.startService(appCtx, cfg)
    }

    fun stop() {
        runCatching { connection.stop() }
        runCatching { OpenVPNService.stopService(appCtx) }
    }

    fun release() {
        runCatching { connection.stopServiceIfNeed() }
        runCatching { connection.clear() }
    }
}
