package com.mn.vpn.vpn

import android.content.Context
import kotlinx.coroutines.flow.StateFlow

class OpenVpnManager(context: Context) {
    private val appCtx = context.applicationContext

    val busState: StateFlow<OvpnBusSnapshot> = MnOpenVpnBus.snapshot

    fun start(serverLabel: String, rawOvpnConfig: String) {
        MnOpenVpnService.start(appCtx, serverLabel, rawOvpnConfig)
    }

    fun stop() {
        MnOpenVpnService.stop(appCtx)
    }

    fun readBytes(): Pair<Long, Long> = MnOpenVpnBus.readStats()
}
