package com.mn.vpn

import android.app.Activity
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDownward
import androidx.compose.material.icons.filled.ArrowUpward
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.mn.vpn.model.DnsShieldMode
import com.mn.vpn.model.VpnGateways
import com.mn.vpn.model.VpnStatus
import com.mn.vpn.ui.VpnViewModel
import java.util.Locale

private val BgDark = Color(0xFF070B14)
private val CardDark = Color(0xFF111827)
private val CardAlt = Color(0xFF1B2437)
private val CyanGlow = Color(0xFF00E5FF)
private val GreenSafe = Color(0xFF00E676)
private val AmberWarn = Color(0xFFFFB300)
private val RedErr = Color(0xFFFF5252)

class MainActivity : ComponentActivity() {

    private val viewModel: VpnViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            val state by viewModel.uiState.collectAsState()
            var showCustomConfigDialog by remember { mutableStateOf(false) }
            var showSecurityDialog by remember { mutableStateOf(false) }

            val vpnPermLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.StartActivityForResult()
            ) { result ->
                if (result.resultCode == Activity.RESULT_OK) {
                    viewModel.connect()
                }
            }

            fun requestConnect() {
                val prep = viewModel.prepareVpnPermission()
                if (prep != null) {
                    vpnPermLauncher.launch(prep)
                } else {
                    viewModel.connect()
                }
            }

            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = CyanGlow,
                    secondary = GreenSafe,
                    background = BgDark,
                    surface = CardDark
                )
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(
                            Brush.verticalGradient(listOf(Color(0xFF091124), BgDark))
                        )
                        .statusBarsPadding()
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp)
                    ) {
                        // Top App Bar
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = CyanGlow.copy(alpha = 0.15f),
                                    modifier = Modifier.size(42.dp)
                                ) {
                                    Box(contentAlignment = Alignment.Center) {
                                        Icon(
                                            imageVector = Icons.Default.Shield,
                                            contentDescription = "MN Secure VPN",
                                            tint = CyanGlow,
                                            modifier = Modifier.size(26.dp)
                                        )
                                    }
                                }
                                Column {
                                    Text(
                                        text = "MN Secure VPN",
                                        color = Color.White,
                                        fontSize = 20.sp,
                                        fontWeight = FontWeight.Black
                                    )
                                    Text(
                                        text = "WireGuard Encrypted • 100% Ad-Free",
                                        color = GreenSafe,
                                        fontSize = 11.5.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                }
                            }

                            Row {
                                IconButton(onClick = { showCustomConfigDialog = true }) {
                                    Icon(
                                        imageVector = Icons.Default.UploadFile,
                                        contentDescription = "Import .conf",
                                        tint = CyanGlow
                                    )
                                }
                                IconButton(onClick = { showSecurityDialog = true }) {
                                    Icon(
                                        imageVector = Icons.Default.VerifiedUser,
                                        contentDescription = "Security Shield",
                                        tint = GreenSafe
                                    )
                                }
                            }
                        }

                        // Big Animated Connect Shield Hero
                        val isConnected = state.status == VpnStatus.CONNECTED
                        val isBusy = state.status == VpnStatus.CONNECTING || state.status == VpnStatus.PROVISIONING
                        val ringColor by animateColorAsState(
                            targetValue = when (state.status) {
                                VpnStatus.CONNECTED -> GreenSafe
                                VpnStatus.CONNECTING, VpnStatus.PROVISIONING -> AmberWarn
                                VpnStatus.ERROR -> RedErr
                                VpnStatus.DISCONNECTED -> CyanGlow
                            },
                            label = "ringColor"
                        )

                        val pulseAnim = rememberInfiniteTransition(label = "vpn_pulse")
                        val pulseScale by pulseAnim.animateFloat(
                            initialValue = 1.0f,
                            targetValue = if (isConnected || isBusy) 1.08f else 1.02f,
                            animationSpec = infiniteRepeatable(
                                animation = tween(1300, easing = FastOutSlowInEasing),
                                repeatMode = RepeatMode.Reverse
                            ),
                            label = "pulseScale"
                        )

                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(24.dp))
                                .background(CardDark)
                                .border(1.dp, ringColor.copy(alpha = 0.4f), RoundedCornerShape(24.dp))
                                .padding(vertical = 22.dp, horizontal = 16.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(144.dp)
                                    .scale(pulseScale)
                                    .clip(CircleShape)
                                    .background(ringColor.copy(alpha = 0.14f))
                                    .border(3.dp, ringColor, CircleShape)
                                    .clickable(enabled = !isBusy) {
                                        if (isConnected) viewModel.disconnect() else requestConnect()
                                    },
                                contentAlignment = Alignment.Center
                            ) {
                                if (isBusy) {
                                    CircularProgressIndicator(
                                        color = ringColor,
                                        modifier = Modifier.size(54.dp),
                                        strokeWidth = 4.dp
                                    )
                                } else {
                                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                                        Icon(
                                            imageVector = Icons.Default.PowerSettingsNew,
                                            contentDescription = "Connect VPN",
                                            tint = ringColor,
                                            modifier = Modifier.size(48.dp)
                                        )
                                        Spacer(modifier = Modifier.height(4.dp))
                                        Text(
                                            text = if (isConnected) "DISCONNECT" else "CONNECT",
                                            color = ringColor,
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.Black
                                        )
                                    }
                                }
                            }

                            Spacer(modifier = Modifier.height(14.dp))

                            Text(
                                text = when (state.status) {
                                    VpnStatus.CONNECTED -> "PROTECTED • IP CHANGED"
                                    VpnStatus.PROVISIONING -> "GENERATING ENCRYPTED KEYS..."
                                    VpnStatus.CONNECTING -> "CONNECTING TUNNEL..."
                                    VpnStatus.ERROR -> "CONNECTION ERROR"
                                    VpnStatus.DISCONNECTED -> "NOT PROTECTED"
                                },
                                color = ringColor,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Black
                            )
                            Text(
                                text = if (isConnected) {
                                    "Duration: ${formatDuration(state.elapsedSeconds)} • ${state.selectedGateway.name}"
                                } else {
                                    state.statusNote
                                },
                                color = Color(0xFF94A3B8),
                                fontSize = 12.sp
                            )

                            state.errorMessage?.let { err ->
                                Spacer(modifier = Modifier.height(8.dp))
                                Surface(
                                    shape = RoundedCornerShape(10.dp),
                                    color = RedErr.copy(alpha = 0.18f),
                                    modifier = Modifier.clickable { viewModel.clearError() }
                                ) {
                                    Text(
                                        text = err,
                                        color = RedErr,
                                        fontSize = 11.5.sp,
                                        modifier = Modifier.padding(10.dp)
                                    )
                                }
                            }

                            if (isConnected) {
                                Spacer(modifier = Modifier.height(14.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceEvenly
                                ) {
                                    TrafficStatPill(
                                        icon = Icons.Default.ArrowDownward,
                                        label = "Download",
                                        value = formatBytes(state.rxBytes),
                                        tint = GreenSafe
                                    )
                                    TrafficStatPill(
                                        icon = Icons.Default.ArrowUpward,
                                        label = "Upload",
                                        value = formatBytes(state.txBytes),
                                        tint = CyanGlow
                                    )
                                }
                            }
                        }

                        // Live Public IP & Location Verification Card
                        Surface(
                            shape = RoundedCornerShape(18.dp),
                            color = CardDark,
                            border = BorderStroke(1.dp, Color(0xFF1F2937)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(14.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(
                                            imageVector = Icons.Default.Public,
                                            contentDescription = null,
                                            tint = if (isConnected) GreenSafe else CyanGlow,
                                            modifier = Modifier.size(20.dp)
                                        )
                                        Spacer(modifier = Modifier.width(8.dp))
                                        Text(
                                            text = if (isConnected) "Protected VPN Public IP" else "Your Current Public IP",
                                            color = Color.White,
                                            fontSize = 14.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                    IconButton(
                                        onClick = { viewModel.refreshPublicIp(isInitial = false) },
                                        modifier = Modifier.size(30.dp)
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Refresh,
                                            contentDescription = "Refresh IP",
                                            tint = CyanGlow,
                                            modifier = Modifier.size(18.dp)
                                        )
                                    }
                                }

                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = state.publicIpInfo.ip,
                                    color = if (isConnected) GreenSafe else CyanGlow,
                                    fontSize = 20.sp,
                                    fontWeight = FontWeight.Black
                                )
                                val locText = listOf(state.publicIpInfo.city, state.publicIpInfo.country, state.publicIpInfo.isp)
                                    .filter { it.isNotBlank() }
                                    .joinToString(" • ")
                                if (locText.isNotBlank()) {
                                    Text(
                                        text = locText,
                                        color = Color(0xFF94A3B8),
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                if (isConnected && state.originalIp.isNotBlank() && state.originalIp != state.publicIpInfo.ip && state.publicIpInfo.isLoaded) {
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text(
                                        text = "Original IP (${state.originalIp}) hidden securely!",
                                        color = GreenSafe,
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                            }
                        }

                        // DNS Security Shield Selector
                        Text(
                            text = "Encrypted DNS Shield",
                            color = Color(0xFF94A3B8),
                            fontSize = 12.5.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            DnsShieldMode.entries.chunked(2).forEach { pair ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    pair.forEach { dns ->
                                        val selected = state.selectedDns == dns
                                        Surface(
                                            modifier = Modifier
                                                .weight(1f)
                                                .clickable { viewModel.selectDns(dns) },
                                            shape = RoundedCornerShape(14.dp),
                                            color = if (selected) CyanGlow.copy(alpha = 0.16f) else CardDark,
                                            border = BorderStroke(
                                                1.dp,
                                                if (selected) CyanGlow else Color(0xFF1F2937)
                                            )
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(10.dp),
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Default.Dns,
                                                    contentDescription = null,
                                                    tint = if (selected) CyanGlow else Color(0xFF64748B),
                                                    modifier = Modifier.size(18.dp)
                                                )
                                                Spacer(modifier = Modifier.width(8.dp))
                                                Column {
                                                    Text(
                                                        text = dns.label,
                                                        color = Color.White,
                                                        fontSize = 12.sp,
                                                        fontWeight = FontWeight.Bold,
                                                        maxLines = 1
                                                    )
                                                    Text(
                                                        text = dns.subtitle,
                                                        color = Color(0xFF94A3B8),
                                                        fontSize = 10.sp,
                                                        maxLines = 1,
                                                        overflow = TextOverflow.Ellipsis
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // High-Speed Encrypted Gateways
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Encrypted VPN Gateways",
                                color = Color(0xFF94A3B8),
                                fontSize = 12.5.sp,
                                fontWeight = FontWeight.Bold
                            )
                            Text(
                                text = if (state.useCustomConfig) "Using Custom .conf" else "Free Turbo WARP",
                                color = CyanGlow,
                                fontSize = 11.5.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }

                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            VpnGateways.builtIn.forEach { gw ->
                                val selected = !state.useCustomConfig && state.selectedGateway.id == gw.id
                                Surface(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { viewModel.selectGateway(gw) },
                                    shape = RoundedCornerShape(14.dp),
                                    color = if (selected) CardAlt else CardDark,
                                    border = BorderStroke(1.dp, if (selected) GreenSafe else Color(0xFF1F2937))
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.SpaceBetween
                                    ) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(text = gw.flagEmoji, fontSize = 24.sp)
                                            Spacer(modifier = Modifier.width(12.dp))
                                            Column {
                                                Text(
                                                    text = gw.name,
                                                    color = Color.White,
                                                    fontSize = 14.sp,
                                                    fontWeight = FontWeight.Bold
                                                )
                                                Text(
                                                    text = "${gw.region} • ${gw.protocolLabel}",
                                                    color = Color(0xFF94A3B8),
                                                    fontSize = 11.sp
                                                )
                                            }
                                        }
                                        if (selected) {
                                            Icon(
                                                imageVector = Icons.Default.CheckCircle,
                                                contentDescription = "Selected",
                                                tint = GreenSafe
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        Spacer(modifier = Modifier.height(14.dp))
                    }
                }

                if (showCustomConfigDialog) {
                    CustomWireGuardDialog(
                        initialText = state.customConfigText,
                        onSaveAndUse = { txt ->
                            viewModel.saveAndUseCustomConfig(txt)
                            showCustomConfigDialog = false
                        },
                        onUseBuiltIn = {
                            viewModel.toggleCustomMode(false)
                            showCustomConfigDialog = false
                        },
                        onDismiss = { showCustomConfigDialog = false }
                    )
                }

                if (showSecurityDialog) {
                    AlertDialog(
                        onDismissRequest = { showSecurityDialog = false },
                        icon = { Icon(Icons.Default.Lock, contentDescription = null, tint = GreenSafe) },
                        title = { Text("MN Secure VPN Protection", fontWeight = FontWeight.Bold) },
                        text = {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                SecuritySpecRow("Encryption", "WireGuard ChaCha20-Poly1305")
                                SecuritySpecRow("Key Exchange", "Curve25519 (On-Device Keys)")
                                SecuritySpecRow("Ads & Trackers", "0 Ads • 0 Trackers (100% Clean)")
                                SecuritySpecRow("Storage / Contacts", "NOT Requested")
                                SecuritySpecRow("Tunnel Engine", "Official WireGuard GoBackend")
                            }
                        },
                        confirmButton = {
                            TextButton(onClick = { showSecurityDialog = false }) {
                                Text("OK", color = CyanGlow)
                            }
                        }
                    )
                }
            }
        }
    }
}

@Composable
private fun TrafficStatPill(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    label: String,
    value: String,
    tint: Color
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = CardAlt
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(imageVector = icon, contentDescription = label, tint = tint, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Column {
                Text(text = label, color = Color(0xFF94A3B8), fontSize = 10.sp)
                Text(text = value, color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun SecuritySpecRow(label: String, value: String) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(text = label, color = Color(0xFF94A3B8), fontSize = 12.sp)
        Text(text = value, color = GreenSafe, fontSize = 12.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
private fun CustomWireGuardDialog(
    initialText: String,
    onSaveAndUse: (String) -> Unit,
    onUseBuiltIn: () -> Unit,
    onDismiss: () -> Unit
) {
    var text by remember { mutableStateOf(initialText) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Custom WireGuard .conf", fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "Paste your WireGuard [Interface] & [Peer] config, or switch back to Free Built-in Encrypted WARP.",
                    fontSize = 12.sp,
                    color = Color(0xFF94A3B8)
                )
                OutlinedTextField(
                    value = text,
                    onValueChange = { text = it },
                    placeholder = { Text("[Interface]\nPrivateKey = ...\nAddress = ...\n\n[Peer]\nPublicKey = ...\nEndpoint = ...") },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(170.dp),
                    textStyle = androidx.compose.ui.text.TextStyle(fontSize = 11.sp)
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { onSaveAndUse(text) },
                colors = ButtonDefaults.buttonColors(containerColor = CyanGlow)
            ) {
                Text("Use Custom", color = Color.Black, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            OutlinedButton(onClick = onUseBuiltIn) {
                Text("Use Built-in Free")
            }
        }
    )
}

private fun formatDuration(sec: Long): String {
    val h = sec / 3600
    val m = (sec % 3600) / 60
    val s = sec % 60
    return if (h > 0) String.format(Locale.US, "%02d:%02d:%02d", h, m, s)
    else String.format(Locale.US, "%02d:%02d", m, s)
}

private fun formatBytes(bytes: Long): String {
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024f)
        bytes < 1024L * 1024L * 1024L -> String.format(Locale.US, "%.2f MB", bytes / (1024f * 1024f))
        else -> String.format(Locale.US, "%.2f GB", bytes / (1024f * 1024f * 1024f))
    }
}
