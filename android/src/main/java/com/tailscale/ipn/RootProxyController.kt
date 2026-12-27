// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn

import android.content.Context
import android.content.SharedPreferences
import com.tailscale.ipn.util.TSLog
import java.io.File
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

data class SuResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
) {
  val isSuccess: Boolean
    get() = exitCode == 0

  val isRootDenied: Boolean
    get() =
        exitCode == 126 ||
            exitCode == 127 ||
            stderr.contains("Permission denied", ignoreCase = true) ||
            stderr.contains("not allowed", ignoreCase = true)
}

fun interface SuExecutor {
  fun exec(script: String, timeoutSeconds: Long): SuResult
}

object DefaultSuExecutor : SuExecutor {
  override fun exec(script: String, timeoutSeconds: Long): SuResult {
    return try {
      val pb = ProcessBuilder("su", "-c", script)
      val proc = pb.start()
      val finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS)
      if (!finished) {
        proc.destroyForcibly()
        return SuResult(-1, "", "su command timed out")
      }
      val out = proc.inputStream.bufferedReader().readText()
      val err = proc.errorStream.bufferedReader().readText()
      SuResult(proc.exitValue(), out, err)
    } catch (e: Exception) {
      SuResult(-1, "", e.message ?: "su execution failed")
    }
  }
}

data class KernelCapabilities(
    val xtablesLockFlag: String,
    val supportsMarkMask: Boolean,
    val supportsIp6Nat: Boolean,
)

class RootProxyController(
    private val su: SuExecutor = DefaultSuExecutor,
    private val prefs: SharedPreferences? = null,
    private val markerFile: File? = null,
) {
  companion object {
    private const val TAG = "RootProxyController"
    const val CHAIN_NAT = "TS_ANDROID_PROXY_NAT"
    const val MARKER_FILE_NAME = "proxy_rules.active"

    fun forContext(context: Context, prefs: SharedPreferences): RootProxyController {
      return RootProxyController(
          su = DefaultSuExecutor,
          prefs = prefs,
          markerFile = File(context.filesDir, MARKER_FILE_NAME),
      )
    }

    fun cleanupIfDirtyAsync(context: Context, prefs: SharedPreferences) {
      val controller = forContext(context, prefs)
      if (!controller.isRulesDirty()) return
      CoroutineScope(Dispatchers.IO).launch {
        val ok = controller.rollbackRules()
        TSLog.d(TAG, "Startup dirty rules cleanup result=$ok")
      }
    }
  }

  fun isRootAvailable(): Boolean {
    val res = su.exec("id -u", 3)
    return res.isSuccess && res.stdout.trim() == "0"
  }

  fun isRulesDirty(): Boolean {
    val prefDirty = prefs?.let { ProxyPreferences.isProxyRulesDirty(it) } ?: false
    val fileDirty = markerFile?.exists() == true
    return prefDirty || fileDirty
  }

  private fun setRulesDirty(dirty: Boolean) {
    prefs?.let { ProxyPreferences.setProxyRulesDirty(it, dirty) }
    try {
      if (dirty) {
        markerFile?.writeText("active\n")
      } else {
        markerFile?.delete()
      }
    } catch (e: Exception) {
      TSLog.w(TAG, "Failed updating marker file: $e")
    }
  }

  fun probeCapabilities(): KernelCapabilities {
    val lockRes = su.exec("iptables -w 5 -L OUTPUT -n >/dev/null 2>&1", 4)
    val lockFlag = if (lockRes.isSuccess) "-w 5" else ""

    val markProbe =
        su.exec(
            "iptables $lockFlag -t nat -N TS_PROBE_MARK 2>/dev/null || true; " +
                "iptables $lockFlag -t nat -A TS_PROBE_MARK -m mark --mark 0x40000000/0x40000000 -j RETURN 2>/dev/null; " +
                "rc=$?; " +
                "iptables $lockFlag -t nat -F TS_PROBE_MARK 2>/dev/null || true; " +
                "iptables $lockFlag -t nat -X TS_PROBE_MARK 2>/dev/null || true; " +
                "exit \$rc",
            5,
        )
    val ip6NatProbe = su.exec("ip6tables $lockFlag -t nat -L OUTPUT -n >/dev/null 2>&1", 4)

    return KernelCapabilities(
        xtablesLockFlag = lockFlag,
        supportsMarkMask = markProbe.isSuccess,
        supportsIp6Nat = ip6NatProbe.isSuccess,
    )
  }

  fun applyTransparentRules(
      appUid: Int,
      transPort: Int,
      dnsPort: Int,
      fwmarkMask: Int,
      quicPolicy: QuicPolicy,
  ): SuResult {
    val caps = probeCapabilities()
    // Ensure idempotent clean state before applying new rules.
    rollbackWithLockFlag(caps.xtablesLockFlag)

    setRulesDirty(true)
    val script =
        buildSetupScript(
            appUid = appUid,
            transPort = transPort,
            dnsPort = dnsPort,
            fwmarkMask = fwmarkMask,
            quicPolicy = quicPolicy,
            caps = caps,
        )
    val res = su.exec(script, 8)
    if (!res.isSuccess) {
      TSLog.e(TAG, "applyTransparentRules failed (${res.exitCode}): ${res.stderr}")
      rollbackWithLockFlag(caps.xtablesLockFlag)
    }
    return res
  }

  fun rollbackRules(): Boolean {
    val lockRes = su.exec("iptables -w 5 -L OUTPUT -n >/dev/null 2>&1", 4)
    val lockFlag = if (lockRes.isSuccess) "-w 5" else ""
    val res = rollbackWithLockFlag(lockFlag)
    if (res.isSuccess) {
      setRulesDirty(false)
      return true
    }
    TSLog.w(TAG, "rollbackRules failed (${res.exitCode}): ${res.stderr}")
    return false
  }

  private fun rollbackWithLockFlag(lockFlag: String): SuResult {
    return su.exec(buildRollbackScript(lockFlag), 6)
  }

  internal fun buildSetupScript(
      appUid: Int,
      transPort: Int,
      dnsPort: Int,
      fwmarkMask: Int,
      quicPolicy: QuicPolicy,
      caps: KernelCapabilities,
  ): String {
    val w = caps.xtablesLockFlag
    val markHex = "0x${Integer.toHexString(fwmarkMask)}"
    val sb = StringBuilder()

    // IPv4 NAT chain
    sb.appendLine("iptables $w -t nat -N $CHAIN_NAT")
    sb.appendLine("iptables $w -t nat -A $CHAIN_NAT -m owner --uid-owner $appUid -j RETURN")
    if (caps.supportsMarkMask) {
      sb.appendLine("iptables $w -t nat -A $CHAIN_NAT -m mark --mark $markHex/$markHex -j RETURN")
    }
    sb.appendLine("iptables $w -t nat -A $CHAIN_NAT -m owner --uid-owner 0 -j RETURN")
    sb.appendLine("iptables $w -t nat -A $CHAIN_NAT -m owner --uid-owner 2000 -j RETURN")
    sb.appendLine("iptables $w -t nat -A $CHAIN_NAT -p tcp --dport 5555 -j RETURN")
    for (cidr in
        listOf(
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
        )) {
      sb.appendLine("iptables $w -t nat -A $CHAIN_NAT -d $cidr -j RETURN")
    }
    sb.appendLine(
        "iptables $w -t nat -A $CHAIN_NAT -p udp --dport 53 -j REDIRECT --to-ports $dnsPort"
    )
    sb.appendLine(
        "iptables $w -t nat -A $CHAIN_NAT -p tcp --dport 53 -j REDIRECT --to-ports $dnsPort"
    )
    sb.appendLine("iptables $w -t nat -A $CHAIN_NAT -p tcp -j REDIRECT --to-ports $transPort")
    sb.appendLine("iptables $w -t nat -A OUTPUT -j $CHAIN_NAT")

    // IPv6 NAT or leak-prevention filter
    if (caps.supportsIp6Nat) {
      sb.appendLine("ip6tables $w -t nat -N $CHAIN_NAT")
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -m owner --uid-owner $appUid -j RETURN")
      if (caps.supportsMarkMask) {
        sb.appendLine(
            "ip6tables $w -t nat -A $CHAIN_NAT -m mark --mark $markHex/$markHex -j RETURN"
        )
      }
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -m owner --uid-owner 0 -j RETURN")
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -m owner --uid-owner 2000 -j RETURN")
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -p tcp --dport 5555 -j RETURN")
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -d ::1/128 -j RETURN")
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -d fe80::/10 -j RETURN")
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -d ff00::/8 -j RETURN")
      // Tailscale ULA prefix must go through proxy before bypassing generic fc00::/7.
      sb.appendLine(
          "ip6tables $w -t nat -A $CHAIN_NAT -d fd7a:115c:a1e0::/48 -p tcp -j REDIRECT --to-ports $transPort"
      )
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -d fc00::/7 -j RETURN")
      sb.appendLine(
          "ip6tables $w -t nat -A $CHAIN_NAT -p udp --dport 53 -j REDIRECT --to-ports $dnsPort"
      )
      sb.appendLine(
          "ip6tables $w -t nat -A $CHAIN_NAT -p tcp --dport 53 -j REDIRECT --to-ports $dnsPort"
      )
      sb.appendLine("ip6tables $w -t nat -A $CHAIN_NAT -p tcp -j REDIRECT --to-ports $transPort")
      sb.appendLine("ip6tables $w -t nat -A OUTPUT -j $CHAIN_NAT")
    } else {
      // Kernel lacks CONFIG_IP6_NF_NAT: prevent silent IPv6 DNS/TCP underlay leaks for non-bypassed
      // apps.
      sb.appendLine("ip6tables $w -t filter -N $CHAIN_NAT")
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -m owner --uid-owner $appUid -j RETURN")
      if (caps.supportsMarkMask) {
        sb.appendLine(
            "ip6tables $w -t filter -A $CHAIN_NAT -m mark --mark $markHex/$markHex -j RETURN"
        )
      }
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -m owner --uid-owner 0 -j RETURN")
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -m owner --uid-owner 2000 -j RETURN")
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -d ::1/128 -j RETURN")
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -d fe80::/10 -j RETURN")
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -p udp --dport 53 -j REJECT")
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -p tcp --dport 53 -j REJECT")
      sb.appendLine("ip6tables $w -t filter -A $CHAIN_NAT -p tcp -j REJECT")
      sb.appendLine("ip6tables $w -t filter -A OUTPUT -j $CHAIN_NAT")
    }

    if (quicPolicy == QuicPolicy.BLOCK) {
      sb.appendLine(
          "iptables $w -t filter -A OUTPUT -p udp --dport 443 -m owner ! --uid-owner $appUid -j REJECT"
      )
      sb.appendLine(
          "ip6tables $w -t filter -A OUTPUT -p udp --dport 443 -m owner ! --uid-owner $appUid -j REJECT"
      )
    }

    return sb.toString()
  }

  internal fun buildRollbackScript(lockFlag: String): String {
    val w = lockFlag
    return """
      # 1. Remove jump rules and filter QUIC rules FIRST
      while iptables $w -t nat -D OUTPUT -j $CHAIN_NAT 2>/dev/null; do :; done
      while ip6tables $w -t nat -D OUTPUT -j $CHAIN_NAT 2>/dev/null; do :; done
      while ip6tables $w -t filter -D OUTPUT -j $CHAIN_NAT 2>/dev/null; do :; done
      iptables $w -t filter -S OUTPUT 2>/dev/null | grep -E "udp --dport 443.*REJECT" | sed 's/^-A /-D /' | while read -r r; do iptables $w -t filter ${'$'}r 2>/dev/null || true; done
      ip6tables $w -t filter -S OUTPUT 2>/dev/null | grep -E "udp --dport 443.*REJECT" | sed 's/^-A /-D /' | while read -r r; do ip6tables $w -t filter ${'$'}r 2>/dev/null || true; done
      # 2. Flush and delete chains AFTER jump rules are detached
      iptables $w -t nat -F $CHAIN_NAT 2>/dev/null || true
      iptables $w -t nat -X $CHAIN_NAT 2>/dev/null || true
      ip6tables $w -t nat -F $CHAIN_NAT 2>/dev/null || true
      ip6tables $w -t nat -X $CHAIN_NAT 2>/dev/null || true
      ip6tables $w -t filter -F $CHAIN_NAT 2>/dev/null || true
      ip6tables $w -t filter -X $CHAIN_NAT 2>/dev/null || true
      exit 0
    """
        .trimIndent()
  }
}
