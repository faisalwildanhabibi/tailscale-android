// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn

import android.content.SharedPreferences
import androidx.core.content.edit
import java.net.InetAddress

enum class TunnelMode(val id: Int) {
  VPN(0),
  PROXY_USERSPACE(1);

  companion object {
    fun fromId(id: Int): TunnelMode = entries.firstOrNull { it.id == id } ?: VPN
  }
}

enum class QuicPolicy(val key: String) {
  BLOCK("block"),
  BYPASS("bypass");

  companion object {
    fun fromKey(key: String?): QuicPolicy = entries.firstOrNull { it.key == key } ?: BLOCK
  }
}

data class ProxyConfig(
    val listenAddr: String = DEFAULT_LISTEN_ADDR,
    val transAddr: String = DEFAULT_TRANS_ADDR,
    val dnsAddr: String = DEFAULT_DNS_ADDR,
    val transparentEnabled: Boolean = false,
    val quicPolicy: QuicPolicy = QuicPolicy.BLOCK,
    val fwmarkMask: Int = DEFAULT_FWMARK_MASK,
    val authUser: String = "",
    val authPass: String = "",
) {
  companion object {
    const val DEFAULT_LISTEN_ADDR = "127.0.0.1:1055"
    const val DEFAULT_TRANS_ADDR = "127.0.0.1:1057"
    const val DEFAULT_DNS_ADDR = "127.0.0.1:1053"
    const val DEFAULT_FWMARK_MASK = 0x40000000

    /**
     * Validates that [hostPort] uses a strict loopback IP literal (127.0.0.1 or ::1) and a valid
     * TCP/UDP port (1..65535).
     */
    fun isLoopbackAddress(hostPort: String): Boolean {
      val trimmed = hostPort.trim()
      if (trimmed.isEmpty()) return false
      val host: String
      val portStr: String
      if (trimmed.startsWith("[")) {
        val closeIdx = trimmed.indexOf("]:")
        if (closeIdx <= 1) return false
        host = trimmed.substring(1, closeIdx)
        portStr = trimmed.substring(closeIdx + 2)
      } else {
        val colonIdx = trimmed.lastIndexOf(':')
        if (colonIdx <= 0 || trimmed.indexOf(':') != colonIdx) return false
        host = trimmed.substring(0, colonIdx)
        portStr = trimmed.substring(colonIdx + 1)
      }
      val port = portStr.toIntOrNull() ?: return false
      if (port !in 1..65535) return false
      return try {
        val addr = InetAddress.getByName(host)
        addr.isLoopbackAddress
      } catch (_: Exception) {
        false
      }
    }
  }
}

object ProxyPreferences {
  private const val KEY_TUNNEL_MODE = "tunnel_mode"
  private const val KEY_PROXY_LISTEN_ADDR = "proxy_listen_addr"
  private const val KEY_PROXY_TRANSPARENT = "proxy_transparent_redirect"
  private const val KEY_PROXY_QUIC_POLICY = "proxy_quic_policy"
  private const val KEY_PROXY_SERVICE_RUNNING = "proxy_service_running"
  private const val KEY_PROXY_RULES_DIRTY = "proxy_rules_dirty"
  private const val KEY_PROXY_AUTH_USER = "proxy_auth_user"
  private const val KEY_PROXY_AUTH_PASS = "proxy_auth_pass"

  fun getTunnelMode(prefs: SharedPreferences): TunnelMode =
      TunnelMode.fromId(prefs.getInt(KEY_TUNNEL_MODE, TunnelMode.VPN.id))

  fun setTunnelMode(prefs: SharedPreferences, mode: TunnelMode) {
    prefs.edit { putInt(KEY_TUNNEL_MODE, mode.id) }
  }

  fun isProxyServiceRunning(prefs: SharedPreferences): Boolean =
      prefs.getBoolean(KEY_PROXY_SERVICE_RUNNING, false)

  fun setProxyServiceRunning(prefs: SharedPreferences, running: Boolean) {
    prefs.edit { putBoolean(KEY_PROXY_SERVICE_RUNNING, running) }
  }

  fun isProxyRulesDirty(prefs: SharedPreferences): Boolean =
      prefs.getBoolean(KEY_PROXY_RULES_DIRTY, false)

  fun setProxyRulesDirty(prefs: SharedPreferences, dirty: Boolean) {
    prefs.edit { putBoolean(KEY_PROXY_RULES_DIRTY, dirty) }
  }

  fun getProxyConfig(prefs: SharedPreferences): ProxyConfig {
    val rawListen =
        prefs.getString(KEY_PROXY_LISTEN_ADDR, ProxyConfig.DEFAULT_LISTEN_ADDR)
            ?: ProxyConfig.DEFAULT_LISTEN_ADDR
    val listenAddr =
        if (ProxyConfig.isLoopbackAddress(rawListen)) rawListen else ProxyConfig.DEFAULT_LISTEN_ADDR
    return ProxyConfig(
        listenAddr = listenAddr,
        transparentEnabled = prefs.getBoolean(KEY_PROXY_TRANSPARENT, false),
        quicPolicy = QuicPolicy.fromKey(prefs.getString(KEY_PROXY_QUIC_POLICY, null)),
        authUser = prefs.getString(KEY_PROXY_AUTH_USER, "") ?: "",
        authPass = prefs.getString(KEY_PROXY_AUTH_PASS, "") ?: "",
    )
  }

  fun saveProxyConfig(prefs: SharedPreferences, cfg: ProxyConfig) {
    val validListen =
        if (ProxyConfig.isLoopbackAddress(cfg.listenAddr)) cfg.listenAddr
        else ProxyConfig.DEFAULT_LISTEN_ADDR
    prefs.edit {
      putString(KEY_PROXY_LISTEN_ADDR, validListen)
      putBoolean(KEY_PROXY_TRANSPARENT, cfg.transparentEnabled)
      putString(KEY_PROXY_QUIC_POLICY, cfg.quicPolicy.key)
      putString(KEY_PROXY_AUTH_USER, cfg.authUser)
      putString(KEY_PROXY_AUTH_PASS, cfg.authPass)
    }
  }
}
