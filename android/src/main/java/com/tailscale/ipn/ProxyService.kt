// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn

import android.app.Service
import android.content.Intent
import android.os.IBinder
import com.tailscale.ipn.mdm.MDMSettings
import com.tailscale.ipn.ui.model.Ipn
import com.tailscale.ipn.ui.notifier.Notifier
import com.tailscale.ipn.util.TSLog
import java.util.UUID
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import libtailscale.Libtailscale

/**
 * Foreground service for Local Proxy Mode (Root). Unlike [IPNService], it does not extend
 * VpnService and never calls VpnService.Builder.establish().
 */
class ProxyService : Service(), libtailscale.ProxyService {
  private val TAG = "ProxyService"
  private val randomID: String = UUID.randomUUID().toString()
  private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
  private lateinit var app: App
  private lateinit var rootController: RootProxyController
  @Volatile private var closed = false

  override fun id(): String = randomID

  override fun onBind(intent: Intent?): IBinder? = null

  override fun onCreate() {
    super.onCreate()
    app = App.get()
    val prefs = app.getUnencryptedPrefs()
    rootController = RootProxyController.forContext(this, prefs)
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    return when (intent?.action) {
      ACTION_STOP_PROXY -> {
        app.setWantRunning(false)
        close()
        START_NOT_STICKY
      }
      ACTION_RESTART_PROXY -> {
        app.setWantRunning(false) {
          close()
          app.startVPN()
        }
        START_NOT_STICKY
      }
      ACTION_START_PROXY,
      null -> {
        showForegroundNotification()
        startProxyInternal()
        START_STICKY
      }
      else -> START_NOT_STICKY
    }
  }

  private fun startProxyInternal() {
    scope.launch {
      val prefs = app.getUnencryptedPrefs()
      if (rootController.isRulesDirty()) {
        rootController.rollbackRules()
      }
      if (!rootController.isRootAvailable()) {
        handleRootRevoked("Root access unavailable for Local Proxy Mode")
        return@launch
      }

      val cfg = app.getProxyConfig()
      ProxyPreferences.setProxyServiceRunning(prefs, true)
      app.getAppScopedViewModel().setProxyError(null)
      app.setWantRunning(true)
      Libtailscale.setTunnelMode(TunnelMode.PROXY_USERSPACE.id)
      Libtailscale.requestProxy(
          this@ProxyService,
          cfg.listenAddr,
          if (cfg.transparentEnabled) cfg.transAddr else "",
          if (cfg.transparentEnabled) cfg.dnsAddr else "",
          cfg.fwmarkMask,
          cfg.authUser,
          cfg.authPass,
      )
    }
  }

  override fun updateProxyStatus(active: Boolean, listenAddr: String, errMsg: String) {
    val vm = app.getAppScopedViewModel()
    vm.setProxyActive(active)
    vm.setProxyListenAddr(listenAddr)
    if (errMsg.isNotEmpty()) {
      vm.setProxyError(errMsg)
      TSLog.e(TAG, "Proxy error: $errMsg")
      scope.launch {
        rootController.rollbackRules()
        ProxyPreferences.setProxyServiceRunning(app.getUnencryptedPrefs(), false)
        close()
      }
      return
    }

    if (active) {
      val cfg = app.getProxyConfig()
      if (cfg.transparentEnabled) {
        scope.launch {
          val transPort = cfg.transAddr.substringAfterLast(':').toIntOrNull() ?: 1057
          val dnsPort = cfg.dnsAddr.substringAfterLast(':').toIntOrNull() ?: 1053
          val res =
              rootController.applyTransparentRules(
                  appUid = applicationInfo.uid,
                  transPort = transPort,
                  dnsPort = dnsPort,
                  fwmarkMask = cfg.fwmarkMask,
                  quicPolicy = cfg.quicPolicy,
              )
          if (!res.isSuccess) {
            if (res.isRootDenied) {
              handleRootRevoked("Root permission revoked while applying redirect rules")
            } else {
              vm.setProxyError("Transparent redirect failed: ${res.stderr}")
              close()
            }
          }
          vm.setProxyRulesDirty(rootController.isRulesDirty())
        }
      }
      showForegroundNotification()
    }
  }

  private fun handleRootRevoked(reason: String) {
    TSLog.w(TAG, reason)
    val prefs = app.getUnencryptedPrefs()
    rootController.rollbackRules()
    ProxyPreferences.setProxyServiceRunning(prefs, false)
    ProxyPreferences.setTunnelMode(prefs, TunnelMode.VPN)
    Libtailscale.setTunnelMode(TunnelMode.VPN.id)

    val vm = app.getAppScopedViewModel()
    vm.setProxyActive(false)
    vm.setProxyRulesDirty(rootController.isRulesDirty())
    vm.setRootAvailable(false)
    vm.setProxyError(reason)
    close()
  }

  override fun close() {
    if (closed) return
    closed = true
    Notifier.setState(Ipn.State.Stopping)
    scope.launch {
      rootController.rollbackRules()
      val prefs = app.getUnencryptedPrefs()
      ProxyPreferences.setProxyServiceRunning(prefs, false)
      val vm = app.getAppScopedViewModel()
      vm.setProxyActive(false)
      vm.setProxyRulesDirty(rootController.isRulesDirty())
      Libtailscale.disconnectProxy(this@ProxyService)
      stopForeground(STOP_FOREGROUND_REMOVE)
      stopSelf()
    }
  }

  override fun onDestroy() {
    close()
    scope.cancel()
    super.onDestroy()
  }

  private fun showForegroundNotification() {
    val hideDisconnectAction = MDMSettings.forceEnabled.flow.value.value
    val exitNodeName = UninitializedApp.getExitNodeName(Notifier.prefs.value, Notifier.netmap.value)
    try {
      startForeground(
          UninitializedApp.STATUS_NOTIFICATION_ID,
          UninitializedApp.get().buildStatusNotification(true, hideDisconnectAction, exitNodeName),
      )
    } catch (e: Exception) {
      TSLog.e(TAG, "Failed to start ProxyService foreground: $e")
    }
  }

  companion object {
    const val ACTION_START_PROXY = "com.tailscale.ipn.START_PROXY"
    const val ACTION_STOP_PROXY = "com.tailscale.ipn.STOP_PROXY"
    const val ACTION_RESTART_PROXY = "com.tailscale.ipn.RESTART_PROXY"
  }
}
