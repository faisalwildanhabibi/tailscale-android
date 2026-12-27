// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn.ui.viewModel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.tailscale.ipn.App
import com.tailscale.ipn.ProxyConfig
import com.tailscale.ipn.QuicPolicy
import com.tailscale.ipn.RootProxyController
import com.tailscale.ipn.TunnelMode
import com.tailscale.ipn.ui.dataSource.SettingsDataSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class SettingsNav(
    val onNavigateToBugReport: () -> Unit,
    val onNavigateToAbout: () -> Unit,
    val onNavigateToDNSSettings: () -> Unit,
    val onNavigateToSplitTunneling: () -> Unit,
    val onNavigateToTailnetLock: () -> Unit,
    val onNavigateToSubnetRouting: () -> Unit,
    val onNavigateToMDMSettings: () -> Unit,
    val onNavigateToManagedBy: () -> Unit,
    val onNavigateToUserSwitcher: () -> Unit,
    val onNavigateToPermissions: () -> Unit,
    val onNavigateBackHome: () -> Unit,
    val onBackToSettings: () -> Unit,
)

class SettingsViewModelFactory(
    private val dataSource: SettingsDataSource,
) : ViewModelProvider.Factory {
  @Suppress("UNCHECKED_CAST")
  override fun <T : ViewModel> create(modelClass: Class<T>): T {
    if (modelClass.isAssignableFrom(SettingsViewModel::class.java)) {
      return SettingsViewModel(dataSource) as T
    }
    throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
  }
}

class SettingsViewModel(
    private val dataSource: SettingsDataSource,
) : ViewModel() {
  // Display name for the logged-in user
  val isAdmin: StateFlow<Boolean> =
      dataSource.netmap
          .map { it?.SelfNode?.isAdmin ?: false }
          .stateIn(
              viewModelScope,
              SharingStarted.WhileSubscribed(5_000),
              false,
          )

  // True if tailnet lock is enabled.  nil if not yet known.
  private val _tailNetLockEnabled = MutableStateFlow<Boolean?>(null)
  val tailNetLockEnabled: StateFlow<Boolean?> = _tailNetLockEnabled.asStateFlow()

  // True if tailscaleDNS is enabled. nil if not yet known.
  val corpDNSEnabled: StateFlow<Boolean?> =
      dataSource.prefs
          .map { it?.CorpDNS }
          .stateIn(
              viewModelScope,
              SharingStarted.WhileSubscribed(5_000),
              null,
          )

  private val _isClientRemoteLoggingEnabled = MutableStateFlow(true)
  val isClientRemoteLoggingEnabled: StateFlow<Boolean> = _isClientRemoteLoggingEnabled.asStateFlow()

  private val _tunnelMode = MutableStateFlow(TunnelMode.VPN)
  val tunnelMode: StateFlow<TunnelMode> = _tunnelMode.asStateFlow()

  private val _proxyConfig = MutableStateFlow(ProxyConfig())
  val proxyConfig: StateFlow<ProxyConfig> = _proxyConfig.asStateFlow()

  private val _rootAvailable = MutableStateFlow(false)
  val rootAvailable: StateFlow<Boolean> = _rootAvailable.asStateFlow()

  private val _proxyRulesDirty = MutableStateFlow(false)
  val proxyRulesDirty: StateFlow<Boolean> = _proxyRulesDirty.asStateFlow()

  init {
    _isClientRemoteLoggingEnabled.value = dataSource.isClientLoggingEnabled()
    refreshProxyState()

    dataSource.tailnetLockStatus(viewModelScope) { result ->
      result.onSuccess { status -> _tailNetLockEnabled.value = status.Enabled }
    }
  }

  fun refreshProxyState() {
    val app = App.get()
    _tunnelMode.value = app.getTunnelMode()
    _proxyConfig.value = app.getProxyConfig()
    viewModelScope.launch(Dispatchers.IO) {
      val ctrl = RootProxyController.forContext(app, app.getUnencryptedPrefs())
      _rootAvailable.value = ctrl.isRootAvailable()
      _proxyRulesDirty.value = ctrl.isRulesDirty()
    }
  }

  fun toggleProxyMode(enabled: Boolean) {
    val app = App.get()
    viewModelScope.launch(Dispatchers.IO) {
      val ctrl = RootProxyController.forContext(app, app.getUnencryptedPrefs())
      if (enabled && !ctrl.isRootAvailable()) {
        _rootAvailable.value = false
        return@launch
      }
      val nextMode = if (enabled) TunnelMode.PROXY_USERSPACE else TunnelMode.VPN
      if (app.getTunnelMode() != nextMode) {
        app.stopVPN()
        if (!enabled) {
          ctrl.rollbackRules()
          _proxyRulesDirty.value = ctrl.isRulesDirty()
        }
        app.setTunnelMode(nextMode)
        _tunnelMode.value = nextMode
      }
    }
  }

  fun toggleTransparentRedirect(enabled: Boolean) {
    val app = App.get()
    val updated = _proxyConfig.value.copy(transparentEnabled = enabled)
    app.saveProxyConfig(updated)
    _proxyConfig.value = updated
  }

  fun toggleBlockQuic(block: Boolean) {
    val app = App.get()
    val updated =
        _proxyConfig.value.copy(quicPolicy = if (block) QuicPolicy.BLOCK else QuicPolicy.BYPASS)
    app.saveProxyConfig(updated)
    _proxyConfig.value = updated
  }

  fun cleanupDirtyRules() {
    val app = App.get()
    viewModelScope.launch(Dispatchers.IO) {
      val ctrl = RootProxyController.forContext(app, app.getUnencryptedPrefs())
      ctrl.rollbackRules()
      _proxyRulesDirty.value = ctrl.isRulesDirty()
    }
  }

  fun toggleIsClientRemoteLoggingEnabled() {
    val enabled = !isClientRemoteLoggingEnabled.value
    _isClientRemoteLoggingEnabled.value = enabled
    dataSource.setClientLoggingEnabled(enabled)
  }
}
