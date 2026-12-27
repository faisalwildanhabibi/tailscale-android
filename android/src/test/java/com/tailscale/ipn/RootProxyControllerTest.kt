// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn

import java.io.File
import kotlin.io.path.createTempDirectory
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RootProxyControllerTest {
  @Test
  fun loopbackValidationRejectsNonLoopback() {
    assertTrue(ProxyConfig.isLoopbackAddress("127.0.0.1:1055"))
    assertTrue(ProxyConfig.isLoopbackAddress("[::1]:1055"))
    assertFalse(ProxyConfig.isLoopbackAddress("0.0.0.0:1055"))
    assertFalse(ProxyConfig.isLoopbackAddress("[::]:1055"))
    assertFalse(ProxyConfig.isLoopbackAddress("192.168.1.5:1055"))
    assertFalse(ProxyConfig.isLoopbackAddress("127.0.0.1:99999"))
  }

  @Test
  fun setupScriptIncludesXtablesLockDualStackAndBypass() {
    val controller = RootProxyController(su = { _, _ -> SuResult(0, "", "") })
    val script =
        controller.buildSetupScript(
            appUid = 10234,
            transPort = 1057,
            dnsPort = 1053,
            fwmarkMask = 0x40000000,
            quicPolicy = QuicPolicy.BLOCK,
            caps = KernelCapabilities("-w 5", supportsMarkMask = true, supportsIp6Nat = true),
        )
    assertTrue(script.contains("iptables -w 5 -t nat -N TS_ANDROID_PROXY_NAT"))
    assertTrue(script.contains("--mark 0x40000000/0x40000000 -j RETURN"))
    assertTrue(script.contains("--uid-owner 2000 -j RETURN"))
    assertTrue(script.contains("--dport 5555 -j RETURN"))
    assertTrue(script.contains("fd7a:115c:a1e0::/48 -p tcp -j REDIRECT --to-ports 1057"))
    assertTrue(script.contains("--dport 443 -m owner ! --uid-owner 10234 -j REJECT"))
  }

  @Test
  fun rollbackScriptDetachesJumpRuleBeforeFlushAndDelete() {
    val controller = RootProxyController(su = { _, _ -> SuResult(0, "", "") })
    val rollback = controller.buildRollbackScript("-w 5")
    val detachIdx = rollback.indexOf("iptables -w 5 -t nat -D OUTPUT -j TS_ANDROID_PROXY_NAT")
    val flushIdx = rollback.indexOf("iptables -w 5 -t nat -F TS_ANDROID_PROXY_NAT")
    val deleteIdx = rollback.indexOf("iptables -w 5 -t nat -X TS_ANDROID_PROXY_NAT")
    assertTrue(detachIdx >= 0 && flushIdx > detachIdx && deleteIdx > flushIdx)
  }

  @Test
  fun dirtyRulesPersistOnSuDenialAndClearWhenRootRestored() {
    val tmpDir = createTempDirectory("proxy-test").toFile()
    val marker = File(tmpDir, RootProxyController.MARKER_FILE_NAME)
    var allowSu = false
    val controller =
        RootProxyController(
            su = { _, _ ->
              if (allowSu) SuResult(0, "", "") else SuResult(126, "", "Permission denied")
            },
            markerFile = marker,
        )

    marker.writeText("active\n")
    assertTrue(controller.isRulesDirty())
    assertFalse(controller.rollbackRules())
    assertTrue("dirty flag must remain when su is denied", controller.isRulesDirty())

    allowSu = true
    assertTrue(controller.rollbackRules())
    assertFalse("dirty flag must clear after rollback succeeds", controller.isRulesDirty())
    tmpDir.deleteRecursively()
  }
}
