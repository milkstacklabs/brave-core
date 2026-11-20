// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/vpn_route_navigation_throttle.h"

#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_throttle.h"
#include "content/public/test/mock_navigation_handle.h"
#include "content/public/test/mock_navigation_throttle_registry.h"
#include "content/public/test/test_renderer_host.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "url/gurl.h"

namespace content::vpn_route {
namespace {

class VpnRouteNavigationThrottleTest : public RenderViewHostTestHarness {};

TEST_F(VpnRouteNavigationThrottleTest, AssignedTabStartIsBlocked) {
  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::BLOCK_REQUEST);
}

TEST_F(VpnRouteNavigationThrottleTest,
       RedirectIntoHostOverrideIsBlockedBeforeNextRequest) {
  browser_context()->SetVpnDestinationRoute("vpn.example.test", "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://ordinary.example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::PROCEED);
  handle.set_url(GURL("https://vpn.example.test/"));
  EXPECT_EQ(registry.throttles().back()->WillRedirectRequest().action(),
            NavigationThrottle::BLOCK_REQUEST);
}

TEST_F(VpnRouteNavigationThrottleTest,
       RoutePolicyAlsoBlocksNoLoaderCommitAndOrdinaryTabsProceed) {
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://ordinary.example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::PROCEED);

  browser_context()->AssignVpnRouteToTab(
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue(),
      "north");
  EXPECT_EQ(
      registry.throttles().back()->WillCommitWithoutUrlLoader().action(),
      NavigationThrottle::BLOCK_REQUEST);
}

}  // namespace
}  // namespace content::vpn_route
