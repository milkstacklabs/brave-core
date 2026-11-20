// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NAVIGATION_THROTTLE_H_
#define CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NAVIGATION_THROTTLE_H_

#include "content/public/browser/navigation_throttle.h"

namespace content {
class NavigationThrottleRegistry;
}  // namespace content

namespace content::vpn_route {

// VPN navigations remain blocked until route enforcement and per-tab
// NetworkContext readiness can be validated together.
class CONTENT_EXPORT VpnRouteNavigationThrottle final
    : public NavigationThrottle {
 public:
  static void MaybeCreateAndAdd(NavigationThrottleRegistry& registry);
  explicit VpnRouteNavigationThrottle(NavigationThrottleRegistry& registry);

  ThrottleCheckResult WillStartRequest() override;
  ThrottleCheckResult WillRedirectRequest() override;
  ThrottleCheckResult WillCommitWithoutUrlLoader() override;
  const char* GetNameForLogging() override;

 private:
  ThrottleCheckResult CheckPolicy();
};

}  // namespace content::vpn_route

#endif  // CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NAVIGATION_THROTTLE_H_
