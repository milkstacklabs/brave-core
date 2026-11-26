// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NAVIGATION_THROTTLE_H_
#define CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NAVIGATION_THROTTLE_H_

#include <cstdint>
#include <string>

#include "base/time/time.h"
#include "base/timer/timer.h"
#include "content/public/browser/navigation_throttle.h"

namespace content {
class NavigationThrottleRegistry;
}  // namespace content

namespace content::vpn_route {

// Route-bound navigations wait for a published gateway, then fail closed if
// readiness or the tab's route identity changes before the bounded deadline.
class CONTENT_EXPORT VpnRouteNavigationThrottle final
    : public NavigationThrottle {
 public:
  static constexpr base::TimeDelta kDefaultReadinessTimeout =
      base::Seconds(20);

  static void MaybeCreateAndAdd(NavigationThrottleRegistry& registry);
  explicit VpnRouteNavigationThrottle(
      NavigationThrottleRegistry& registry,
      base::TimeDelta readiness_timeout = kDefaultReadinessTimeout);

  ThrottleCheckResult WillStartRequest() override;
  ThrottleCheckResult WillRedirectRequest() override;
  ThrottleCheckResult WillCommitWithoutUrlLoader() override;
  const char* GetNameForLogging() override;

 private:
  ThrottleCheckResult CheckPolicy();
  void PollReadiness();
  void CancelPendingNavigation();

  const base::TimeDelta readiness_timeout_;
  base::TimeTicks readiness_deadline_;
  std::uintptr_t pending_browser_context_scope_ = 0;
  int pending_root_frame_tree_node_id_ = -1;
  std::string pending_route_id_;
  base::OneShotTimer readiness_timer_;
};

}  // namespace content::vpn_route

#endif  // CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NAVIGATION_THROTTLE_H_
