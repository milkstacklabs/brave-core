// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/vpn_route_navigation_throttle.h"

#include <memory>

#include "base/location.h"
#include "content/browser/renderer_host/frame_tree.h"
#include "content/browser/renderer_host/frame_tree_node.h"
#include "content/browser/renderer_host/navigation_request.h"
#include "brave/content/browser/vpn_route/route_manager.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_handle.h"
#include "content/public/browser/navigation_throttle_registry.h"
#include "content/public/browser/web_contents.h"

namespace content::vpn_route {

void VpnRouteNavigationThrottle::MaybeCreateAndAdd(
    NavigationThrottleRegistry& registry) {
  registry.AddThrottle(
      std::make_unique<VpnRouteNavigationThrottle>(registry));
}

VpnRouteNavigationThrottle::VpnRouteNavigationThrottle(
    NavigationThrottleRegistry& registry,
    base::TimeDelta readiness_timeout)
    : NavigationThrottle(registry),
      readiness_timeout_(readiness_timeout) {}

NavigationThrottle::ThrottleCheckResult
VpnRouteNavigationThrottle::WillStartRequest() {
  return CheckPolicy();
}

NavigationThrottle::ThrottleCheckResult
VpnRouteNavigationThrottle::WillRedirectRequest() {
  return CheckPolicy();
}

NavigationThrottle::ThrottleCheckResult
VpnRouteNavigationThrottle::WillCommitWithoutUrlLoader() {
  return CheckPolicy();
}

const char* VpnRouteNavigationThrottle::GetNameForLogging() {
  return "VpnRouteFailClosed";
}

NavigationThrottle::ThrottleCheckResult
VpnRouteNavigationThrottle::CheckPolicy() {
  NavigationHandle* handle = navigation_handle();
  WebContents* web_contents = handle->GetWebContents();
  if (!web_contents) {
    return BLOCK_REQUEST;
  }
  FrameTreeNode* frame_tree_node =
      FrameTreeNode::GloballyFindByID(handle->GetFrameTreeNodeId());
  if (!frame_tree_node) {
    return BLOCK_REQUEST;
  }
  const int root_frame_tree_node_id =
      frame_tree_node->frame_tree()
          .root()
          ->frame_tree_node_id()
          .GetUnsafeValue();
  auto* browser_context = web_contents->GetBrowserContext();
  auto route_id = browser_context->GetVpnRouteForNavigation(
      root_frame_tree_node_id, std::string(handle->GetURL().host()),
      handle->IsInMainFrame());
  if (!route_id) {
    return PROCEED;
  }

  // A ready route is not sufficient if this navigation is forced to use a
  // different NetworkContext. Tor and fixed-partition navigations retain their
  // own partition in NavigationRequest::GetUrlInfo(); proceeding would send
  // route-bound traffic through Tor or the profile proxy instead of the
  // assigned gateway.
  NavigationRequest* navigation_request =
      frame_tree_node->navigation_request();
  if (browser_context->IsTor()) {
    return CANCEL;
  }
  if (navigation_request) {
    const UrlInfo url_info = navigation_request->GetUrlInfo();
    const bool selected_vpn_partition =
        url_info.storage_partition_config &&
        url_info.storage_partition_config->partition_domain() ==
            kVpnRoutePartitionDomain;
    if (url_info.storage_partition_config && !selected_vpn_partition) {
      return CANCEL;
    }
  }

  if (browser_context->IsVpnRouteReadyForNavigation(*route_id)) {
    return PROCEED;
  }

  pending_root_frame_tree_node_id_ = root_frame_tree_node_id;
  pending_browser_context_scope_ =
      reinterpret_cast<std::uintptr_t>(browser_context);
  pending_route_id_ = *route_id;
  readiness_deadline_ = base::TimeTicks::Now() + readiness_timeout_;
  readiness_timer_.Start(FROM_HERE, base::Milliseconds(50), this,
                         &VpnRouteNavigationThrottle::PollReadiness);
  return DEFER;
}

void VpnRouteNavigationThrottle::PollReadiness() {
  NavigationHandle* handle = navigation_handle();
  WebContents* web_contents = handle ? handle->GetWebContents() : nullptr;
  if (!web_contents || base::TimeTicks::Now() >= readiness_deadline_) {
    CancelPendingNavigation();
    return;
  }
  BrowserContext* browser_context = web_contents->GetBrowserContext();
  if (reinterpret_cast<std::uintptr_t>(browser_context) !=
      pending_browser_context_scope_) {
    CancelPendingNavigation();
    return;
  }

  FrameTreeNode* frame_tree_node =
      FrameTreeNode::GloballyFindByID(handle->GetFrameTreeNodeId());
  if (!frame_tree_node) {
    CancelPendingNavigation();
    return;
  }
  const int root_frame_tree_node_id =
      frame_tree_node->frame_tree()
          .root()
          ->frame_tree_node_id()
          .GetUnsafeValue();
  if (root_frame_tree_node_id != pending_root_frame_tree_node_id_) {
    CancelPendingNavigation();
    return;
  }

  const auto current_route = browser_context->GetVpnRouteForNavigation(
      root_frame_tree_node_id, std::string(handle->GetURL().host()),
      handle->IsInMainFrame());
  if (!current_route || *current_route != pending_route_id_) {
    CancelPendingNavigation();
    return;
  }
  if (browser_context->IsVpnRouteReadyForNavigation(pending_route_id_)) {
    pending_route_id_.clear();
    pending_browser_context_scope_ = 0;
    pending_root_frame_tree_node_id_ = -1;
    Resume();
    return;
  }

  readiness_timer_.Start(FROM_HERE, base::Milliseconds(50), this,
                         &VpnRouteNavigationThrottle::PollReadiness);
}

void VpnRouteNavigationThrottle::CancelPendingNavigation() {
  pending_route_id_.clear();
  pending_browser_context_scope_ = 0;
  pending_root_frame_tree_node_id_ = -1;
  readiness_timer_.Stop();
  // A deferred request has not been sent. Cancel it instead of allowing any
  // direct-network fallback when its route cannot be proven ready.
  CancelDeferredNavigation(CANCEL);
}

}  // namespace content::vpn_route
