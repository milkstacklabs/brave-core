// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/vpn_route_navigation_throttle.h"

#include <memory>

#include "content/browser/renderer_host/frame_tree.h"
#include "content/browser/renderer_host/frame_tree_node.h"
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
    NavigationThrottleRegistry& registry)
    : NavigationThrottle(registry) {}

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
  if (!web_contents->GetBrowserContext()->GetVpnRouteForNavigation(
          root_frame_tree_node_id, std::string(handle->GetURL().host()),
          handle->IsInMainFrame())) {
    return PROCEED;
  }
  return BLOCK_REQUEST;
}

}  // namespace content::vpn_route
