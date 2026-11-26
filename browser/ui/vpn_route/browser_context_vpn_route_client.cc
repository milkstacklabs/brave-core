// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/browser/ui/vpn_route/browser_context_vpn_route_client.h"

#include <utility>

#include "base/feature_list.h"
#include "base/logging.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/web_contents.h"
#include "content/public/common/content_features.h"

namespace brave {

BrowserContextVpnRouteClient::BrowserContextVpnRouteClient(
    content::BrowserContext* browser_context,
    content::WebContents* web_contents,
    VpnRouteProfileStore* profile_store)
    : content::WebContentsObserver(web_contents),
      browser_context_(browser_context),
      web_contents_(web_contents),
      profile_store_(profile_store) {
  SetWebContents(web_contents);
}

BrowserContextVpnRouteClient::~BrowserContextVpnRouteClient() = default;

void BrowserContextVpnRouteClient::SetWebContents(
    content::WebContents* web_contents) {
  Observe(web_contents);
  web_contents_ = web_contents;
  if (web_contents_ &&
      web_contents_->GetBrowserContext() != browser_context_) {
    web_contents_ = nullptr;
    Observe(nullptr);
  }
}

void BrowserContextVpnRouteClient::WebContentsDestroyed() {
  web_contents_ = nullptr;
}

void BrowserContextVpnRouteClient::SetProfiles(
    std::vector<VpnRouteProfile> profiles) {
  profiles_ = std::move(profiles);
}

void BrowserContextVpnRouteClient::CreateMullvadProfile(
    std::string account,
    std::string country,
    Completion callback) {
  if (!browser_context_ || !profile_store_) {
    LOG(ERROR) << "Mullvad provisioning precheck failed: browser_context="
               << !!browser_context_ << " profile_store=" << !!profile_store_;
    std::move(callback).Run(false, "VPN profile service unavailable");
    return;
  }
  if (!base::FeatureList::IsEnabled(features::kPerTabVpnRoutingDev)) {
    LOG(ERROR) << "Mullvad provisioning precheck failed: "
                  "PerTabVpnRoutingDev is disabled";
    std::move(callback).Run(
        false, "Per-tab VPN is disabled; restart with "
               "--enable-features=PerTabVpnRoutingDev");
    return;
  }
  browser_context_->CreateMullvadVpnRouteProfile(
      std::move(account), std::move(country), std::move(callback));
}

bool BrowserContextVpnRouteClient::IsProfileServiceAvailable() const {
  return browser_context_ && profile_store_ &&
         base::FeatureList::IsEnabled(features::kPerTabVpnRoutingDev);
}

bool BrowserContextVpnRouteClient::IsAvailable() const {
  return IsProfileServiceAvailable() && web_contents_ &&
         web_contents_->GetBrowserContext() == browser_context_;
}

std::vector<VpnRouteProfile> BrowserContextVpnRouteClient::GetProfiles() const {
  if (!IsAvailable()) {
    return {};
  }
  return profiles_;
}

std::optional<std::string>
BrowserContextVpnRouteClient::GetAssignedRouteForTab() const {
  if (!IsAvailable()) {
    return std::nullopt;
  }
  content::RenderFrameHost* main_frame = web_contents_->GetPrimaryMainFrame();
  if (!main_frame) {
    return std::nullopt;
  }
  return browser_context_->GetVpnRouteAssignmentForTab(
      main_frame->GetFrameTreeNodeId().GetUnsafeValue());
}

void BrowserContextVpnRouteClient::GetRouteState(
    std::string route_id,
    StateCallback callback) {
  if (!IsAvailable()) {
    std::move(callback).Run(content::VpnRouteState::kBlocked);
    return;
  }
  browser_context_->GetVpnRouteState(std::move(route_id), std::move(callback));
}

void BrowserContextVpnRouteClient::StartRoute(VpnRouteProfile profile,
                                              Completion callback) {
  if (!IsAvailable()) {
    std::move(callback).Run(false, "VPN route service unavailable");
    return;
  }
  browser_context_->StartVpnRoute(
      std::move(profile.route_id), std::move(profile.country_code),
      std::move(profile.provider_config), std::move(callback));
}

void BrowserContextVpnRouteClient::StopRoute(std::string route_id,
                                             Completion callback) {
  if (!IsAvailable()) {
    std::move(callback).Run(false, "VPN route service unavailable");
    return;
  }
  browser_context_->StopVpnRoute(std::move(route_id), std::move(callback));
}

void BrowserContextVpnRouteClient::AssignRouteToTab(std::string route_id) {
  if (!IsAvailable()) {
    return;
  }
  content::RenderFrameHost* main_frame = web_contents_->GetPrimaryMainFrame();
  if (!main_frame) {
    return;
  }
  browser_context_->AssignVpnRouteToTab(
      main_frame->GetFrameTreeNodeId().GetUnsafeValue(), std::move(route_id));
}

void BrowserContextVpnRouteClient::ClearRouteFromTab() {
  if (!IsAvailable()) {
    return;
  }
  content::RenderFrameHost* main_frame = web_contents_->GetPrimaryMainFrame();
  if (!main_frame) {
    return;
  }
  browser_context_->ClearVpnRouteFromTab(
      main_frame->GetFrameTreeNodeId().GetUnsafeValue());
}

}  // namespace brave
