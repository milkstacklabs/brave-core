// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_BROWSER_UI_VPN_ROUTE_BROWSER_CONTEXT_VPN_ROUTE_CLIENT_H_
#define BRAVE_BROWSER_UI_VPN_ROUTE_BROWSER_CONTEXT_VPN_ROUTE_CLIENT_H_

#include <string>
#include <optional>
#include <vector>

#include "base/memory/raw_ptr.h"
#include "brave/browser/ui/vpn_route/vpn_route_profile_store.h"
#include "brave/browser/ui/vpn_route/vpn_route_ui_model.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/web_contents_observer.h"

namespace content {
class WebContents;
}  // namespace content

namespace brave {

// Production bridge from native toolbar UI to BrowserContext route ownership.
class BrowserContextVpnRouteClient final : public VpnRouteUiClient,
                                           public content::WebContentsObserver {
 public:
  BrowserContextVpnRouteClient(content::BrowserContext* browser_context,
                               content::WebContents* web_contents,
                               VpnRouteProfileStore* profile_store);
  ~BrowserContextVpnRouteClient() override;

  BrowserContextVpnRouteClient(const BrowserContextVpnRouteClient&) = delete;
  BrowserContextVpnRouteClient& operator=(
      const BrowserContextVpnRouteClient&) = delete;

  void SetWebContents(content::WebContents* web_contents);
  void WebContentsDestroyed() override;
  void SetProfiles(std::vector<VpnRouteProfile> profiles);
  void CreateMullvadProfile(std::string account,
                            std::string country,
                            Completion callback);

  bool IsAvailable() const override;
  std::vector<VpnRouteProfile> GetProfiles() const override;
  std::optional<std::string> GetAssignedRouteForTab() const override;
  void GetRouteState(std::string route_id,
                     StateCallback callback) override;
  void StartRoute(VpnRouteProfile profile, Completion callback) override;
  void StopRoute(std::string route_id, Completion callback) override;
  void AssignRouteToTab(std::string route_id) override;
  void ClearRouteFromTab() override;

 private:
  bool IsProfileServiceAvailable() const;

  raw_ptr<content::BrowserContext> browser_context_;
  raw_ptr<content::WebContents> web_contents_;
  raw_ptr<VpnRouteProfileStore> profile_store_;
  std::vector<VpnRouteProfile> profiles_;
};

}  // namespace brave

#endif  // BRAVE_BROWSER_UI_VPN_ROUTE_BROWSER_CONTEXT_VPN_ROUTE_CLIENT_H_
