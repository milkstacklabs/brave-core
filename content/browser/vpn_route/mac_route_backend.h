// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_CONTENT_BROWSER_VPN_ROUTE_MAC_ROUTE_BACKEND_H_
#define BRAVE_CONTENT_BROWSER_VPN_ROUTE_MAC_ROUTE_BACKEND_H_

#include <memory>
#include <string>
#include <string_view>

#include "brave/content/browser/vpn_route/route_backend_factory.h"

namespace content::vpn_route {

// Narrow seam for a future macOS control-plane bridge. The implementation is
// intentionally absent: NetworkExtension's supported APIs and entitlements
// have not yet been shown to provide independent concurrent routes and
// per-route gateway binding for ordinary browser tabs.
class MacRoutePlatform {
 public:
  virtual ~MacRoutePlatform() = default;

  virtual bool BlockRoute(std::string_view route_id, std::string* error) = 0;
  virtual bool Connect(const RouteProfile& profile,
                       std::string* tunnel_handle,
                       std::string* error) = 0;
  virtual bool StartGateway(std::string_view route_id,
                            const RouteProfile& profile,
                            std::string_view tunnel_handle,
                            GatewayConfig* config,
                            std::string* error) = 0;
  virtual bool BindRoute(std::string_view route_id,
                         std::string_view tunnel_handle,
                         std::string_view proxy_rules,
                         std::string* error) = 0;
  virtual bool AllowRoute(std::string_view route_id, std::string* error) = 0;
  virtual bool VerifyReadiness(std::string_view route_id,
                              const RouteProfile& profile,
                              std::string_view tunnel_handle,
                              const GatewayConfig& config,
                              std::string* error) = 0;
  virtual bool StopGateway(std::string_view route_id, std::string* error) = 0;
  virtual bool Disconnect(std::string_view tunnel_handle,
                          std::string* error) = 0;
};

// Adapter-only factory for deterministic contract tests and the future
// Objective-C++/system-extension bridge. It is not the production macOS
// factory; that remains unavailable until platform feasibility is established.
class MacRouteBackendFactory final : public RouteBackendFactory {
 public:
  explicit MacRouteBackendFactory(std::shared_ptr<MacRoutePlatform> platform);
  ~MacRouteBackendFactory() override;

  std::unique_ptr<RouteBackendBundle> Create(std::string* error) override;

 private:
  std::shared_ptr<MacRoutePlatform> platform_;
};

}  // namespace content::vpn_route

#endif  // BRAVE_CONTENT_BROWSER_VPN_ROUTE_MAC_ROUTE_BACKEND_H_
