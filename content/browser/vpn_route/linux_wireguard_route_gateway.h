// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_ROUTE_GATEWAY_H_
#define CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_ROUTE_GATEWAY_H_
#include <memory>
#include <set>
#include <string>
#include <string_view>

#include "brave/content/browser/vpn_route/linux_route_helper_client.h"
#include "brave/content/browser/vpn_route/route_manager.h"
namespace content::vpn_route {
// Chromium receives a veth-reachable proxy endpoint; SOCKS runs in the route
// namespace.
class CONTENT_EXPORT LinuxWireGuardRouteGateway final : public RouteGateway {
 public:
  explicit LinuxWireGuardRouteGateway(
      std::shared_ptr<LinuxRouteHelperClient> helper =
          std::make_shared<LinuxRouteHelperClient>());
  ~LinuxWireGuardRouteGateway() override;
  bool Start(std::string_view,
             const RouteProfile&,
             std::string_view,
             GatewayConfig*,
             std::string*) override;
  bool VerifyReadiness(std::string_view,
                       const RouteProfile&,
                       std::string_view,
                       const GatewayConfig&,
                       std::string*) override;
  bool Stop(std::string_view, std::string*) override;

 private:
  std::shared_ptr<LinuxRouteHelperClient> helper_;
  std::set<std::string, std::less<>> routes_;
};
}  // namespace content::vpn_route
#endif  // CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_ROUTE_GATEWAY_H_
