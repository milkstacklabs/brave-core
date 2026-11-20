// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_TUNNEL_BACKEND_H_
#define CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_TUNNEL_BACKEND_H_
#include <map>
#include <memory>
#include <string>
#include <string_view>

#include "brave/content/browser/vpn_route/linux_route_helper_client.h"
#include "brave/content/browser/vpn_route/route_manager.h"
namespace content::vpn_route {
// Privileged namespace/tunnel setup is delegated to the root-owned helper.
class CONTENT_EXPORT LinuxWireGuardTunnelBackend final : public TunnelBackend {
 public:
  explicit LinuxWireGuardTunnelBackend(
      std::shared_ptr<LinuxRouteHelperClient> helper =
          std::make_shared<LinuxRouteHelperClient>());
  ~LinuxWireGuardTunnelBackend() override;
  LinuxWireGuardTunnelBackend(const LinuxWireGuardTunnelBackend&) = delete;
  LinuxWireGuardTunnelBackend& operator=(const LinuxWireGuardTunnelBackend&) =
      delete;
  bool Connect(const RouteProfile&, std::string*, std::string*) override;
  bool Disconnect(std::string_view, std::string*) override;

 private:
  std::shared_ptr<LinuxRouteHelperClient> helper_;
  std::map<std::string, std::string, std::less<>> route_by_handle_;
};
}  // namespace content::vpn_route
#endif  // CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_TUNNEL_BACKEND_H_
