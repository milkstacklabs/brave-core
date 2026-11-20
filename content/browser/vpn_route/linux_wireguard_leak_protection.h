// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_LEAK_PROTECTION_H_
#define CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_LEAK_PROTECTION_H_
#include <memory>
#include <string>
#include <string_view>

#include "brave/content/browser/vpn_route/linux_route_helper_client.h"
#include "brave/content/browser/vpn_route/route_manager.h"
namespace content::vpn_route {
class CONTENT_EXPORT LinuxWireGuardLeakProtection final
    : public LeakProtection {
 public:
  explicit LinuxWireGuardLeakProtection(
      std::shared_ptr<LinuxRouteHelperClient> helper =
          std::make_shared<LinuxRouteHelperClient>());
  ~LinuxWireGuardLeakProtection() override;
  bool BlockRoute(std::string_view, std::string*) override;
  bool BindRoute(std::string_view,
                 std::string_view,
                 std::string_view,
                 std::string*) override;
  bool AllowRoute(std::string_view, std::string*) override;

 private:
  std::shared_ptr<LinuxRouteHelperClient> helper_;
};
}  // namespace content::vpn_route
#endif  // CONTENT_BROWSER_VPN_ROUTE_LINUX_WIREGUARD_LEAK_PROTECTION_H_
