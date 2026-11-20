// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "brave/content/browser/vpn_route/linux_wireguard_leak_protection.h"

#include <utility>
namespace content::vpn_route {
LinuxWireGuardLeakProtection::LinuxWireGuardLeakProtection(
    std::shared_ptr<LinuxRouteHelperClient> h)
    : helper_(std::move(h)) {}
LinuxWireGuardLeakProtection::~LinuxWireGuardLeakProtection() = default;
bool LinuxWireGuardLeakProtection::BlockRoute(std::string_view id,
                                              std::string* e) {
  return helper_->Block(id, e);
}
bool LinuxWireGuardLeakProtection::BindRoute(std::string_view id,
                                             std::string_view h,
                                             std::string_view p,
                                             std::string* e) {
  return helper_->Bind(id, h, p, e);
}
bool LinuxWireGuardLeakProtection::AllowRoute(std::string_view id,
                                              std::string* e) {
  return helper_->Allow(id, e);
}
}  // namespace content::vpn_route
