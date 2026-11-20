// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "brave/content/browser/vpn_route/linux_wireguard_route_gateway.h"

#include <utility>
namespace content::vpn_route {
LinuxWireGuardRouteGateway::LinuxWireGuardRouteGateway(
    std::shared_ptr<LinuxRouteHelperClient> h)
    : helper_(std::move(h)) {}
LinuxWireGuardRouteGateway::~LinuxWireGuardRouteGateway() {
  while (!routes_.empty()) {
    std::string ignored_error;
    if (!Stop(*routes_.begin(), &ignored_error)) {
      // Keep the route tracked: destruction cannot establish successful stop.
      break;
    }
  }
}
bool LinuxWireGuardRouteGateway::Start(std::string_view id,
                                       const RouteProfile&,
                                       std::string_view handle,
                                       GatewayConfig* c,
                                       std::string* e) {
  if (!c || !e) {
    return false;
  }
  c->proxy_rules.clear();
  c->remote_dns = false;
  e->clear();
  if (id.empty() || handle.empty() || routes_.contains(id)) {
    *e = "Invalid or duplicate gateway route";
    return false;
  }
  if (!helper_->StartGateway(id, handle, &c->proxy_rules, &c->remote_dns, e)) {
    c->proxy_rules.clear();
    c->remote_dns = false;
    return false;
  }
  routes_.insert(std::string(id));
  return true;
}
bool LinuxWireGuardRouteGateway::Stop(std::string_view id, std::string* error) {
  if (!error) {
    return false;
  }
  error->clear();
  if (!routes_.contains(id)) {
    return true;
  }
  if (!helper_->StopGateway(id, error)) {
    return false;
  }
  routes_.erase(std::string(id));
  return true;
}
}  // namespace content::vpn_route
