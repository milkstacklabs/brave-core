// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/content/browser/vpn_route/mac_route_backend.h"

#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "base/check.h"

namespace content::vpn_route {
namespace {

class MacTunnelBackend final : public TunnelBackend {
 public:
  explicit MacTunnelBackend(std::shared_ptr<MacRoutePlatform> platform)
      : platform_(std::move(platform)) {}

  bool Connect(const RouteProfile& profile,
               std::string* tunnel_handle,
               std::string* error) override {
    return platform_->Connect(profile, tunnel_handle, error);
  }

  bool Disconnect(std::string_view tunnel_handle,
                  std::string* error) override {
    return platform_->Disconnect(tunnel_handle, error);
  }

 private:
  const std::shared_ptr<MacRoutePlatform> platform_;
};

class MacRouteGateway final : public RouteGateway {
 public:
  explicit MacRouteGateway(std::shared_ptr<MacRoutePlatform> platform)
      : platform_(std::move(platform)) {}

  bool Start(std::string_view route_id,
             const RouteProfile& profile,
             std::string_view tunnel_handle,
             GatewayConfig* config,
             std::string* error) override {
    return platform_->StartGateway(route_id, profile, tunnel_handle, config,
                                   error);
  }

  bool VerifyReadiness(std::string_view route_id,
                       const RouteProfile& profile,
                       std::string_view tunnel_handle,
                       const GatewayConfig& config,
                       std::string* error) override {
    return platform_->VerifyReadiness(route_id, profile, tunnel_handle, config,
                                      error);
  }

  bool Stop(std::string_view route_id, std::string* error) override {
    return platform_->StopGateway(route_id, error);
  }

 private:
  const std::shared_ptr<MacRoutePlatform> platform_;
};

class MacLeakProtection final : public LeakProtection {
 public:
  explicit MacLeakProtection(std::shared_ptr<MacRoutePlatform> platform)
      : platform_(std::move(platform)) {}

  bool BlockRoute(std::string_view route_id, std::string* error) override {
    return platform_->BlockRoute(route_id, error);
  }

  bool BindRoute(std::string_view route_id,
                 std::string_view tunnel_handle,
                 std::string_view proxy_rules,
                 std::string* error) override {
    return platform_->BindRoute(route_id, tunnel_handle, proxy_rules, error);
  }

  bool AllowRoute(std::string_view route_id, std::string* error) override {
    return platform_->AllowRoute(route_id, error);
  }

 private:
  const std::shared_ptr<MacRoutePlatform> platform_;
};

}  // namespace

MacRouteBackendFactory::MacRouteBackendFactory(
    std::shared_ptr<MacRoutePlatform> platform)
    : platform_(std::move(platform)) {
  CHECK(platform_);
}

MacRouteBackendFactory::~MacRouteBackendFactory() = default;

std::unique_ptr<RouteBackendBundle> MacRouteBackendFactory::Create(
    std::string* error) {
  CHECK(error);
  error->clear();

  auto bundle = std::make_unique<RouteBackendBundle>();
  bundle->tunnel = std::make_unique<MacTunnelBackend>(platform_);
  bundle->gateway = std::make_unique<MacRouteGateway>(platform_);
  bundle->leak_protection = std::make_unique<MacLeakProtection>(platform_);
  return bundle;
}

}  // namespace content::vpn_route
