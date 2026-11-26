// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/route_manager.h"

#include <algorithm>
#include <map>
#include <utility>
#include <vector>

#include "base/check.h"
#include "base/feature_list.h"
#include "base/no_destructor.h"
#include "base/synchronization/lock.h"
#include "content/public/common/content_features.h"
#include "net/proxy_resolution/proxy_config.h"

namespace content::vpn_route {
namespace {

using RouteGatewayKey = std::pair<std::uintptr_t, std::string>;

struct ReadyGateways {
  base::Lock lock;
  std::map<RouteGatewayKey, GatewayConfig> gateways GUARDED_BY(lock);
};

ReadyGateways& GetReadyGateways() {
  static base::NoDestructor<ReadyGateways> gateways;
  return *gateways;
}

void PublishReadyGateway(std::uintptr_t scope_key,
                         std::string_view route_id,
                         const GatewayConfig& gateway) {
  if (!scope_key) {
    return;
  }
  ReadyGateways& ready = GetReadyGateways();
  base::AutoLock lock(ready.lock);
  ready.gateways[{scope_key, std::string(route_id)}] = gateway;
}

void RemoveReadyGateway(std::uintptr_t scope_key, std::string_view route_id) {
  if (!scope_key) {
    return;
  }
  ReadyGateways& ready = GetReadyGateways();
  base::AutoLock lock(ready.lock);
  ready.gateways.erase({scope_key, std::string(route_id)});
}

bool IsSingleNonDirectProxy(std::string_view proxy_rules) {
  net::ProxyConfig parsed_config;
  parsed_config.proxy_rules().ParseFromString(proxy_rules);
  const auto& rules = parsed_config.proxy_rules();
  return rules.type == net::ProxyConfig::ProxyRules::Type::PROXY_LIST &&
         rules.single_proxies.size() == 1 &&
         !rules.single_proxies.First().is_direct();
}

}  // namespace

RouteManager::RouteManager(TunnelBackend& tunnel_backend,
                           RouteGateway& gateway,
                           LeakProtection& leak_protection,
                           std::uintptr_t route_scope_key)
    : tunnel_backend_(tunnel_backend),
      gateway_(gateway),
      leak_protection_(leak_protection),
      route_scope_key_(route_scope_key) {}

RouteManager::~RouteManager() {
  // Best effort during destruction; explicit owners should call
  // StopAllRoutes() before this point so failures can be surfaced/retried.
  std::string ignored_error;
  StopAllRoutes(&ignored_error);
  for (const auto& [route_id, route] : routes_) {
    RemoveReadyGateway(route_scope_key_, route_id);
  }
}

bool RouteManager::StartRoute(const RouteProfile& profile, std::string* error) {
  CHECK(error);
  error->clear();
  if (!base::FeatureList::IsEnabled(features::kPerTabVpnRoutingDev)) {
    *error = "per-tab VPN routing development feature is disabled";
    return false;
  }
  if (profile.route_id.empty() || profile.country_code.size() != 2 ||
      profile.country_code[0] < 'A' || profile.country_code[0] > 'Z' ||
      profile.country_code[1] < 'A' || profile.country_code[1] > 'Z' ||
      profile.provider_config.empty()) {
    *error =
        "route id, ISO 3166-1 alpha-2 country, and provider config are "
        "required";
    return false;
  }
  auto existing_route = routes_.find(profile.route_id);
  if (existing_route != routes_.end()) {
    if (existing_route->second.state != RouteState::kFailed) {
      *error = "route already exists; stop it before restarting";
      return false;
    }
    // A failed route may retain a live tunnel/gateway if the OS failed to
    // re-install its block rule. Retry cleanup before attempting recovery.
    if (!StopRoute(profile.route_id, error)) {
      return false;
    }
  }
  const size_t active_routes =
      std::ranges::count_if(routes_, [](const auto& entry) {
        return entry.second.state == RouteState::kConnecting ||
               entry.second.state == RouteState::kReady;
      });
  if (active_routes >= kMaxRoutes) {
    *error = "the development route manager supports at most two active routes";
    return false;
  }
  for (const auto& [id, route] : routes_) {
    if ((route.state == RouteState::kConnecting ||
         route.state == RouteState::kReady) &&
        route.country_code == profile.country_code) {
      *error = "active country routes must use different country codes";
      return false;
    }
  }

  RemoveReadyGateway(route_scope_key_, profile.route_id);

  ActiveRoute active;
  active.state = RouteState::kBlocked;
  active.country_code = profile.country_code;
  routes_.emplace(profile.route_id, std::move(active));

  if (!leak_protection_->BlockRoute(profile.route_id, error)) {
    routes_[profile.route_id].state = RouteState::kFailed;
    return false;
  }
  routes_[profile.route_id].state = RouteState::kConnecting;

  std::string tunnel_handle;
  if (!tunnel_backend_->Connect(profile, &tunnel_handle, error) ||
      tunnel_handle.empty()) {
    FailClosed(profile.route_id, tunnel_handle, /*gateway_started=*/false,
               error);
    return false;
  }
  routes_[profile.route_id].tunnel_handle = tunnel_handle;

  GatewayConfig gateway_config;
  if (!gateway_->Start(profile.route_id, profile, tunnel_handle,
                       &gateway_config, error) ||
      !IsSingleNonDirectProxy(gateway_config.proxy_rules) ||
      !gateway_config.remote_dns) {
    if (error->empty()) {
      *error = "route gateway must provide proxy rules and remote DNS";
    }
    FailClosed(profile.route_id, tunnel_handle, /*gateway_started=*/true,
               error);
    return false;
  }
  if (!leak_protection_->BindRoute(profile.route_id, tunnel_handle,
                                   gateway_config.proxy_rules, error) ||
      !leak_protection_->AllowRoute(profile.route_id, error)) {
    FailClosed(profile.route_id, tunnel_handle, /*gateway_started=*/true,
               error);
    return false;
  }
  if (!gateway_->VerifyReadiness(profile.route_id, profile, tunnel_handle,
                                 gateway_config, error)) {
    if (error->empty()) {
      *error = "Route readiness verification failed";
    }
    FailClosed(profile.route_id, tunnel_handle, /*gateway_started=*/true,
               error);
    return false;
  }

  routes_[profile.route_id].gateway = std::move(gateway_config);
  routes_[profile.route_id].state = RouteState::kReady;
  PublishReadyGateway(route_scope_key_, profile.route_id,
                      routes_[profile.route_id].gateway);
  return true;
}

bool RouteManager::StopRoute(std::string_view route_id, std::string* error) {
  CHECK(error);
  error->clear();
  auto it = routes_.find(route_id);
  if (it == routes_.end()) {
    return true;
  }
  // Revoke the published endpoint before asking the OS to block existing
  // flows. If blocking fails, keep handles for retry but never publish ready.
  RemoveReadyGateway(route_scope_key_, route_id);
  if (!leak_protection_->BlockRoute(route_id, error)) {
    it->second.state = RouteState::kFailed;
    return false;
  }
  if (!gateway_->Stop(route_id, error)) {
    if (error->empty()) {
      *error = "route gateway stop failed";
    }
    it->second.state = RouteState::kFailed;
    return false;
  }
  if (!it->second.tunnel_handle.empty()) {
    if (!tunnel_backend_->Disconnect(it->second.tunnel_handle, error)) {
      it->second.state = RouteState::kFailed;
      return false;
    }
  }
  routes_.erase(it);
  return true;
}

bool RouteManager::StopAllRoutes(std::string* error) {
  CHECK(error);
  error->clear();
  std::vector<std::string> route_ids;
  route_ids.reserve(routes_.size());
  for (const auto& [route_id, route] : routes_) {
    route_ids.push_back(route_id);
  }
  bool all_stopped = true;
  for (const std::string& route_id : route_ids) {
    std::string route_error;
    if (!StopRoute(route_id, &route_error)) {
      all_stopped = false;
      if (error->empty()) {
        *error = std::move(route_error);
      }
    }
  }
  return all_stopped;
}

RouteState RouteManager::GetState(std::string_view route_id) const {
  auto it = routes_.find(route_id);
  return it == routes_.end() ? RouteState::kBlocked : it->second.state;
}

std::optional<GatewayConfig> RouteManager::GetGateway(
    std::string_view route_id) const {
  auto it = routes_.find(route_id);
  if (it == routes_.end() || it->second.state != RouteState::kReady) {
    return std::nullopt;
  }
  return it->second.gateway;
}

std::optional<GatewayConfig> RouteManager::GetReadyGatewayForNetworkContext(
    std::uintptr_t route_scope_key,
    std::string_view route_id) {
  if (!route_scope_key) {
    return std::nullopt;
  }
  ReadyGateways& ready = GetReadyGateways();
  base::AutoLock lock(ready.lock);
  auto it = ready.gateways.find({route_scope_key, std::string(route_id)});
  return it == ready.gateways.end() ? std::nullopt
                                    : std::make_optional(it->second);
}

void RouteManager::RemoveReadyGatewaysForScope(std::uintptr_t route_scope_key) {
  if (!route_scope_key) {
    return;
  }
  ReadyGateways& ready = GetReadyGateways();
  base::AutoLock lock(ready.lock);
  std::erase_if(ready.gateways, [route_scope_key](const auto& entry) {
    return entry.first.first == route_scope_key;
  });
}

void RouteManager::FailClosed(std::string_view route_id,
                              std::string_view tunnel_handle,
                              bool gateway_started,
                              std::string* error) {
  RemoveReadyGateway(route_scope_key_, route_id);
  std::string block_error;
  if (!leak_protection_->BlockRoute(route_id, &block_error)) {
    // Do not dismantle a possibly-allowed path unless the OS policy confirms
    // it has been blocked. Keep its handles so the owner can retry StopRoute.
    auto it = routes_.find(route_id);
    if (it != routes_.end()) {
      it->second.tunnel_handle = std::string(tunnel_handle);
      it->second.state = RouteState::kFailed;
    }
    if (!block_error.empty()) {
      *error += "; unable to confirm fail-closed block: " + block_error;
    }
    return;
  }
  if (gateway_started) {
    std::string gateway_error;
    if (!gateway_->Stop(route_id, &gateway_error)) {
      auto it = routes_.find(route_id);
      if (it != routes_.end()) {
        it->second.tunnel_handle = std::string(tunnel_handle);
        it->second.state = RouteState::kFailed;
      }
      if (!gateway_error.empty()) {
        *error += "; gateway cleanup failed: " + gateway_error;
      } else {
        *error += "; gateway cleanup failed";
      }
      return;
    }
  }
  auto it = routes_.find(route_id);
  if (it != routes_.end()) {
    if (!tunnel_handle.empty() &&
        !tunnel_backend_->Disconnect(tunnel_handle, &block_error)) {
      it->second.tunnel_handle = std::string(tunnel_handle);
      it->second.state = RouteState::kFailed;
      if (!block_error.empty()) {
        *error += "; tunnel cleanup failed: " + block_error;
      }
      return;
    }
    it->second.tunnel_handle.clear();
    it->second.gateway = GatewayConfig();
    it->second.state = RouteState::kFailed;
  }
}

}  // namespace content::vpn_route
