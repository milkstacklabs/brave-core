// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef CONTENT_BROWSER_VPN_ROUTE_ROUTE_MANAGER_H_
#define CONTENT_BROWSER_VPN_ROUTE_ROUTE_MANAGER_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

#include "base/memory/raw_ref.h"
#include "content/common/content_export.h"

namespace content::vpn_route {

inline constexpr char kVpnRoutePartitionDomain[] = "comntrvpnroute";

// Provider-neutral profile. `provider_config` is opaque to Chromium and must
// never be written to logs or prefs; callers should load credentials from a
// platform credential store and pass only the minimum required material.
struct RouteProfile {
  std::string route_id;
  std::string country_code;
  std::string provider_config;
};

struct GatewayConfig {
  // Serialized proxy rules consumed by NetworkContextParams. The gateway must
  // resolve DNS through the associated tunnel (not the host resolver).
  std::string proxy_rules;
  bool remote_dns = false;
};

enum class RouteState { kBlocked, kConnecting, kReady, kFailed };

// Implementations are platform adapters. They must be called on a sequence
// appropriate for the platform and may internally marshal work to a dedicated
// sequence. All methods are synchronous so the manager never publishes a
// partially configured route; production adapters should keep these calls
// bounded and return an error rather than weakening fail-closed behavior.
class TunnelBackend {
 public:
  virtual ~TunnelBackend() = default;
  virtual bool Connect(const RouteProfile& profile,
                       std::string* tunnel_handle,
                       std::string* error) = 0;
  virtual bool Disconnect(std::string_view tunnel_handle,
                          std::string* error) = 0;
};

class RouteGateway {
 public:
  virtual ~RouteGateway() = default;
  virtual bool Start(std::string_view route_id,
                     const RouteProfile& profile,
                     std::string_view tunnel_handle,
                     GatewayConfig* config,
                     std::string* error) = 0;
  // Called only after the gateway is bound and leak protection is active.
  // Implementations must not report readiness without route-bound proof.
  virtual bool VerifyReadiness(std::string_view route_id,
                               const RouteProfile& profile,
                               std::string_view tunnel_handle,
                               const GatewayConfig& config,
                               std::string* error) = 0;
  virtual bool Stop(std::string_view route_id, std::string* error) = 0;
};

class LeakProtection {
 public:
  virtual ~LeakProtection() = default;
  // Install a deny rule before tunnel setup starts. A failed setup must leave
  // the route blocked. Only AllowRoute after the gateway is bound may permit
  // traffic for the route's constrained process/namespace/interface.
  virtual bool BlockRoute(std::string_view route_id, std::string* error) = 0;
  virtual bool BindRoute(std::string_view route_id,
                         std::string_view tunnel_handle,
                         std::string_view proxy_rules,
                         std::string* error) = 0;
  virtual bool AllowRoute(std::string_view route_id, std::string* error) = 0;
};

// Small, platform-independent lifecycle coordinator. It deliberately does
// not choose a provider, create OS interfaces, or infer route policy. The
// browser remains the owner of tab-to-route assignments. The owner must call
// it from a dedicated non-UI sequence because platform setup can block.
class CONTENT_EXPORT RouteManager {
 public:
  static constexpr size_t kMaxRoutes = 2;

  RouteManager(TunnelBackend& tunnel_backend,
               RouteGateway& gateway,
               LeakProtection& leak_protection,
               std::uintptr_t route_scope_key = 0);
  ~RouteManager();

  RouteManager(const RouteManager&) = delete;
  RouteManager& operator=(const RouteManager&) = delete;

  bool StartRoute(const RouteProfile& profile, std::string* error);
  bool StopRoute(std::string_view route_id, std::string* error);
  bool StopAllRoutes(std::string* error);

  RouteState GetState(std::string_view route_id) const;
  // Exposes a NetworkContext proxy only after tunnel + remote-DNS gateway +
  // leak-protection policy have all been activated.
  std::optional<GatewayConfig> GetGateway(std::string_view route_id) const;
  static std::optional<GatewayConfig> GetReadyGatewayForNetworkContext(
      std::uintptr_t route_scope_key,
      std::string_view route_id);
  static void RemoveReadyGatewaysForScope(std::uintptr_t route_scope_key);

 private:
  struct ActiveRoute {
    RouteState state = RouteState::kBlocked;
    std::string country_code;
    std::string tunnel_handle;
    GatewayConfig gateway;
  };

  void FailClosed(std::string_view route_id,
                  std::string_view tunnel_handle,
                  bool gateway_started,
                  std::string* error);

  raw_ref<TunnelBackend> tunnel_backend_;
  raw_ref<RouteGateway> gateway_;
  raw_ref<LeakProtection> leak_protection_;
  const std::uintptr_t route_scope_key_;
  std::map<std::string, ActiveRoute, std::less<>> routes_;
};

}  // namespace content::vpn_route

#endif  // CONTENT_BROWSER_VPN_ROUTE_ROUTE_MANAGER_H_
