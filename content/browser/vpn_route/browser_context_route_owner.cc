// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/browser_context_route_owner.h"

#include <memory>
#include <string>
#include <utility>

#include "base/check.h"
#include "base/feature_list.h"
#include "base/functional/bind.h"
#include "base/task/bind_post_task.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "brave/content/browser/vpn_route/route_manager.h"
#include "build/build_config.h"
#include "content/public/common/content_features.h"
#if BUILDFLAG(IS_LINUX)
#include "brave/content/browser/vpn_route/linux_route_helper_client.h"
#include "brave/content/browser/vpn_route/linux_wireguard_leak_protection.h"
#include "brave/content/browser/vpn_route/linux_wireguard_route_gateway.h"
#include "brave/content/browser/vpn_route/linux_wireguard_tunnel_backend.h"
#endif

namespace content::vpn_route {
namespace {

class UnavailableRouteBackendFactory final : public RouteBackendFactory {
 public:
  std::unique_ptr<RouteBackendBundle> Create(std::string* error) override {
    CHECK(error);
    *error = "VPN route backend is unavailable on this platform";
    return nullptr;
  }
};

#if BUILDFLAG(IS_LINUX)
class LinuxRouteBackendFactory final : public RouteBackendFactory {
 public:
  std::unique_ptr<RouteBackendBundle> Create(std::string* error) override {
    CHECK(error);
    error->clear();
    auto helper = std::make_shared<LinuxRouteHelperClient>();
    auto bundle = std::make_unique<RouteBackendBundle>();
    bundle->tunnel = std::make_unique<LinuxWireGuardTunnelBackend>(helper);
    bundle->gateway = std::make_unique<LinuxWireGuardRouteGateway>(helper);
    bundle->leak_protection =
        std::make_unique<LinuxWireGuardLeakProtection>(helper);
    return bundle;
  }
};
#endif

scoped_refptr<base::SequencedTaskRunner> CreateRouteTaskRunner() {
  return base::ThreadPool::CreateSequencedTaskRunner(
      {base::MayBlock(), base::TaskPriority::USER_VISIBLE});
}

void Reply(BrowserContextRouteOwner::CompletionCallback callback,
           std::pair<bool, std::string> result) {
  if (callback) {
    std::move(callback).Run(result.first, std::move(result.second));
  }
}

}  // namespace

std::shared_ptr<RouteBackendFactory> CreateProductionRouteBackendFactory() {
#if BUILDFLAG(IS_LINUX)
  return std::make_shared<LinuxRouteBackendFactory>();
#else
  return std::make_shared<UnavailableRouteBackendFactory>();
#endif
}

class BrowserContextRouteOwner::Runtime {
 public:
  Runtime(std::uintptr_t scope,
          std::shared_ptr<RouteBackendFactory> backend_factory)
      : scope_(scope), backend_factory_(std::move(backend_factory)) {
    CHECK(backend_factory_);
  }

  ~Runtime() { Shutdown(); }

  std::pair<bool, std::string> Start(RouteProfile profile) {
    std::string error;
    if (!base::FeatureList::IsEnabled(features::kPerTabVpnRoutingDev)) {
      return {false, "per-tab VPN routing development feature is disabled"};
    }
    if (!EnsureManager(&error)) {
      return {false, std::move(error)};
    }
    const bool success = manager_->StartRoute(profile, &error);
    return {success, std::move(error)};
  }

  std::pair<bool, std::string> CreateMullvadProfile(std::string account,
                                                    std::string country) {
    if (!base::FeatureList::IsEnabled(features::kPerTabVpnRoutingDev)) {
      return {false, "per-tab VPN routing development feature is disabled"};
    }
#if BUILDFLAG(IS_LINUX)
    LinuxRouteHelperClient helper;
    std::string profile;
    std::string error;
    if (!helper.CreateMullvadProfile(account, country, &profile, &error)) {
      return {false, std::move(error)};
    }
    return {true, std::move(profile)};
#else
    return {false, "Mullvad profile provisioning is unavailable"};
#endif
  }

  std::pair<bool, std::string> Stop(std::string route_id) {
    if (!manager_) {
      return {true, std::string()};
    }
    std::string error;
    const bool success = manager_->StopRoute(route_id, &error);
    return {success, std::move(error)};
  }

  RouteState GetState(std::string route_id) const {
    return manager_ ? manager_->GetState(route_id) : RouteState::kBlocked;
  }

  std::pair<bool, std::string> Shutdown() {
    if (!manager_) {
      return {true, std::string()};
    }
    std::string error;
    const bool success = manager_->StopAllRoutes(&error);
    return {success, std::move(error)};
  }

 private:
  bool EnsureManager(std::string* error) {
    if (manager_) {
      return true;
    }
    std::unique_ptr<RouteBackendBundle> backends =
        backend_factory_->Create(error);
    if (!backends) {
      if (error->empty()) {
        *error = "VPN route backend construction failed";
      }
      return false;
    }
    if (!backends->tunnel || !backends->gateway || !backends->leak_protection) {
      *error = "VPN route backend factory returned an incomplete backend set";
      return false;
    }

    backends_ = std::move(backends);
    manager_ =
        std::make_unique<RouteManager>(*backends_->tunnel, *backends_->gateway,
                                       *backends_->leak_protection, scope_);
    return true;
  }

  const std::uintptr_t scope_;
  std::shared_ptr<RouteBackendFactory> backend_factory_;
  std::unique_ptr<RouteBackendBundle> backends_;
  std::unique_ptr<RouteManager> manager_;
};

BrowserContextRouteOwner::BrowserContextRouteOwner(
    std::uintptr_t browser_context_scope,
    std::shared_ptr<RouteBackendFactory> backend_factory)
    : browser_context_scope_(browser_context_scope),
      runtime_(CreateRouteTaskRunner(),
               browser_context_scope,
               std::move(backend_factory)) {}

BrowserContextRouteOwner::~BrowserContextRouteOwner() {
  Shutdown();
}

void BrowserContextRouteOwner::Complete(CompletionCallback callback,
                                        std::pair<bool, std::string> result) {
  Reply(std::move(callback), std::move(result));
}

void BrowserContextRouteOwner::StartRoute(RouteProfile profile,
                                          CompletionCallback callback) {
  if (shutting_down_) {
    Reply(std::move(callback),
          {false, "BrowserContext VPN route owner is shutting down"});
    return;
  }
  runtime_.AsyncCall(&Runtime::Start)
      .WithArgs(std::move(profile))
      .Then(base::BindPostTaskToCurrentDefault(
          base::BindOnce(&BrowserContextRouteOwner::Complete,
                         weak_factory_.GetWeakPtr(), std::move(callback))));
}

void BrowserContextRouteOwner::CreateMullvadProfile(
    std::string account,
    std::string country,
    CompletionCallback callback) {
  if (shutting_down_) {
    Reply(std::move(callback),
          {false, "BrowserContext VPN route owner is shutting down"});
    return;
  }
  runtime_.AsyncCall(&Runtime::CreateMullvadProfile)
      .WithArgs(std::move(account), std::move(country))
      .Then(base::BindPostTaskToCurrentDefault(
          base::BindOnce(&BrowserContextRouteOwner::Complete,
                         weak_factory_.GetWeakPtr(), std::move(callback))));
}

void BrowserContextRouteOwner::StopRoute(std::string route_id,
                                         CompletionCallback callback) {
  if (shutting_down_) {
    Reply(std::move(callback),
          {false, "BrowserContext VPN route owner is shutting down"});
    return;
  }
  runtime_.AsyncCall(&Runtime::Stop)
      .WithArgs(std::move(route_id))
      .Then(base::BindPostTaskToCurrentDefault(
          base::BindOnce(&BrowserContextRouteOwner::Complete,
                         weak_factory_.GetWeakPtr(), std::move(callback))));
}

void BrowserContextRouteOwner::GetRouteState(
    std::string route_id,
    base::OnceCallback<void(RouteState)> callback) {
  if (!callback) {
    return;
  }
  if (shutting_down_) {
    std::move(callback).Run(RouteState::kBlocked);
    return;
  }
  runtime_.AsyncCall(&Runtime::GetState)
      .WithArgs(std::move(route_id))
      .Then(base::BindPostTaskToCurrentDefault(std::move(callback)));
}

void BrowserContextRouteOwner::Shutdown(CompletionCallback callback) {
  if (shutting_down_) {
    Reply(std::move(callback), {true, std::string()});
    return;
  }
  shutting_down_ = true;
  weak_factory_.InvalidateWeakPtrs();

  // Revoke all published endpoints synchronously before queuing potentially
  // blocking backend cleanup on the route sequence.
  RouteManager::RemoveReadyGatewaysForScope(browser_context_scope_);
  runtime_.AsyncCall(&Runtime::Shutdown)
      .Then(base::BindPostTaskToCurrentDefault(
          base::BindOnce(&BrowserContextRouteOwner::Complete,
                         weak_factory_.GetWeakPtr(), std::move(callback))));
}

}  // namespace content::vpn_route
