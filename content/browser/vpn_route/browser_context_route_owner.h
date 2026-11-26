// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef BRAVE_CONTENT_BROWSER_VPN_ROUTE_BROWSER_CONTEXT_ROUTE_OWNER_H_
#define BRAVE_CONTENT_BROWSER_VPN_ROUTE_BROWSER_CONTEXT_ROUTE_OWNER_H_

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

#include "base/functional/callback_forward.h"
#include "base/memory/weak_ptr.h"
#include "base/threading/sequence_bound.h"
#include "brave/content/browser/vpn_route/route_backend_factory.h"

namespace content::vpn_route {

// Owns the per-BrowserContext route runtime. Route setup and teardown execute
// on a dedicated sequence; neither the runtime nor its tasks reference the
// BrowserContext or this owner.
class CONTENT_EXPORT BrowserContextRouteOwner {
 public:
  using CompletionCallback = base::OnceCallback<void(bool, std::string)>;

  BrowserContextRouteOwner(
      std::uintptr_t browser_context_scope,
      std::shared_ptr<RouteBackendFactory> backend_factory =
          CreateProductionRouteBackendFactory());
  ~BrowserContextRouteOwner();

  BrowserContextRouteOwner(const BrowserContextRouteOwner&) = delete;
  BrowserContextRouteOwner& operator=(const BrowserContextRouteOwner&) = delete;

  void StartRoute(RouteProfile profile, CompletionCallback callback);
  void CreateMullvadProfile(std::string account,
                            std::string country,
                            CompletionCallback callback);
  void StopRoute(std::string route_id, CompletionCallback callback);
  void GetRouteState(
      std::string route_id,
      base::OnceCallback<void(RouteState)> callback);
  void Shutdown(CompletionCallback callback = {});

 private:
  class Runtime;
  void Complete(CompletionCallback callback,
                std::pair<bool, std::string> result);

  const std::uintptr_t browser_context_scope_;
  bool shutting_down_ = false;
  base::SequenceBound<Runtime> runtime_;
  base::WeakPtrFactory<BrowserContextRouteOwner> weak_factory_{this};
};

}  // namespace content::vpn_route

#endif  // BRAVE_CONTENT_BROWSER_VPN_ROUTE_BROWSER_CONTEXT_ROUTE_OWNER_H_
