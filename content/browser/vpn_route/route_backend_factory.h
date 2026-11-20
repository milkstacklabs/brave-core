// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef BRAVE_CONTENT_BROWSER_VPN_ROUTE_ROUTE_BACKEND_FACTORY_H_
#define BRAVE_CONTENT_BROWSER_VPN_ROUTE_ROUTE_BACKEND_FACTORY_H_

#include <memory>
#include <string>

#include "brave/content/browser/vpn_route/route_manager.h"

namespace content::vpn_route {

// Owns the adapters referenced by RouteManager. Factories must return either a
// complete bundle or nullptr with a non-empty error. No partially constructed
// bundle is ever passed to RouteManager.
struct CONTENT_EXPORT RouteBackendBundle {
  std::unique_ptr<TunnelBackend> tunnel;
  std::unique_ptr<RouteGateway> gateway;
  std::unique_ptr<LeakProtection> leak_protection;
};

class CONTENT_EXPORT RouteBackendFactory {
 public:
  virtual ~RouteBackendFactory() = default;
  virtual std::unique_ptr<RouteBackendBundle> Create(std::string* error) = 0;
};

// Returns the Linux helper-backed bundle on Linux. Other platforms fail
// closed until a supported native backend is integrated. Linux routes also
// remain unready until the helper can provide verified connectivity evidence.
CONTENT_EXPORT std::shared_ptr<RouteBackendFactory>
CreateProductionRouteBackendFactory();

}  // namespace content::vpn_route

#endif  // BRAVE_CONTENT_BROWSER_VPN_ROUTE_ROUTE_BACKEND_FACTORY_H_
