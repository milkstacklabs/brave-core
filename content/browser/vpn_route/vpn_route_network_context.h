// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#ifndef CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NETWORK_CONTEXT_H_
#define CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NETWORK_CONTEXT_H_

#include <optional>

#include "brave/content/browser/vpn_route/route_manager.h"
#include "content/common/content_export.h"
#include "net/proxy_resolution/proxy_config.h"

namespace network::mojom {
class NetworkContextParams;
}  // namespace network::mojom

namespace content::vpn_route {

CONTENT_EXPORT net::ProxyConfig CreateVpnRouteProxyConfig(
    const std::optional<GatewayConfig>& gateway);

// Applies a single remote-DNS SOCKS5 proxy or a deliberately unreachable
// SOCKS5 proxy. An absent or invalid gateway never becomes DIRECT.
CONTENT_EXPORT void ConfigureVpnRouteNetworkContext(
    const std::optional<GatewayConfig>& gateway,
    network::mojom::NetworkContextParams* params);

}  // namespace content::vpn_route

#endif  // CONTENT_BROWSER_VPN_ROUTE_VPN_ROUTE_NETWORK_CONTEXT_H_
