// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/vpn_route_network_context.h"

#include "base/check.h"
#include "net/base/proxy_server.h"
#include "net/proxy_resolution/proxy_config.h"
#include "net/proxy_resolution/proxy_config_with_annotation.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "services/network/public/mojom/network_context.mojom.h"

namespace content::vpn_route {
namespace {

constexpr net::NetworkTrafficAnnotationTag kVpnRouteProxyTrafficAnnotation =
    net::DefineNetworkTrafficAnnotation("brave_vpn_route_proxy", R"(
      semantics {
        sender: "Brave per-tab VPN route"
        description: "A tab's requests use its configured VPN SOCKS5 gateway."
        trigger: "A browser-controlled tab has an active VPN route."
        data: "Request destinations and data sent by the web page."
        destination: OTHER
      }
      policy {
        cookies_allowed: YES
        cookies_store: "The tab's isolated in-memory storage partition."
        setting: "VPN routing is controlled by trusted browser code."
        policy_exception_justification: "Not applicable."
      })");

net::ProxyServer UnreachableProxy() {
  return net::ProxyServer::FromSchemeHostAndPort(
      net::ProxyServer::SCHEME_SOCKS5, "127.0.0.1", 1);
}

net::ProxyConfig CreateProxyConfigInternal(
    const std::optional<GatewayConfig>& gateway) {
  net::ProxyConfig config;
  bool valid_gateway = false;
  if (gateway && gateway->remote_dns && !gateway->proxy_rules.empty()) {
    config.proxy_rules().ParseFromString(gateway->proxy_rules);
    const auto& rules = config.proxy_rules();
    if (rules.type == net::ProxyConfig::ProxyRules::Type::PROXY_LIST &&
        rules.single_proxies.size() == 1) {
      const net::ProxyChain& chain = rules.single_proxies.First();
      valid_gateway = chain.is_single_proxy() && !chain.is_direct() &&
                      chain.First().scheme() ==
                          net::ProxyServer::SCHEME_SOCKS5;
    }
  }
  if (!valid_gateway) {
    config = net::ProxyConfig();
    config.proxy_rules().type =
        net::ProxyConfig::ProxyRules::Type::PROXY_LIST;
    config.proxy_rules().single_proxies.SetSingleProxyServer(
        UnreachableProxy());
  }

  // In particular, remove implicit localhost/loopback bypasses. A VPN
  // partition must not silently send its destination directly.
  config.proxy_rules().bypass_rules.AddRulesToSubtractImplicit();
  return config;
}

}  // namespace

net::ProxyConfig CreateVpnRouteProxyConfig(
    const std::optional<GatewayConfig>& gateway) {
  return CreateProxyConfigInternal(gateway);
}

void ConfigureVpnRouteNetworkContext(
    const std::optional<GatewayConfig>& gateway,
    network::mojom::NetworkContextParams* params) {
  CHECK(params);
  // Chrome may have populated these with the profile proxy service before
  // this hook is called. A per-tab VPN context must not accept later profile
  // updates or custom proxy rules.
  params->proxy_config_client_receiver.reset();
  params->initial_custom_proxy_config.reset();
  params->custom_proxy_config_client_receiver.reset();
  params->custom_proxy_connection_observer_remote.reset();
  params->initial_proxy_config = net::ProxyConfigWithAnnotation(
      CreateVpnRouteProxyConfig(gateway), kVpnRouteProxyTrafficAnnotation);
}

}  // namespace content::vpn_route
