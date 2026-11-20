// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "brave/content/browser/vpn_route/linux_wireguard_tunnel_backend.h"

#include <algorithm>
#include <utility>
#include <vector>

#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "net/base/ip_address.h"

namespace content::vpn_route {
namespace {

bool IsValidRouteId(std::string_view id) {
  return !id.empty() && id.size() <= 64 &&
         std::ranges::all_of(id, [](unsigned char c) {
           return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
         });
}

// Reject fields the helper parser would ignore or partially consume. The
// helper remains authoritative for key lengths, ranges, and full syntax.
bool IsSupportedHelperProfile(std::string_view profile, std::string* error) {
  enum class Section { kNone, kInterface, kPeer };
  Section section = Section::kNone;
  bool saw_private_key = false;
  bool saw_peer_key = false;
  bool saw_allowed_ips = false;
  bool saw_address = false;
  bool saw_dns = false;
  bool saw_endpoint = false;
  bool saw_listen_port = false;
  bool saw_preshared_key = false;
  bool saw_keepalive = false;
  for (const auto line_view : base::SplitStringPiece(
           profile, "\n", base::TRIM_WHITESPACE, base::SPLIT_WANT_NONEMPTY)) {
    if (line_view.starts_with("#") || line_view.starts_with(";")) {
      continue;
    }
    if (line_view == "[Interface]") {
      if (section != Section::kNone) {
        *error = "Unsupported repeated WireGuard section";
        return false;
      }
      section = Section::kInterface;
      continue;
    }
    if (line_view == "[Peer]") {
      if (section != Section::kInterface) {
        *error = "Unsupported WireGuard peer sections";
        return false;
      }
      section = Section::kPeer;
      continue;
    }
    const size_t equals = line_view.find('=');
    if (section == Section::kNone || equals == std::string_view::npos) {
      *error = "Unsupported WireGuard profile syntax";
      return false;
    }
    const std::string key(
        base::TrimWhitespaceASCII(line_view.substr(0, equals), base::TRIM_ALL));
    const std::string value(base::TrimWhitespaceASCII(
        line_view.substr(equals + 1), base::TRIM_ALL));
    bool* seen = nullptr;
    if (section == Section::kInterface) {
      if (key == "PrivateKey") {
        seen = &saw_private_key;
      } else if (key == "Address") {
        seen = &saw_address;
      } else if (key == "DNS") {
        seen = &saw_dns;
        if (base::SplitStringPiece(value, ",", base::TRIM_WHITESPACE,
                                   base::SPLIT_WANT_NONEMPTY)
                .size() != 1) {
          *error = "Linux helper supports exactly one tunnel DNS server";
          return false;
        }
        net::IPAddress dns;
        if (!dns.AssignFromIPLiteral(value)) {
          *error = "Linux helper requires a numeric tunnel DNS server";
          return false;
        }
      } else if (key == "ListenPort") {
        seen = &saw_listen_port;
      } else {
        *error = "Unsupported WireGuard interface setting: " + key;
        return false;
      }
    } else {
      if (key == "PublicKey") {
        seen = &saw_peer_key;
      } else if (key == "AllowedIPs") {
        seen = &saw_allowed_ips;
      } else if (key == "Endpoint") {
        seen = &saw_endpoint;
        const size_t colon = value.rfind(':');
        net::IPAddress endpoint;
        if (colon == std::string::npos ||
            !endpoint.AssignFromIPLiteral(
                std::string_view(value).substr(0, colon)) ||
            endpoint.IsIPv6()) {
          *error = "Linux helper requires a numeric IPv4 WireGuard endpoint";
          return false;
        }
      } else if (key == "PresharedKey" || key == "PersistentKeepalive") {
        seen = key == "PresharedKey" ? &saw_preshared_key : &saw_keepalive;
      } else {
        *error = "Unsupported WireGuard peer setting: " + key;
        return false;
      }
    }
    if (seen && *seen) {
      *error = "Duplicate WireGuard profile setting: " + key;
      return false;
    }
    if (seen) {
      *seen = true;
    }
  }
  if (!saw_private_key || !saw_address || !saw_dns || !saw_peer_key ||
      !saw_allowed_ips || !saw_endpoint) {
    *error = "WireGuard profile is missing required Linux helper settings";
    return false;
  }
  return true;
}

}  // namespace

LinuxWireGuardTunnelBackend::LinuxWireGuardTunnelBackend(
    std::shared_ptr<LinuxRouteHelperClient> h)
    : helper_(std::move(h)) {}
LinuxWireGuardTunnelBackend::~LinuxWireGuardTunnelBackend() {
  std::vector<std::string> handles;
  for (const auto& [h, r] : route_by_handle_) {
    handles.push_back(h);
  }
  for (const auto& h : handles) {
    std::string ignored;
    Disconnect(h, &ignored);
  }
}
bool LinuxWireGuardTunnelBackend::Connect(const RouteProfile& p,
                                          std::string* h,
                                          std::string* e) {
  if (!h || !e) {
    return false;
  }
  h->clear();
  e->clear();
  if (!IsValidRouteId(p.route_id)) {
    *e = "Linux helper route IDs must match [A-Za-z0-9._-]{1,64}";
    return false;
  }
  if (p.provider_config.empty() ||
      !IsSupportedHelperProfile(p.provider_config, e)) {
    if (e->empty()) {
      *e = "WireGuard profile is required";
    }
    return false;
  }
  if (!helper_->Connect(p.route_id, p.provider_config, h, e)) {
    if (!h->empty()) {
      // Keep a local cleanup handle for RouteManager, but helper methods will
      // refuse destructive operations until ownership is verified.
      route_by_handle_.emplace(*h, p.route_id);
    }
    return false;
  }
  route_by_handle_.emplace(*h, p.route_id);
  // The v1 helper only reports successful interface setup. It does not expose
  // a WireGuard handshake/connectivity result, so this backend must not allow
  // RouteManager to publish the route as ready. Keep the handle so its
  // fail-closed cleanup path can remove the helper resources.
  *e = "Linux route helper v1 cannot verify WireGuard connectivity; route "
       "remains unready";
  return false;
}
bool LinuxWireGuardTunnelBackend::Disconnect(std::string_view h,
                                             std::string* e) {
  if (!e) {
    return false;
  }
  auto it = route_by_handle_.find(h);
  if (it == route_by_handle_.end()) {
    *e = "Unknown Linux tunnel handle";
    return false;
  }
  if (!helper_->Disconnect(it->second, e)) {
    return false;
  }
  route_by_handle_.erase(it);
  return true;
}
}  // namespace content::vpn_route
