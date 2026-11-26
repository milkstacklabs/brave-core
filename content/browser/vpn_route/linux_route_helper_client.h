// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#ifndef CONTENT_BROWSER_VPN_ROUTE_LINUX_ROUTE_HELPER_CLIENT_H_
#define CONTENT_BROWSER_VPN_ROUTE_LINUX_ROUTE_HELPER_CLIENT_H_
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>

#include "base/memory/raw_ptr.h"
#include "base/time/time.h"
#include "base/values.h"
#include "content/common/content_export.h"
namespace content::vpn_route {

// Generates opaque helper-safe IDs and prevents their reuse while helper
// ownership is unresolved. Tests can inject deterministic IDs to exercise
// collisions and exhaustion.
class CONTENT_EXPORT LinuxRouteIdAllocator {
 public:
  using IdGenerator = std::function<std::string()>;

  explicit LinuxRouteIdAllocator(IdGenerator generator = {});
  ~LinuxRouteIdAllocator();
  std::optional<std::string> Allocate(std::string* error);
  void Release(std::string_view helper_route_id);

 private:
  IdGenerator generator_;
  std::mutex lock_;
  std::set<std::string, std::less<>> allocated_;
};

// Linux transport for the shared tunnel/gateway/enforcement contracts.
// Privileged operations are performed only by the systemd helper service.
// Each instance is scoped to one BrowserContext adapter bundle. It only issues
// destructive helper operations for IDs whose successful `connect` response
// it has recorded.
class CONTENT_EXPORT LinuxRouteHelperClient {
 public:
  explicit LinuxRouteHelperClient(LinuxRouteIdAllocator* allocator = nullptr);
  virtual ~LinuxRouteHelperClient();
  bool Connect(std::string_view route_id,
               std::string_view profile,
               std::string* handle,
               std::string* error) const;
  bool CreateMullvadProfile(std::string_view account,
                            std::string_view country,
                            std::string* profile,
                            std::string* error) const;
  bool VerifyHandshake(std::string_view route_id,
                       std::string_view handle,
                       base::TimeDelta timeout,
                       std::string* error) const;
  bool Disconnect(std::string_view route_id, std::string* error) const;
  bool StartGateway(std::string_view route_id,
                    std::string_view handle,
                    std::string* proxy,
                    bool* remote_dns,
                    std::string* error) const;
  bool StopGateway(std::string_view route_id, std::string* error) const;
  bool Block(std::string_view route_id, std::string* error) const;
  bool Bind(std::string_view route_id,
            std::string_view handle,
            std::string_view proxy,
            std::string* error) const;
  bool Allow(std::string_view route_id, std::string* error) const;

 protected:
  virtual bool Request(base::DictValue request,
                       base::DictValue* response,
                       std::string* error) const;

 private:
  enum class OwnershipState { kUnverified, kOwned };
  struct RouteOwnership {
    std::string helper_route_id;
    std::string tunnel_handle;
    std::string lifecycle_token;
    OwnershipState state = OwnershipState::kUnverified;
  };

  const RouteOwnership* FindOwnedRoute(std::string_view route_id,
                                       std::string* error) const;

  const raw_ptr<LinuxRouteIdAllocator> allocator_;
  mutable std::map<std::string, RouteOwnership, std::less<>> routes_;
};
}  // namespace content::vpn_route
#endif  // CONTENT_BROWSER_VPN_ROUTE_LINUX_ROUTE_HELPER_CLIENT_H_
