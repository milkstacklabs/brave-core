// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
#include "brave/content/browser/vpn_route/linux_route_helper_client.h"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <optional>

#include "base/check.h"
#include "base/compiler_specific.h"
#include "base/files/scoped_file.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/logging.h"
#include "base/no_destructor.h"
#include "base/posix/eintr_wrapper.h"
#include "base/time/time.h"
#include "base/uuid.h"
namespace content::vpn_route {
namespace {
constexpr char kSocket[] = "/run/comntr-vpn-route.sock";
constexpr size_t kMaxMessage = 1024 * 1024;
constexpr size_t kMaxRememberedRouteIds = 256;
constexpr size_t kIdAllocationAttempts = 32;
constexpr base::TimeDelta kRequestTimeout = base::Seconds(30);

std::string GenerateHelperRouteId() {
  std::string uuid = base::Uuid::GenerateRandomV4().AsLowercaseString();
  std::erase(uuid, '-');
  return "br" + uuid;
}

bool IsCompatibleLogicalRouteId(std::string_view id) {
  return !id.empty() && id.size() <= 64 &&
         std::ranges::all_of(id, [](unsigned char c) {
           return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
         });
}

LinuxRouteIdAllocator& GetProcessRouteIdAllocator() {
  static base::NoDestructor<LinuxRouteIdAllocator> allocator;
  return *allocator;
}

bool WaitFor(int fd, short events, base::TimeTicks deadline) {
  while (true) {
    const base::TimeDelta remaining = deadline - base::TimeTicks::Now();
    if (remaining <= base::TimeDelta()) {
      errno = ETIMEDOUT;
      return false;
    }
    const int timeout_ms =
        std::max(1, static_cast<int>(remaining.InMilliseconds()));
    pollfd pfd{fd, events, 0};
    const int result = HANDLE_EINTR(poll(&pfd, 1, timeout_ms));
    if (result > 0) {
      if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        errno = EIO;
        return false;
      }
      return (pfd.revents & events) != 0;
    }
    if (result == 0) {
      errno = ETIMEDOUT;
      return false;
    }
    return false;
  }
}

std::string HelperSocketError(int error) {
  switch (error) {
    case ENOENT:
      return "Linux VPN helper socket is missing; the helper socket unit is "
             "not installed or not active";
    case EACCES:
    case EPERM:
      return "Linux VPN helper socket permission denied; check chromium-vpn "
             "group membership and log out/in after installation";
    case ECONNREFUSED:
      return "Linux VPN helper socket refused the connection; check the "
             "comntr-vpn-route-helper socket and service";
    case ETIMEDOUT:
      return "Linux VPN helper socket connection timed out";
    default:
      return "Linux VPN helper socket connection failed (errno " +
             std::to_string(error) + ")";
  }
}

base::DictValue RequestFor(std::string_view op,
                           std::string_view route,
                           int version = 1) {
  base::DictValue d;
  d.Set("version", version);
  d.Set("op", op);
  d.Set("route_id", route);
  return d;
}
bool SendAll(int fd, std::string_view s, base::TimeTicks deadline) {
  size_t n = 0;
  while (n < s.size()) {
    ssize_t r =
        send(fd, UNSAFE_BUFFERS(s.data() + n), s.size() - n, MSG_NOSIGNAL);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (WaitFor(fd, POLLOUT, deadline)) {
        continue;
      }
      return false;
    }
    if (r < 0 && errno == EINTR) {
      continue;
    }
    if (r <= 0) {
      return false;
    }
    n += r;
  }
  return true;
}
bool ReadLine(int fd, std::string* s, base::TimeTicks deadline) {
  s->clear();
  while (s->size() < kMaxMessage) {
    char c;
    ssize_t n = recv(fd, &c, 1, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (WaitFor(fd, POLLIN, deadline)) {
        continue;
      }
      return false;
    }
    if (n < 0 && errno == EINTR) {
      continue;
    }
    if (n <= 0) {
      return false;
    }
    if (c == '\n') {
      return true;
    }
    s->push_back(c);
  }
  return false;
}
}  // namespace

LinuxRouteIdAllocator::LinuxRouteIdAllocator(IdGenerator generator)
    : generator_(generator ? std::move(generator)
                           : IdGenerator(GenerateHelperRouteId)) {}

LinuxRouteIdAllocator::~LinuxRouteIdAllocator() = default;

std::optional<std::string> LinuxRouteIdAllocator::Allocate(std::string* error) {
  if (!error) {
    return std::nullopt;
  }
  error->clear();
  std::lock_guard<std::mutex> guard(lock_);
  for (size_t attempt = 0; attempt < kIdAllocationAttempts; ++attempt) {
    const std::string candidate = generator_();
    if (candidate.empty() || candidate.size() > 64 ||
        !std::ranges::all_of(candidate, [](unsigned char c) {
          return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        })) {
      continue;
    }
    if (allocated_.size() >= kMaxRememberedRouteIds) {
      *error = "Linux helper route ID allocation capacity exhausted";
      return std::nullopt;
    }
    if (allocated_.insert(candidate).second) {
      return candidate;
    }
  }
  *error = "Could not allocate a unique Linux helper route ID";
  return std::nullopt;
}

void LinuxRouteIdAllocator::Release(std::string_view helper_route_id) {
  std::lock_guard<std::mutex> guard(lock_);
  allocated_.erase(std::string(helper_route_id));
}

LinuxRouteHelperClient::LinuxRouteHelperClient(LinuxRouteIdAllocator* allocator)
    : allocator_(allocator ? allocator : &GetProcessRouteIdAllocator()) {}

LinuxRouteHelperClient::~LinuxRouteHelperClient() = default;

bool LinuxRouteHelperClient::CreateMullvadProfile(
    std::string_view account,
    std::string_view country,
    std::string* profile,
    std::string* error) const {
  if (!profile || !error) {
    return false;
  }
  profile->clear();
  auto request = RequestFor("mullvad_create", "mullvad-provision", 3);
  request.Set("account", account);
  request.Set("country", country);
  base::DictValue response;
  if (!Request(std::move(request), &response, error)) {
    LOG(ERROR) << "Mullvad helper IPC failed: " << *error;
    return false;
  }
  const std::string* result = response.FindString("profile");
  if (!result || result->empty() || result->size() > 65536) {
    *error = "Mullvad provisioning returned an invalid profile";
    LOG(ERROR) << "Mullvad helper IPC returned an invalid profile response";
    return false;
  }
  *profile = *result;
  return true;
}

bool LinuxRouteHelperClient::Request(base::DictValue request,
                                     base::DictValue* response,
                                     std::string* error) const {
  if (!response || !error) {
    return false;
  }
  response->clear();
  error->clear();
  std::string body;
  base::Value request_value(std::move(request));
  if (!base::JSONWriter::Write(request_value, &body) ||
      body.size() > kMaxMessage) {
    *error = "Invalid route helper request";
    return false;
  }
  body.push_back('\n');
  const base::TimeTicks deadline = base::TimeTicks::Now() + kRequestTimeout;
  base::ScopedFD fd(
      socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
  if (!fd.is_valid()) {
    *error = "Could not create route helper socket";
    return false;
  }
  sockaddr_un addr = {};
  addr.sun_family = AF_UNIX;
  static_assert(sizeof(kSocket) <= sizeof(addr.sun_path));
  UNSAFE_BUFFERS(std::memcpy(addr.sun_path, kSocket, sizeof(kSocket)));
  int connect_result =
      connect(fd.get(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
  if (connect_result && (errno == EINPROGRESS || errno == EAGAIN)) {
    if (!WaitFor(fd.get(), POLLOUT, deadline)) {
      *error = HelperSocketError(errno);
      return false;
    }
    int socket_error = 0;
    socklen_t socket_error_size = sizeof(socket_error);
    if (getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &socket_error,
                   &socket_error_size) == 0) {
      errno = socket_error;
      connect_result = socket_error ? -1 : 0;
    }
  }
  if (connect_result) {
    *error = HelperSocketError(errno);
    return false;
  }
  ucred peer = {};
  socklen_t len = sizeof(peer);
  if (getsockopt(fd.get(), SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
      peer.uid != 0) {
    *error = "Linux route helper authentication failed";
    return false;
  }
  if (!SendAll(fd.get(), body, deadline)) {
    *error = errno == ETIMEDOUT ? "Linux route helper IPC timed out"
                                : "Could not send route helper request";
    return false;
  }
  std::string raw;
  if (!ReadLine(fd.get(), &raw, deadline)) {
    *error = errno == ETIMEDOUT ? "Linux route helper IPC timed out"
                                : "Route helper returned no response";
    return false;
  }
  auto parsed = base::JSONReader::Read(raw, 0);
  if (!parsed || !parsed->is_dict()) {
    *error = "Route helper returned invalid response";
    return false;
  }
  auto result = std::move(parsed->GetDict());
  auto ok = result.FindBool("ok");
  if (!ok || !*ok) {
    const std::string* e = result.FindString("error");
    *error = e ? *e : "Route helper rejected request";
    return false;
  }
  *response = std::move(result);
  return true;
}
bool LinuxRouteHelperClient::Connect(std::string_view id,
                                     std::string_view profile,
                                     std::string* handle,
                                     std::string* error) const {
  if (!handle || !error) {
    return false;
  }
  handle->clear();
  error->clear();
  if (!IsCompatibleLogicalRouteId(id)) {
    *error = "Linux route IDs must match [A-Za-z0-9._-]{1,64}";
    return false;
  }
  if (routes_.contains(id)) {
    *error = "Linux route ID already has a helper ownership record";
    return false;
  }
  auto helper_route_id = allocator_->Allocate(error);
  if (!helper_route_id) {
    return false;
  }
  auto [route_it, inserted] = routes_.emplace(
      std::string(id), RouteOwnership{.helper_route_id = *helper_route_id});
  CHECK(inserted);
  *handle = "unverified:" + std::string(id);

  auto req = RequestFor("connect", *helper_route_id);
  req.Set("profile", profile);
  base::DictValue res;
  if (!Request(std::move(req), &res, error)) {
    // A failed/timeout response can follow helper-side partial creation. Keep
    // the allocated ID quarantined and do not send block/disconnect against
    // an owner we have not verified.
    return false;
  }
  const std::string* h = res.FindString("tunnel_handle");
  if (!h || h->empty()) {
    *error = "Helper omitted tunnel handle";
    return false;
  }
  route_it->second.tunnel_handle = *h;
  if (const std::string* token = res.FindString("lifecycle_token")) {
    route_it->second.lifecycle_token = *token;
  }
  route_it->second.state = OwnershipState::kOwned;
  *handle = *h;
  return true;
}
bool LinuxRouteHelperClient::VerifyHandshake(std::string_view id,
                                              std::string_view handle,
                                              base::TimeDelta timeout,
                                              std::string* error) const {
  if (!error) {
    return false;
  }
  error->clear();
  const RouteOwnership* route = FindOwnedRoute(id, error);
  if (!route || route->tunnel_handle != handle) {
    if (error->empty()) {
      *error = "Linux helper tunnel handle does not match its owner";
    }
    return false;
  }
  constexpr base::TimeDelta kMaxHandshakeTimeout = base::Seconds(20);
  if (route->lifecycle_token.empty() || timeout <= base::TimeDelta() ||
      timeout > kMaxHandshakeTimeout) {
    *error = "Linux helper does not support bounded route handshake checks";
    return false;
  }
  auto request = RequestFor("verify_handshake", route->helper_route_id, 2);
  request.Set("tunnel_handle", handle);
  request.Set("lifecycle_token", route->lifecycle_token);
  request.Set("timeout_ms", static_cast<int>(timeout.InMilliseconds()));
  base::DictValue response;
  if (!Request(std::move(request), &response, error)) {
    return false;
  }
  const std::optional<bool> verified = response.FindBool("handshake_verified");
  if (!verified || !*verified) {
    *error = "Fresh WireGuard handshake was not verified for this route";
    return false;
  }
  return true;
}
bool LinuxRouteHelperClient::Disconnect(std::string_view id,
                                        std::string* error) const {
  if (!error) {
    return false;
  }
  error->clear();
  auto it = routes_.find(id);
  if (it == routes_.end() || it->second.state != OwnershipState::kOwned) {
    *error = "Linux helper route ownership is not verified";
    return false;
  }
  base::DictValue r;
  if (!Request(RequestFor("disconnect", it->second.helper_route_id), &r,
               error)) {
    return false;
  }
  allocator_->Release(it->second.helper_route_id);
  routes_.erase(it);
  return true;
}
bool LinuxRouteHelperClient::StartGateway(std::string_view id,
                                          std::string_view handle,
                                          std::string* proxy,
                                          bool* dns,
                                          std::string* error) const {
  if (!proxy || !dns) {
    return false;
  }
  const RouteOwnership* route = FindOwnedRoute(id, error);
  if (!route || route->tunnel_handle != handle) {
    if (error && error->empty()) {
      *error = "Linux helper tunnel handle does not match its owner";
    }
    return false;
  }
  auto req = RequestFor("gateway_start", route->helper_route_id);
  req.Set("tunnel_handle", handle);
  base::DictValue res;
  if (!Request(std::move(req), &res, error)) {
    return false;
  }
  const std::string* p = res.FindString("endpoint");
  auto d = res.FindBool("remote_dns");
  if (!p || !d) {
    *error = "Helper returned invalid gateway configuration";
    return false;
  }
  *proxy = *p;
  *dns = *d;
  return true;
}
bool LinuxRouteHelperClient::StopGateway(std::string_view id,
                                         std::string* error) const {
  if (!error) {
    return false;
  }
  error->clear();
  auto it = routes_.find(id);
  if (it == routes_.end()) {
    return true;
  }
  if (it->second.state != OwnershipState::kOwned) {
    *error = "Linux helper route ownership is not verified";
    return false;
  }
  base::DictValue r;
  return Request(RequestFor("gateway_stop", it->second.helper_route_id), &r,
                 error);
}
bool LinuxRouteHelperClient::Block(std::string_view id, std::string* e) const {
  if (!e) {
    return false;
  }
  e->clear();
  auto it = routes_.find(id);
  if (it == routes_.end()) {
    // The helper's block on an absent route is a no-op. Avoid sending a
    // destructive block for a stale/colliding route we do not own.
    return true;
  }
  if (it->second.state != OwnershipState::kOwned) {
    *e = "Refusing to block a Linux helper route with unverified ownership";
    return false;
  }
  base::DictValue r;
  return Request(RequestFor("block", it->second.helper_route_id), &r, e);
}
bool LinuxRouteHelperClient::Bind(std::string_view id,
                                  std::string_view h,
                                  std::string_view p,
                                  std::string* e) const {
  const RouteOwnership* route = FindOwnedRoute(id, e);
  if (!route || route->tunnel_handle != h) {
    if (e && e->empty()) {
      *e = "Linux helper tunnel handle does not match its owner";
    }
    return false;
  }
  auto q = RequestFor("bind", route->helper_route_id);
  q.Set("tunnel_handle", h);
  q.Set("proxy_rules", p);
  base::DictValue r;
  return Request(std::move(q), &r, e);
}
bool LinuxRouteHelperClient::Allow(std::string_view id, std::string* e) const {
  const RouteOwnership* route = FindOwnedRoute(id, e);
  if (!route) {
    return false;
  }
  base::DictValue r;
  return Request(RequestFor("allow", route->helper_route_id), &r, e);
}

const LinuxRouteHelperClient::RouteOwnership*
LinuxRouteHelperClient::FindOwnedRoute(std::string_view id,
                                       std::string* error) const {
  if (!error) {
    return nullptr;
  }
  error->clear();
  auto it = routes_.find(id);
  if (it == routes_.end() || it->second.state != OwnershipState::kOwned) {
    *error = "Linux helper route ownership is not verified";
    return nullptr;
  }
  return &it->second;
}
}  // namespace content::vpn_route
