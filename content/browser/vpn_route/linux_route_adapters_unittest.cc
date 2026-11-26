// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <algorithm>
#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "base/test/scoped_feature_list.h"
#include "base/time/time.h"
#include "brave/content/browser/vpn_route/linux_route_helper_client.h"
#include "brave/content/browser/vpn_route/linux_wireguard_leak_protection.h"
#include "brave/content/browser/vpn_route/linux_wireguard_route_gateway.h"
#include "brave/content/browser/vpn_route/linux_wireguard_tunnel_backend.h"
#include "content/public/common/content_features.h"
#include "testing/gmock/include/gmock/gmock.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace content::vpn_route {
namespace {

constexpr char kProfile[] =
    "[Interface]\n"
    "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
    "Address = 10.64.0.2/32\n"
    "DNS = 10.64.0.1\n"
    "[Peer]\n"
    "PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
    "AllowedIPs = 0.0.0.0/0\n"
    "Endpoint = 192.0.2.1:51820\n"
    "PersistentKeepalive = 25\n";

struct FakeHelperState {
  bool Handle(base::DictValue request,
              base::DictValue* response,
              std::string* error) {
    const std::string* op = request.FindString("op");
    const std::string* route_id = request.FindString("route_id");
    if (!op || !route_id) {
      *error = "invalid request";
      return false;
    }
    calls.emplace_back(*op, *route_id);
    if (*op == "connect") {
      if (routes.contains(*route_id) || routes.size() >= 2) {
        *error = "route exists or route limit reached";
        return false;
      }
      routes.insert(*route_id);
      deny_by_default.insert(*route_id);
      if (fail_connect_after_create) {
        *error = "simulated response loss after helper creation";
        return false;
      }
      response->Set("ok", true);
      response->Set("tunnel_handle", "handle-" + *route_id);
      response->Set("lifecycle_token", "lifecycle-" + *route_id);
      return true;
    }
    if (*op == "verify_handshake") {
      const std::string* handle = request.FindString("tunnel_handle");
      const std::string* token = request.FindString("lifecycle_token");
      if (request.FindInt("version") != 2 || !routes.contains(*route_id) ||
          !handle || *handle != "handle-" + *route_id || !token ||
          *token != "lifecycle-" + *route_id ||
          !gateway_started.contains(*route_id) ||
          !bound.contains(*route_id) || !allowed.contains(*route_id)) {
        return Error(error, "invalid handshake request");
      }
      response->Set("handshake_verified", handshake_verified);
    } else if (*op == "block") {
      if (!routes.contains(*route_id)) {
        return Error(error, "route not managed");
      }
      if (fail_block) {
        return Error(error, "block failed");
      }
      blocked.insert(*route_id);
      deny_by_default.insert(*route_id);
      bound.erase(*route_id);
      allowed.erase(*route_id);
    } else if (*op == "gateway_start") {
      if (!routes.contains(*route_id) || fail_gateway_start) {
        return Error(error, "gateway start failed");
      }
      gateway_started.insert(*route_id);
      response->Set("endpoint", "socks5://10.192.0.2:1080");
      response->Set("remote_dns", true);
    } else if (*op == "gateway_stop") {
      if (!routes.contains(*route_id) || fail_gateway_stop) {
        return Error(error, "gateway stop failed");
      }
      gateway_started.erase(*route_id);
      bound.erase(*route_id);
      allowed.erase(*route_id);
    } else if (*op == "bind" || *op == "allow") {
      if (!routes.contains(*route_id)) {
        return Error(error, "route not managed");
      }
      if (*op == "bind") {
        bound.insert(*route_id);
      } else {
        deny_by_default.erase(*route_id);
        allowed.insert(*route_id);
      }
    } else if (*op == "disconnect") {
      if (fail_disconnect) {
        return Error(error, "disconnect failed");
      }
      routes.erase(*route_id);
      blocked.erase(*route_id);
      gateway_started.erase(*route_id);
      bound.erase(*route_id);
      deny_by_default.erase(*route_id);
      allowed.erase(*route_id);
    } else {
      return Error(error, "unsupported operation");
    }
    response->Set("ok", true);
    return true;
  }

  bool Error(std::string* error, std::string_view message) {
    *error = message;
    return false;
  }

  std::mutex lock;
  std::set<std::string, std::less<>> routes;
  std::set<std::string, std::less<>> blocked;
  std::set<std::string, std::less<>> deny_by_default;
  std::set<std::string, std::less<>> allowed;
  std::set<std::string, std::less<>> bound;
  std::set<std::string, std::less<>> gateway_started;
  std::vector<std::pair<std::string, std::string>> calls;
  bool fail_connect_after_create = false;
  bool fail_disconnect = false;
  bool fail_gateway_start = false;
  bool fail_gateway_stop = false;
  bool fail_block = false;
  bool handshake_verified = true;
};

class FakeHelper final : public LinuxRouteHelperClient {
 public:
  FakeHelper(std::shared_ptr<FakeHelperState> state,
             LinuxRouteIdAllocator* allocator = nullptr)
      : LinuxRouteHelperClient(allocator), state_(std::move(state)) {}

  bool Request(base::DictValue request,
               base::DictValue* response,
               std::string* error) const override {
    std::lock_guard<std::mutex> guard(state_->lock);
    return state_->Handle(std::move(request), response, error);
  }

 private:
  std::shared_ptr<FakeHelperState> state_;
};

std::string MakeId(int suffix) {
  return "br000000000000000000000000000000" + std::to_string(suffix);
}

RouteProfile Profile(std::string route_id = "route-1",
                     std::string provider_config = kProfile) {
  return {.route_id = std::move(route_id),
          .country_code = "US",
          .provider_config = std::move(provider_config)};
}

TEST(LinuxRouteIdAllocatorTest, RetriesCollisionsAndReleasesOnlyExplicitIds) {
  std::vector<std::string> ids = {MakeId(1), MakeId(1), MakeId(2), MakeId(1)};
  size_t index = 0;
  LinuxRouteIdAllocator allocator(
      [&ids, &index]() { return ids[std::min(index++, ids.size() - 1)]; });
  std::string error;

  const auto first = allocator.Allocate(&error);
  const auto second = allocator.Allocate(&error);
  ASSERT_TRUE(first);
  ASSERT_TRUE(second);
  EXPECT_EQ(*first, MakeId(1));
  EXPECT_EQ(*second, MakeId(2));
  allocator.Release(*first);
  EXPECT_EQ(allocator.Allocate(&error), first);
}

TEST(LinuxRouteIdAllocatorTest, ExhaustionFailsWithoutReturningAnAlias) {
  LinuxRouteIdAllocator allocator([] { return MakeId(1); });
  std::string error;
  ASSERT_TRUE(allocator.Allocate(&error));
  EXPECT_FALSE(allocator.Allocate(&error));
  EXPECT_THAT(error, testing::HasSubstr("unique"));
}

TEST(LinuxRouteAdaptersTest, RejectsIncompatibleRouteIdsAndProfiles) {
  auto state = std::make_shared<FakeHelperState>();
  LinuxRouteIdAllocator allocator([] { return MakeId(1); });
  auto helper = std::make_shared<FakeHelper>(state, &allocator);
  LinuxWireGuardTunnelBackend tunnel(helper);
  std::string handle;
  std::string error;

  EXPECT_FALSE(tunnel.Connect(Profile("../unsafe"), &handle, &error));
  EXPECT_THAT(error, testing::HasSubstr("route IDs"));
  EXPECT_TRUE(state->calls.empty());

  std::string multiple_dns = kProfile;
  const auto dns = multiple_dns.find("10.64.0.1");
  multiple_dns.replace(dns, std::string("10.64.0.1").size(),
                       "10.64.0.1, 10.64.0.2");
  EXPECT_FALSE(
      tunnel.Connect(Profile("route-1", multiple_dns), &handle, &error));
  EXPECT_THAT(error, testing::HasSubstr("exactly one"));

  std::string unsupported = kProfile;
  unsupported.insert(unsupported.find("[Peer]"), "Table = off\n");
  EXPECT_FALSE(
      tunnel.Connect(Profile("route-2", unsupported), &handle, &error));
  EXPECT_THAT(error, testing::HasSubstr("Unsupported"));
  EXPECT_TRUE(state->calls.empty());
}

TEST(LinuxRouteAdaptersTest,
     TunnelSetupTracksOwnedRouteAndVerifiesFreshHandshake) {
  auto state = std::make_shared<FakeHelperState>();
  LinuxRouteIdAllocator allocator([] { return MakeId(1); });
  auto helper = std::make_shared<FakeHelper>(state, &allocator);
  LinuxWireGuardTunnelBackend tunnel(helper);
  std::string handle;
  std::string error;

  EXPECT_TRUE(tunnel.Connect(Profile(), &handle, &error));
  EXPECT_FALSE(handle.empty());
  LinuxWireGuardRouteGateway gateway(helper);
  LinuxWireGuardLeakProtection protection(helper);
  GatewayConfig config;
  ASSERT_TRUE(gateway.Start("route-1", Profile(), handle, &config, &error))
      << error;
  ASSERT_TRUE(protection.BindRoute("route-1", handle, config.proxy_rules,
                                   &error))
      << error;
  ASSERT_TRUE(protection.AllowRoute("route-1", &error)) << error;
  EXPECT_TRUE(helper->VerifyHandshake("route-1", handle, base::Seconds(1),
                                      &error))
      << error;
  EXPECT_EQ(state->routes.size(), 1u);
  EXPECT_TRUE(protection.BlockRoute("route-1", &error)) << error;
  EXPECT_TRUE(gateway.Stop("route-1", &error)) << error;
  EXPECT_TRUE(tunnel.Disconnect(handle, &error));
  EXPECT_TRUE(state->routes.empty());
}

TEST(LinuxRouteAdaptersTest,
     RejectsMissingRouteSpecificHandshakeAndCleansOwnedRoute) {
  auto state = std::make_shared<FakeHelperState>();
  state->handshake_verified = false;
  LinuxRouteIdAllocator allocator([] { return MakeId(1); });
  auto helper = std::make_shared<FakeHelper>(state, &allocator);
  LinuxWireGuardTunnelBackend tunnel(helper);
  std::string handle;
  std::string error;

  ASSERT_TRUE(tunnel.Connect(Profile(), &handle, &error)) << error;
  EXPECT_FALSE(handle.empty());
  LinuxWireGuardRouteGateway gateway(helper);
  LinuxWireGuardLeakProtection protection(helper);
  GatewayConfig config;
  ASSERT_TRUE(gateway.Start("route-1", Profile(), handle, &config, &error))
      << error;
  ASSERT_TRUE(protection.BindRoute("route-1", handle, config.proxy_rules,
                                   &error))
      << error;
  ASSERT_TRUE(protection.AllowRoute("route-1", &error)) << error;
  EXPECT_FALSE(helper->VerifyHandshake("route-1", handle, base::Seconds(1),
                                       &error));
  EXPECT_THAT(error, testing::HasSubstr("handshake"));
  EXPECT_TRUE(protection.BlockRoute("route-1", &error)) << error;
  EXPECT_TRUE(gateway.Stop("route-1", &error)) << error;
  EXPECT_EQ(state->routes.size(), 1u);
  EXPECT_TRUE(tunnel.Disconnect(handle, &error));
  EXPECT_TRUE(state->routes.empty());
}

TEST(LinuxRouteAdaptersTest,
     ManagerKeepsUnverifiedTunnelUnreadyAndRetriesFailedCleanup) {
  base::test::ScopedFeatureList feature_list(features::kPerTabVpnRoutingDev);
  auto state = std::make_shared<FakeHelperState>();
  LinuxRouteIdAllocator allocator([] { return MakeId(1); });
  auto helper = std::make_shared<FakeHelper>(state, &allocator);
  LinuxWireGuardTunnelBackend tunnel(helper);
  LinuxWireGuardRouteGateway gateway(helper);
  LinuxWireGuardLeakProtection protection(helper);
  RouteManager manager(tunnel, gateway, protection);
  state->fail_disconnect = true;
  std::string error;

  EXPECT_FALSE(manager.StartRoute(Profile(), &error));
  EXPECT_THAT(error, testing::HasSubstr("cannot verify"));
  EXPECT_THAT(error, testing::HasSubstr("cleanup failed"));
  EXPECT_EQ(manager.GetState("route-1"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("route-1"));
  EXPECT_TRUE(state->routes.size() == 1u);
  EXPECT_TRUE(std::ranges::any_of(state->calls, [](const auto& call) {
    return call.first == "verify_handshake";
  }));
  const auto gateway_start = std::ranges::find_if(
      state->calls, [](const auto& call) { return call.first == "gateway_start"; });
  const auto allow = std::ranges::find_if(
      state->calls, [](const auto& call) { return call.first == "allow"; });
  const auto verify = std::ranges::find_if(
      state->calls,
      [](const auto& call) { return call.first == "verify_handshake"; });
  ASSERT_NE(gateway_start, state->calls.end());
  ASSERT_NE(allow, state->calls.end());
  ASSERT_NE(verify, state->calls.end());
  EXPECT_LT(gateway_start, verify);
  EXPECT_LT(allow, verify);

  state->fail_disconnect = false;
  EXPECT_TRUE(manager.StopRoute("route-1", &error)) << error;
  EXPECT_TRUE(state->routes.empty());
}

TEST(LinuxRouteOwnershipTest,
     ConcurrentBrowserContextsWithSameLogicalIdAreIsolated) {
  auto state = std::make_shared<FakeHelperState>();
  std::vector<std::string> generated = {MakeId(1), MakeId(2)};
  std::atomic<size_t> next_id = 0;
  LinuxRouteIdAllocator allocator(
      [&] { return generated[next_id.fetch_add(1) % generated.size()]; });
  FakeHelper context_a(state, &allocator);
  FakeHelper context_b(state, &allocator);
  std::string handle_a;
  std::string handle_b;
  std::string error_a;
  std::string error_b;
  bool result_a = false;
  bool result_b = false;

  std::thread thread_a([&] {
    result_a =
        context_a.Connect("same-logical-id", kProfile, &handle_a, &error_a);
  });
  std::thread thread_b([&] {
    result_b =
        context_b.Connect("same-logical-id", kProfile, &handle_b, &error_b);
  });
  thread_a.join();
  thread_b.join();

  ASSERT_TRUE(result_a) << error_a;
  ASSERT_TRUE(result_b) << error_b;
  ASSERT_EQ(state->routes.size(), 2u);
  EXPECT_THAT(state->routes,
              testing::UnorderedElementsAre(MakeId(1), MakeId(2)));

  ASSERT_TRUE(context_a.Block("same-logical-id", &error_a));
  EXPECT_EQ(state->blocked.size(), 1u);
  const std::string blocked_id = *state->blocked.begin();
  ASSERT_TRUE(context_a.Disconnect("same-logical-id", &error_a));
  EXPECT_EQ(state->routes.size(), 1u);
  EXPECT_FALSE(state->routes.contains(blocked_id));
  FakeHelper context_c(state, &allocator);
  std::string handle_c;
  ASSERT_TRUE(
      context_c.Connect("new-logical-id", kProfile, &handle_c, &error_a))
      << error_a;
  EXPECT_TRUE(state->routes.contains(blocked_id));
  EXPECT_EQ(state->routes.size(), 2u);
  ASSERT_TRUE(context_b.Block("same-logical-id", &error_b));
  EXPECT_EQ(state->blocked.size(), 1u);
  ASSERT_TRUE(context_b.Disconnect("same-logical-id", &error_b));
  ASSERT_TRUE(context_c.Disconnect("new-logical-id", &error_a));
  EXPECT_TRUE(state->routes.empty());
}

TEST(LinuxRouteOwnershipTest,
     StaleHelperRouteCollisionIsNeverBlockedOrDisconnected) {
  auto state = std::make_shared<FakeHelperState>();
  const std::string stale_id = MakeId(8);
  state->routes.insert(stale_id);
  LinuxRouteIdAllocator after_restart([stale_id] { return stale_id; });
  FakeHelper restarted_browser(state, &after_restart);
  std::string handle;
  std::string error;

  EXPECT_FALSE(restarted_browser.Connect("route", kProfile, &handle, &error));
  EXPECT_THAT(handle, testing::HasSubstr("unverified:"));
  const size_t calls_after_connect = state->calls.size();
  EXPECT_FALSE(restarted_browser.Block("route", &error));
  EXPECT_FALSE(restarted_browser.Disconnect("route", &error));
  EXPECT_FALSE(handle.empty());
  EXPECT_EQ(state->calls.size(), calls_after_connect);
  EXPECT_TRUE(state->routes.contains(stale_id));
  EXPECT_TRUE(state->blocked.empty());
}

TEST(LinuxRouteOwnershipTest,
     AmbiguousConnectFailureQuarantinesIdWithoutCleanupRequests) {
  auto state = std::make_shared<FakeHelperState>();
  state->fail_connect_after_create = true;
  LinuxRouteIdAllocator allocator([] { return MakeId(9); });
  FakeHelper browser(state, &allocator);
  std::string handle;
  std::string error;

  EXPECT_FALSE(browser.Connect("logical", kProfile, &handle, &error));
  EXPECT_THAT(handle, testing::HasSubstr("unverified:"));
  ASSERT_EQ(state->routes.size(), 1u);
  const size_t calls_after_connect = state->calls.size();
  EXPECT_FALSE(browser.Block("logical", &error));
  EXPECT_FALSE(browser.Disconnect("logical", &error));
  EXPECT_EQ(state->calls.size(), calls_after_connect);
  EXPECT_TRUE(state->routes.contains(MakeId(9)));
}

TEST(LinuxRouteOwnershipTest,
     ManagerRetainsUnverifiedRouteInsteadOfCleaningUnknownHelperOwner) {
  base::test::ScopedFeatureList feature_list(features::kPerTabVpnRoutingDev);
  auto state = std::make_shared<FakeHelperState>();
  state->fail_connect_after_create = true;
  LinuxRouteIdAllocator allocator([] { return MakeId(10); });
  auto helper = std::make_shared<FakeHelper>(state, &allocator);
  LinuxWireGuardTunnelBackend tunnel(helper);
  LinuxWireGuardRouteGateway gateway(helper);
  LinuxWireGuardLeakProtection protection(helper);
  RouteManager manager(tunnel, gateway, protection);
  std::string error;

  EXPECT_FALSE(manager.StartRoute(Profile("logical"), &error));
  EXPECT_THAT(error, testing::HasSubstr("unverified ownership"));
  EXPECT_EQ(manager.GetState("logical"), RouteState::kFailed);
  const size_t calls_after_start = state->calls.size();
  EXPECT_FALSE(manager.StopRoute("logical", &error));
  EXPECT_EQ(state->calls.size(), calls_after_start);
  EXPECT_TRUE(state->routes.contains(MakeId(10)));
  EXPECT_TRUE(state->deny_by_default.contains(MakeId(10)));
  EXPECT_FALSE(state->allowed.contains(MakeId(10)));
  EXPECT_TRUE(state->blocked.empty());
}

TEST(LinuxRouteOwnershipTest,
     ExistingGlobalTwoRouteLimitFailsWithoutTouchingOtherOwners) {
  auto state = std::make_shared<FakeHelperState>();
  std::vector<std::string> generated = {MakeId(1), MakeId(2), MakeId(3)};
  size_t index = 0;
  LinuxRouteIdAllocator allocator(
      [&] { return generated[std::min(index++, generated.size() - 1)]; });
  FakeHelper context_a(state, &allocator);
  FakeHelper context_b(state, &allocator);
  FakeHelper context_c(state, &allocator);
  std::string handle;
  std::string error;

  ASSERT_TRUE(context_a.Connect("a", kProfile, &handle, &error)) << error;
  ASSERT_TRUE(context_b.Connect("b", kProfile, &handle, &error)) << error;
  const auto routes_before = state->routes;
  EXPECT_FALSE(context_c.Connect("c", kProfile, &handle, &error));
  const size_t calls_after_rejected_connect = state->calls.size();
  EXPECT_FALSE(context_c.Block("c", &error));
  EXPECT_FALSE(context_c.Disconnect("c", &error));
  EXPECT_EQ(state->calls.size(), calls_after_rejected_connect);
  EXPECT_EQ(state->routes, routes_before);
}

TEST(LinuxRouteAdaptersTest, GatewayStopFailureIsObservableAndRetryable) {
  auto state = std::make_shared<FakeHelperState>();
  LinuxRouteIdAllocator allocator([] { return MakeId(1); });
  auto helper = std::make_shared<FakeHelper>(state, &allocator);
  std::string handle;
  std::string error;
  ASSERT_TRUE(helper->Connect("route-1", kProfile, &handle, &error)) << error;
  LinuxWireGuardRouteGateway gateway(helper);
  GatewayConfig config;

  ASSERT_TRUE(gateway.Start("route-1", Profile(), handle, &config, &error));
  EXPECT_TRUE(config.remote_dns);
  EXPECT_EQ(config.proxy_rules, "socks5://10.192.0.2:1080");
  state->fail_gateway_stop = true;
  EXPECT_FALSE(gateway.Stop("route-1", &error));
  EXPECT_EQ(error, "gateway stop failed");
  state->fail_gateway_stop = false;
  EXPECT_TRUE(gateway.Stop("route-1", &error));
}

TEST(LinuxRouteAdaptersTest, LeakProtectionPropagatesOwnedHelperFailures) {
  auto state = std::make_shared<FakeHelperState>();
  LinuxRouteIdAllocator allocator([] { return MakeId(1); });
  auto helper = std::make_shared<FakeHelper>(state, &allocator);
  LinuxWireGuardLeakProtection protection(helper);
  std::string handle;
  std::string error;
  ASSERT_TRUE(helper->Connect("route-1", kProfile, &handle, &error));
  state->fail_block = true;

  EXPECT_FALSE(protection.BlockRoute("route-1", &error));
  EXPECT_EQ(error, "block failed");
  state->fail_block = false;
  EXPECT_TRUE(helper->Disconnect("route-1", &error));
}

}  // namespace
}  // namespace content::vpn_route
