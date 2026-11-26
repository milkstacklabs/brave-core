// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/route_manager.h"

#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "base/test/scoped_feature_list.h"
#include "content/public/common/content_features.h"
#include "net/proxy_resolution/proxy_config.h"
#include "testing/gmock/include/gmock/gmock.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace content::vpn_route {
namespace {

class FakeTunnelBackend final : public TunnelBackend {
 public:
  bool Connect(const RouteProfile& profile,
               std::string* tunnel_handle,
               std::string* error) override {
    calls.push_back("connect:" + profile.route_id);
    if (fail_connect) {
      *error = "simulated tunnel failure";
      return false;
    }
    *tunnel_handle = "tunnel-" + profile.route_id;
    return true;
  }
  bool Disconnect(std::string_view handle, std::string* error) override {
    calls.push_back("disconnect:" + std::string(handle));
    if (on_disconnect) {
      on_disconnect();
    }
    if (fail_disconnect) {
      *error = "simulated tunnel cleanup failure";
      return false;
    }
    return true;
  }

  bool fail_connect = false;
  bool fail_disconnect = false;
  std::function<void()> on_disconnect;
  std::vector<std::string> calls;
};

class FakeGateway final : public RouteGateway {
 public:
  bool Start(std::string_view route_id,
             const RouteProfile& profile,
             std::string_view tunnel_handle,
             GatewayConfig* config,
             std::string* error) override {
    calls.push_back("start:" + std::string(route_id));
    if (fail_start) {
      *error = "simulated gateway failure";
      return false;
    }
    config->proxy_rules =
        route_id == "north" ? "127.0.0.1:10001" : "127.0.0.1:10002";
    config->remote_dns = remote_dns;
    return true;
  }
  bool Stop(std::string_view route_id, std::string* error) override {
    calls.push_back("stop:" + std::string(route_id));
    if (on_stop) {
      on_stop();
    }
    if (fail_stop) {
      *error = "simulated gateway stop failure";
      return false;
    }
    return true;
  }
  bool VerifyReadiness(std::string_view route_id,
                      const RouteProfile&,
                      std::string_view,
                      const GatewayConfig&,
                      std::string* error) override {
    calls.push_back("verify:" + std::string(route_id));
    if (fail_verify) {
      *error = "simulated route verification failure";
      return false;
    }
    return true;
  }

  bool fail_start = false;
  bool fail_stop = false;
  bool fail_verify = false;
  bool remote_dns = true;
  std::function<void()> on_stop;
  std::vector<std::string> calls;
};

class FakeLeakProtection final : public LeakProtection {
 public:
  bool BlockRoute(std::string_view route_id, std::string* error) override {
    calls.push_back("block:" + std::string(route_id));
    if (fail_block) {
      *error = "simulated block failure";
      return false;
    }
    return true;
  }
  bool BindRoute(std::string_view route_id,
                 std::string_view tunnel_handle,
                 std::string_view proxy_rules,
                 std::string* error) override {
    calls.push_back("bind:" + std::string(route_id));
    if (fail_bind) {
      *error = "simulated bind failure";
      return false;
    }
    return true;
  }
  bool AllowRoute(std::string_view route_id, std::string* error) override {
    calls.push_back("allow:" + std::string(route_id));
    if (fail_allow) {
      *error = "simulated enforcement failure";
      return false;
    }
    return true;
  }

  bool fail_allow = false;
  bool fail_block = false;
  bool fail_bind = false;
  std::vector<std::string> calls;
};

class RouteManagerTest : public testing::Test {
 public:
  RouteManagerTest() {
    feature_list_.InitAndEnableFeature(features::kPerTabVpnRoutingDev);
  }

 protected:
  base::test::ScopedFeatureList feature_list_;
  FakeTunnelBackend tunnel_;
  FakeGateway gateway_;
  FakeLeakProtection leak_protection_;
};

RouteProfile Profile(std::string id, std::string country) {
  return RouteProfile{.route_id = std::move(id),
                      .country_code = std::move(country),
                      .provider_config = "opaque-test-profile"};
}

TEST_F(RouteManagerTest,
       StartsTwoDistinctCountriesAndPublishesOnlyReadyGateways) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  std::string error;
  EXPECT_TRUE(manager.StartRoute(Profile("north", "SE"), &error)) << error;
  EXPECT_TRUE(manager.StartRoute(Profile("south", "CH"), &error)) << error;
  ASSERT_EQ(manager.GetState("north"), RouteState::kReady);
  ASSERT_EQ(manager.GetState("south"), RouteState::kReady);
  ASSERT_TRUE(manager.GetGateway("north"));
  EXPECT_TRUE(manager.GetGateway("north")->remote_dns);
  EXPECT_NE(manager.GetGateway("north")->proxy_rules,
            manager.GetGateway("south")->proxy_rules);
  EXPECT_EQ(leak_protection_.calls[0], "block:north");
  EXPECT_EQ(leak_protection_.calls[2], "allow:north");
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
  EXPECT_TRUE(manager.StopRoute("south", &error)) << error;
}

TEST_F(RouteManagerTest, RejectsRepeatedStartForActiveProfile) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  std::string error;
  const RouteProfile profile = Profile("north", "SE");
  ASSERT_TRUE(manager.StartRoute(profile, &error)) << error;
  const auto tunnel_calls = tunnel_.calls.size();
  const auto gateway_calls = gateway_.calls.size();
  const auto leak_calls = leak_protection_.calls.size();

  EXPECT_FALSE(manager.StartRoute(profile, &error));
  EXPECT_EQ(tunnel_.calls.size(), tunnel_calls);
  EXPECT_EQ(gateway_.calls.size(), gateway_calls);
  EXPECT_EQ(leak_protection_.calls.size(), leak_calls);
  EXPECT_EQ(manager.GetState("north"), RouteState::kReady);
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, InitialBlockFailureDoesNotStartTunnelOrGateway) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  leak_protection_.fail_block = true;
  std::string error;
  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_TRUE(tunnel_.calls.empty());
  EXPECT_TRUE(gateway_.calls.empty());
  leak_protection_.fail_block = false;
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, RefusesThirdRouteAndDuplicateCountry) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  std::string error;
  ASSERT_TRUE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_FALSE(manager.StartRoute(Profile("same-country", "SE"), &error));
  ASSERT_TRUE(manager.StartRoute(Profile("south", "CH"), &error));
  EXPECT_FALSE(manager.StartRoute(Profile("third", "US"), &error));
  ASSERT_TRUE(manager.StopRoute("north", &error)) << error;
  EXPECT_TRUE(manager.StartRoute(Profile("third", "US"), &error)) << error;
  EXPECT_TRUE(manager.StopRoute("south", &error)) << error;
  EXPECT_TRUE(manager.StopRoute("third", &error)) << error;
}

TEST_F(RouteManagerTest, TunnelFailureRemainsBlockedAndCanRecover) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  tunnel_.fail_connect = true;
  std::string error;
  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  EXPECT_EQ(leak_protection_.calls.front(), "block:north");

  tunnel_.fail_connect = false;
  EXPECT_TRUE(manager.StartRoute(Profile("north", "SE"), &error)) << error;
  EXPECT_EQ(manager.GetState("north"), RouteState::kReady);
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, GatewayStartupFailureRollsBackTunnel) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  gateway_.fail_start = true;
  std::string error;
  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  EXPECT_EQ(tunnel_.calls.back(), "disconnect:tunnel-north");
  EXPECT_EQ(gateway_.calls.back(), "stop:north");
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest,
       ReadinessVerificationRunsAfterEnforcementAndFailsClosed) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  gateway_.fail_verify = true;
  std::string error;

  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_THAT(error, testing::HasSubstr("verification"));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  ASSERT_EQ(leak_protection_.calls.size(), 4u);
  EXPECT_EQ(leak_protection_.calls[0], "block:north");
  EXPECT_EQ(leak_protection_.calls[1], "bind:north");
  EXPECT_EQ(leak_protection_.calls[2], "allow:north");
  EXPECT_EQ(leak_protection_.calls[3], "block:north");
  EXPECT_EQ(gateway_.calls[1], "verify:north");
  EXPECT_EQ(gateway_.calls[2], "stop:north");
}

TEST_F(RouteManagerTest, BindFailureNeverAllowsOrPublishesGateway) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  leak_protection_.fail_bind = true;
  std::string error;
  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  EXPECT_EQ(leak_protection_.calls.back(), "block:north");
  EXPECT_EQ(std::count(leak_protection_.calls.begin(),
                       leak_protection_.calls.end(), "allow:north"),
            0);
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, RejectsGatewayWithoutRemoteDnsAndDoesNotAllowRoute) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  gateway_.remote_dns = false;
  std::string error;
  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  EXPECT_EQ(leak_protection_.calls.back(), "block:north");
  EXPECT_EQ(tunnel_.calls.back(), "disconnect:tunnel-north");
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, EnforcementFailureNeverPublishesGateway) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  leak_protection_.fail_allow = true;
  std::string error;
  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  EXPECT_EQ(leak_protection_.calls.back(), "block:north");
  leak_protection_.fail_allow = false;
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, StopDoesNotTearDownWhenBlockingFails) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  std::string error;
  ASSERT_TRUE(manager.StartRoute(Profile("north", "SE"), &error)) << error;
  leak_protection_.fail_block = true;
  EXPECT_FALSE(manager.StopRoute("north", &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  EXPECT_FALSE(RouteManager::GetReadyGatewayForNetworkContext(0, "north"));
  ASSERT_EQ(gateway_.calls.size(), 2u);
  EXPECT_EQ(gateway_.calls[0], "start:north");
  EXPECT_EQ(gateway_.calls[1], "verify:north");
  EXPECT_TRUE(tunnel_.calls.back() == "connect:north");
  leak_protection_.fail_block = false;
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, StopRemovesReadinessBeforeBackendTeardown) {
  int scope = 0;
  const auto scope_key = reinterpret_cast<std::uintptr_t>(&scope);
  RouteManager manager(tunnel_, gateway_, leak_protection_, scope_key);
  std::string error;
  ASSERT_TRUE(manager.StartRoute(Profile("north", "SE"), &error)) << error;
  const auto not_ready = [scope_key]() {
    return !RouteManager::GetReadyGatewayForNetworkContext(scope_key, "north");
  };
  bool gateway_saw_not_ready = false;
  bool tunnel_saw_not_ready = false;
  gateway_.on_stop = [&]() { gateway_saw_not_ready = not_ready(); };
  tunnel_.on_disconnect = [&]() { tunnel_saw_not_ready = not_ready(); };

  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
  EXPECT_TRUE(gateway_saw_not_ready);
  EXPECT_TRUE(tunnel_saw_not_ready);
}

TEST_F(RouteManagerTest, FailedTunnelDisconnectKeepsRouteForRetry) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  std::string error;
  ASSERT_TRUE(manager.StartRoute(Profile("north", "SE"), &error)) << error;

  tunnel_.fail_disconnect = true;
  EXPECT_FALSE(manager.StopRoute("north", &error));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));

  tunnel_.fail_disconnect = false;
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
}

TEST_F(RouteManagerTest, GatewayStopFailureKeepsRouteBlockedAndRetryable) {
  RouteManager manager(tunnel_, gateway_, leak_protection_);
  std::string error;
  ASSERT_TRUE(manager.StartRoute(Profile("north", "SE"), &error)) << error;
  gateway_.fail_stop = true;

  EXPECT_FALSE(manager.StopRoute("north", &error));
  EXPECT_THAT(error, testing::HasSubstr("gateway stop failure"));
  EXPECT_EQ(manager.GetState("north"), RouteState::kFailed);
  EXPECT_FALSE(manager.GetGateway("north"));
  EXPECT_EQ(std::ranges::find(tunnel_.calls, "disconnect:tunnel-north"),
            tunnel_.calls.end());

  gateway_.fail_stop = false;
  EXPECT_TRUE(manager.StopRoute("north", &error)) << error;
  EXPECT_NE(std::ranges::find(tunnel_.calls, "disconnect:tunnel-north"),
            tunnel_.calls.end());
}

TEST(PerTabVpnRoutingDevFeatureTest, DisabledByDefault) {
  base::test::ScopedFeatureList feature_list;
  feature_list.InitAndDisableFeature(features::kPerTabVpnRoutingDev);
  FakeTunnelBackend tunnel;
  FakeGateway gateway;
  FakeLeakProtection leak_protection;
  RouteManager manager(tunnel, gateway, leak_protection);
  std::string error;
  EXPECT_FALSE(manager.StartRoute(Profile("north", "SE"), &error));
  EXPECT_EQ(tunnel.calls.size(), 0u);
}

TEST(RouteGatewayConfigTest, ParsesLocalSocks5GatewayAsSingleNonDirectProxy) {
  net::ProxyConfig proxy_config;
  proxy_config.proxy_rules().ParseFromString("socks5://127.0.0.1:32123");

  ASSERT_EQ(proxy_config.proxy_rules().type,
            net::ProxyConfig::ProxyRules::Type::PROXY_LIST);
  ASSERT_EQ(proxy_config.proxy_rules().single_proxies.size(), 1u);
  EXPECT_FALSE(proxy_config.proxy_rules().single_proxies.First().is_direct());
  EXPECT_EQ(proxy_config.proxy_rules().single_proxies.First().First().scheme(),
            net::ProxyServer::SCHEME_SOCKS5);
}

TEST_F(RouteManagerTest,
       NetworkContextLookupExposesOnlyReadyGatewayInMatchingScope) {
  int browser_context_scope = 0;
  int other_browser_context_scope = 0;
  const auto scope_key =
      reinterpret_cast<std::uintptr_t>(&browser_context_scope);
  const auto other_scope_key =
      reinterpret_cast<std::uintptr_t>(&other_browser_context_scope);
  RouteManager manager(tunnel_, gateway_, leak_protection_, scope_key);
  std::string error;
  EXPECT_FALSE(
      RouteManager::GetReadyGatewayForNetworkContext(scope_key, "north"));
  ASSERT_TRUE(manager.StartRoute(Profile("north", "SE"), &error)) << error;
  auto ready =
      RouteManager::GetReadyGatewayForNetworkContext(scope_key, "north");
  ASSERT_TRUE(ready);
  EXPECT_TRUE(ready->remote_dns);
  EXPECT_FALSE(
      RouteManager::GetReadyGatewayForNetworkContext(other_scope_key, "north"));
  ASSERT_TRUE(manager.StopRoute("north", &error)) << error;
  EXPECT_FALSE(
      RouteManager::GetReadyGatewayForNetworkContext(scope_key, "north"));
}

}  // namespace
}  // namespace content::vpn_route
