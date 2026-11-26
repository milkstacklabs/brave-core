// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/browser_context_route_owner.h"

#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/run_loop.h"
#include "base/strings/string_number_conversions.h"
#include "base/test/bind.h"
#include "base/test/scoped_feature_list.h"
#include "base/test/task_environment.h"
#include "brave/content/browser/vpn_route/vpn_route_network_context.h"
#include "build/build_config.h"
#include "content/public/browser/storage_partition_config.h"
#include "content/public/common/content_features.h"
#include "content/public/test/browser_task_environment.h"
#include "content/public/test/test_browser_context.h"
#include "crypto/hash.h"
#include "net/base/proxy_server.h"
#include "services/network/public/mojom/network_context.mojom.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace content::vpn_route {
namespace {

struct BackendState {
  std::vector<std::string> calls;
};

class FakeTunnelBackend final : public TunnelBackend {
 public:
  explicit FakeTunnelBackend(std::shared_ptr<BackendState> state)
      : state_(std::move(state)) {}

  bool Connect(const RouteProfile& profile,
               std::string* tunnel_handle,
               std::string* error) override {
    state_->calls.push_back("connect:" + profile.route_id);
    *tunnel_handle = "tunnel-" + profile.route_id;
    return true;
  }

  bool Disconnect(std::string_view handle, std::string* error) override {
    state_->calls.push_back("disconnect:" + std::string(handle));
    return true;
  }

 private:
  std::shared_ptr<BackendState> state_;
};

class FakeGateway final : public RouteGateway {
 public:
  explicit FakeGateway(std::shared_ptr<BackendState> state)
      : state_(std::move(state)) {}

  bool Start(std::string_view route_id,
             const RouteProfile& profile,
             std::string_view tunnel_handle,
             GatewayConfig* config,
             std::string* error) override {
    state_->calls.push_back("gateway-start:" + std::string(route_id));
    config->proxy_rules = "socks5://127.0.0.1:10001";
    config->remote_dns = true;
    return true;
  }

  bool Stop(std::string_view route_id, std::string* error) override {
    state_->calls.push_back("gateway-stop:" + std::string(route_id));
    return true;
  }

  bool VerifyReadiness(std::string_view route_id,
                       const RouteProfile&,
                       std::string_view,
                       const GatewayConfig&,
                       std::string*) override {
    state_->calls.push_back("gateway-verify:" + std::string(route_id));
    return true;
  }

 private:
  std::shared_ptr<BackendState> state_;
};

class FakeLeakProtection final : public LeakProtection {
 public:
  explicit FakeLeakProtection(std::shared_ptr<BackendState> state)
      : state_(std::move(state)) {}

  bool BlockRoute(std::string_view route_id, std::string* error) override {
    state_->calls.push_back("block:" + std::string(route_id));
    return true;
  }

  bool BindRoute(std::string_view route_id,
                 std::string_view tunnel_handle,
                 std::string_view proxy_rules,
                 std::string* error) override {
    state_->calls.push_back("bind:" + std::string(route_id));
    return true;
  }

  bool AllowRoute(std::string_view route_id, std::string* error) override {
    state_->calls.push_back("allow:" + std::string(route_id));
    return true;
  }

 private:
  std::shared_ptr<BackendState> state_;
};

class FakeBackendFactory final : public RouteBackendFactory {
 public:
  explicit FakeBackendFactory(std::shared_ptr<BackendState> state)
      : state_(std::move(state)) {}

  std::unique_ptr<RouteBackendBundle> Create(std::string* error) override {
    ++create_count;
    auto bundle = std::make_unique<RouteBackendBundle>();
    bundle->tunnel = std::make_unique<FakeTunnelBackend>(state_);
    bundle->gateway = std::make_unique<FakeGateway>(state_);
    bundle->leak_protection = std::make_unique<FakeLeakProtection>(state_);
    return bundle;
  }

  int create_count = 0;

 private:
  std::shared_ptr<BackendState> state_;
};

class FailingBackendFactory final : public RouteBackendFactory {
 public:
  std::unique_ptr<RouteBackendBundle> Create(std::string* error) override {
    *error = "test backend construction failure";
    return nullptr;
  }
};

TEST(RouteBackendFactoryTest, ProductionFactoryIsPlatformScopedAndFailClosed) {
  std::shared_ptr<RouteBackendFactory> factory =
      CreateProductionRouteBackendFactory();
  std::string error;
  std::unique_ptr<RouteBackendBundle> bundle = factory->Create(&error);

#if BUILDFLAG(IS_LINUX)
  ASSERT_TRUE(bundle) << error;
  EXPECT_TRUE(error.empty());
  EXPECT_TRUE(bundle->tunnel);
  EXPECT_TRUE(bundle->gateway);
  EXPECT_TRUE(bundle->leak_protection);
#else
  EXPECT_FALSE(bundle);
  EXPECT_NE(error.find("unavailable"), std::string::npos);
#endif
}

class BrowserContextRouteOwnerTest : public testing::Test {
 protected:
  BrowserContextRouteOwnerTest() {
    feature_list_.InitAndEnableFeature(features::kPerTabVpnRoutingDev);
  }

  void Start(BrowserContextRouteOwner& owner,
             RouteProfile profile,
             bool* success,
             std::string* error) {
    base::RunLoop run_loop;
    owner.StartRoute(
        std::move(profile),
        base::BindLambdaForTesting([&](bool result, std::string message) {
          *success = result;
          *error = std::move(message);
          run_loop.Quit();
        }));
    run_loop.Run();
  }

  void Stop(BrowserContextRouteOwner& owner,
            std::string route_id,
            bool* success,
            std::string* error) {
    base::RunLoop run_loop;
    owner.StopRoute(
        std::move(route_id),
        base::BindLambdaForTesting([&](bool result, std::string message) {
          *success = result;
          *error = std::move(message);
          run_loop.Quit();
        }));
    run_loop.Run();
  }

  RouteState GetState(BrowserContextRouteOwner& owner, std::string route_id) {
    base::RunLoop run_loop;
    RouteState state = RouteState::kFailed;
    owner.GetRouteState(
        std::move(route_id),
        base::BindLambdaForTesting([&](RouteState result) {
          state = result;
          run_loop.Quit();
        }));
    run_loop.Run();
    return state;
  }

  base::test::TaskEnvironment task_environment_;
  base::test::ScopedFeatureList feature_list_;
};

TEST_F(BrowserContextRouteOwnerTest,
       ProductionBackendFailureDoesNotPublishGateway) {
  const std::uintptr_t scope = 0x1234;
  BrowserContextRouteOwner owner(scope);
  bool success = true;
  std::string error;

  Start(owner, {"north", "SE", "opaque"}, &success, &error);

  EXPECT_FALSE(success);
#if BUILDFLAG(IS_LINUX)
  EXPECT_FALSE(error.empty());
#else
  EXPECT_NE(error.find("unavailable"), std::string::npos);
#endif
  EXPECT_FALSE(RouteManager::GetReadyGatewayForNetworkContext(scope, "north"));
}

TEST_F(BrowserContextRouteOwnerTest,
       FactoryFailureFailsWithoutPublishingGateway) {
  const std::uintptr_t scope = 0x1235;
  auto factory = std::make_shared<FailingBackendFactory>();
  BrowserContextRouteOwner owner(scope, factory);
  bool success = true;
  std::string error;

  Start(owner, {"north", "SE", "opaque"}, &success, &error);

  EXPECT_FALSE(success);
  EXPECT_EQ(error, "test backend construction failure");
  EXPECT_FALSE(RouteManager::GetReadyGatewayForNetworkContext(scope, "north"));
}

TEST_F(BrowserContextRouteOwnerTest,
       FakeBackendSupportsLifecycleAndRejectsRepeatedStart) {
  const std::uintptr_t scope = 0x1236;
  auto state = std::make_shared<BackendState>();
  auto factory = std::make_shared<FakeBackendFactory>(state);
  BrowserContextRouteOwner owner(scope, factory);
  bool success = false;
  std::string error;

  const RouteProfile profile{"north", "SE", "opaque"};
  Start(owner, profile, &success, &error);
  ASSERT_TRUE(success) << error;
  EXPECT_TRUE(RouteManager::GetReadyGatewayForNetworkContext(scope, "north"));

  Start(owner, profile, &success, &error);
  EXPECT_FALSE(success);
  EXPECT_NE(error.find("already exists"), std::string::npos);
  EXPECT_EQ(factory->create_count, 1);

  Stop(owner, "north", &success, &error);
  EXPECT_TRUE(success) << error;
  EXPECT_FALSE(RouteManager::GetReadyGatewayForNetworkContext(scope, "north"));
  EXPECT_EQ(state->calls.front(), "block:north");
  EXPECT_EQ(state->calls.back(), "disconnect:tunnel-north");
}

TEST_F(BrowserContextRouteOwnerTest, RouteStateQueryReflectsManagerReadiness) {
  const std::uintptr_t scope = 0x1239;
  auto state = std::make_shared<BackendState>();
  auto factory = std::make_shared<FakeBackendFactory>(state);
  BrowserContextRouteOwner owner(scope, factory);

  EXPECT_EQ(GetState(owner, "north"), RouteState::kBlocked);

  bool success = false;
  std::string error;
  Start(owner, {"north", "SE", "opaque"}, &success, &error);
  ASSERT_TRUE(success) << error;
  EXPECT_EQ(GetState(owner, "north"), RouteState::kReady);

  Stop(owner, "north", &success, &error);
  ASSERT_TRUE(success) << error;
  EXPECT_EQ(GetState(owner, "north"), RouteState::kBlocked);
}

TEST_F(BrowserContextRouteOwnerTest,
       ShutdownRevokesGatewayAndCleansUpOnRouteSequence) {
  const std::uintptr_t scope = 0x1237;
  auto state = std::make_shared<BackendState>();
  auto factory = std::make_shared<FakeBackendFactory>(state);
  BrowserContextRouteOwner owner(scope, factory);
  bool success = false;
  std::string error;
  Start(owner, {"north", "SE", "opaque"}, &success, &error);
  ASSERT_TRUE(success) << error;
  ASSERT_TRUE(RouteManager::GetReadyGatewayForNetworkContext(scope, "north"));

  base::RunLoop shutdown_loop;
  owner.Shutdown(
      base::BindLambdaForTesting([&](bool result, std::string message) {
        success = result;
        error = std::move(message);
        shutdown_loop.Quit();
      }));
  EXPECT_FALSE(RouteManager::GetReadyGatewayForNetworkContext(scope, "north"));
  shutdown_loop.Run();

  EXPECT_TRUE(success) << error;
  EXPECT_EQ(state->calls.back(), "disconnect:tunnel-north");
  Start(owner, {"south", "CH", "opaque"}, &success, &error);
  EXPECT_FALSE(success);
  EXPECT_NE(error.find("shutting down"), std::string::npos);
}

TEST_F(BrowserContextRouteOwnerTest,
       DestroyingOwnerDropsPendingCompletionSafely) {
  const std::uintptr_t scope = 0x1238;
  auto state = std::make_shared<BackendState>();
  auto factory = std::make_shared<FakeBackendFactory>(state);
  auto owner = std::make_unique<BrowserContextRouteOwner>(scope, factory);
  bool callback_called = false;

  owner->StartRoute(
      {"north", "SE", "opaque"},
      base::BindLambdaForTesting(
          [&](bool success, std::string error) { callback_called = true; }));
  owner.reset();
  task_environment_.RunUntilIdle();

  EXPECT_FALSE(callback_called);
  EXPECT_FALSE(RouteManager::GetReadyGatewayForNetworkContext(scope, "north"));
  EXPECT_EQ(state->calls.back(), "disconnect:tunnel-north");
}

TEST(BrowserContextVpnRoutePolicyTest,
     HostPolicyCannotSwitchAnAssignedTabAndPartitionsArePerTab) {
  content::BrowserTaskEnvironment task_environment;
  content::TestBrowserContext browser_context;

  EXPECT_FALSE(browser_context.GetVpnRouteAssignmentForTab(7));
  browser_context.AssignVpnRouteToTab(7, "tab-route");
  EXPECT_EQ(browser_context.GetVpnRouteAssignmentForTab(7), "tab-route");
  browser_context.SetVpnDestinationRoute("example.test", "host-route");

  EXPECT_EQ(browser_context.GetVpnRouteForNavigation(7, "example.test",
                                                     /*is_top_level=*/true),
            "tab-route");
  EXPECT_EQ(browser_context.GetVpnRouteForNavigation(7, "example.test",
                                                     /*is_top_level=*/false),
            "tab-route");
  EXPECT_EQ(browser_context.GetVpnRouteForNavigation(7, "other.test",
                                                     /*is_top_level=*/true),
            "tab-route");
  browser_context.AssignVpnRouteToTab(8, "tab-route");
  const std::string tab_7_partition =
      *browser_context.GetVpnRoutePartitionNameForNavigation(
          7, "other.test", /*is_top_level=*/true);
  const std::string tab_8_partition =
      *browser_context.GetVpnRoutePartitionNameForNavigation(
          8, "other.test", /*is_top_level=*/true);
  browser_context.AssignVpnRouteToTab(10, "south");
  const std::string other_profile_partition =
      *browser_context.GetVpnRoutePartitionNameForNavigation(
          10, "other.test", /*is_top_level=*/true);
  EXPECT_NE(tab_7_partition, tab_8_partition);
  EXPECT_NE(tab_7_partition, other_profile_partition);
  const StoragePartitionConfig config_7 = StoragePartitionConfig::Create(
      &browser_context, kVpnRoutePartitionDomain, tab_7_partition,
      /*in_memory=*/true);
  const StoragePartitionConfig config_8 = StoragePartitionConfig::Create(
      &browser_context, kVpnRoutePartitionDomain, tab_8_partition,
      /*in_memory=*/true);
  EXPECT_NE(config_7, config_8);
  EXPECT_TRUE(config_7.in_memory());
  EXPECT_TRUE(config_8.in_memory());
  const auto partition_hash = crypto::hash::Sha256(tab_7_partition);
  const base::FilePath tab_7_partition_path =
      base::FilePath(FILE_PATH_LITERAL("Storage"))
          .Append(FILE_PATH_LITERAL("ext"))
          .AppendASCII(kVpnRoutePartitionDomain)
          .AppendASCII(base::HexEncode(base::span(partition_hash).first<6>()));
  EXPECT_EQ(browser_context.GetVpnRouteForPartitionPath(tab_7_partition_path),
            "tab-route");

  EXPECT_EQ(browser_context.GetVpnRoutePartitionNameForNavigation(
                9, "example.test", /*is_top_level=*/true),
            "tab-9-route-host-route");
  browser_context.SetVpnDestinationRoute("example.test", "updated-host-route");
  EXPECT_EQ(browser_context.GetVpnRouteForNavigation(9, "unrelated.test",
                                                     /*is_top_level=*/true),
            "host-route");
  EXPECT_EQ(browser_context.GetVpnRoutePartitionNameForNavigation(
                9, "unrelated.test", /*is_top_level=*/false),
            "tab-9-route-host-route");

  const base::FilePath stale_vpn_partition =
      base::FilePath(FILE_PATH_LITERAL("Storage"))
          .Append(FILE_PATH_LITERAL("ext"))
          .AppendASCII(kVpnRoutePartitionDomain)
          .AppendASCII("stale-partition");
  EXPECT_TRUE(browser_context.IsVpnRoutePartitionPath(stale_vpn_partition));
  EXPECT_FALSE(
      browser_context.GetVpnRouteForPartitionPath(stale_vpn_partition));

  browser_context.ClearVpnRouteFromTab(7);
  EXPECT_FALSE(browser_context.GetVpnRouteAssignmentForTab(7));
  EXPECT_FALSE(browser_context.GetVpnRouteForNavigation(7, "other.test",
                                                        /*is_top_level=*/true));
  EXPECT_EQ(browser_context.GetVpnRouteForNavigation(7, "example.test",
                                                     /*is_top_level=*/true),
            "updated-host-route");
}

TEST(VpnRouteNetworkContextTest,
     MissingOrInvalidGatewayNeverConfiguresDirectFallback) {
  auto expect_unreachable_proxy = [](const std::optional<GatewayConfig>& cfg) {
    const net::ProxyConfig proxy_config = CreateVpnRouteProxyConfig(cfg);
    const auto& rules = proxy_config.proxy_rules();
    ASSERT_EQ(rules.type, net::ProxyConfig::ProxyRules::Type::PROXY_LIST);
    ASSERT_EQ(rules.single_proxies.size(), 1u);
    const net::ProxyChain& chain = rules.single_proxies.First();
    ASSERT_TRUE(chain.is_single_proxy());
    const net::ProxyServer& proxy = chain.First();
    EXPECT_EQ(proxy.scheme(), net::ProxyServer::SCHEME_SOCKS5);
    EXPECT_EQ(proxy.host_port_pair().host(), "127.0.0.1");
    EXPECT_EQ(proxy.host_port_pair().port(), 1);
    EXPECT_FALSE(chain.is_direct());
  };

  expect_unreachable_proxy(std::nullopt);
  expect_unreachable_proxy(GatewayConfig{
      .proxy_rules = "socks5://127.0.0.1:10001", .remote_dns = false});
  expect_unreachable_proxy(
      GatewayConfig{.proxy_rules = "direct://", .remote_dns = true});
}

TEST(VpnRouteNetworkContextTest, ReadyGatewayUsesSingleRemoteDnsSocksProxy) {
  const net::ProxyConfig proxy_config = CreateVpnRouteProxyConfig(GatewayConfig{
      .proxy_rules = "socks5://127.0.0.1:10001", .remote_dns = true});
  const auto& rules = proxy_config.proxy_rules();
  ASSERT_EQ(rules.type, net::ProxyConfig::ProxyRules::Type::PROXY_LIST);
  ASSERT_EQ(rules.single_proxies.size(), 1u);
  EXPECT_EQ(rules.single_proxies.First().First().scheme(),
            net::ProxyServer::SCHEME_SOCKS5);
  EXPECT_EQ(rules.single_proxies.First().First().host_port_pair().port(),
            10001);
}

TEST(VpnRouteNetworkContextTest,
     NetworkContextOverrideAlwaysInstallsExplicitProxyConfig) {
  auto params = network::mojom::NetworkContextParams::New();
  ConfigureVpnRouteNetworkContext(std::nullopt, params.get());

  ASSERT_TRUE(params->initial_proxy_config);
  const auto& rules = params->initial_proxy_config->value().proxy_rules();
  ASSERT_EQ(rules.type, net::ProxyConfig::ProxyRules::Type::PROXY_LIST);
  ASSERT_EQ(rules.single_proxies.size(), 1u);
  EXPECT_EQ(rules.single_proxies.First().First().scheme(),
            net::ProxyServer::SCHEME_SOCKS5);
  EXPECT_EQ(rules.single_proxies.First().First().host_port_pair().port(), 1);
}

TEST(VpnRouteNetworkContextTest, SeparateRoutesKeepIndependentProxyEndpoints) {
  const net::ProxyConfig north = CreateVpnRouteProxyConfig(GatewayConfig{
      .proxy_rules = "socks5://127.0.0.1:10001", .remote_dns = true});
  const net::ProxyConfig south = CreateVpnRouteProxyConfig(GatewayConfig{
      .proxy_rules = "socks5://127.0.0.1:10002", .remote_dns = true});
  EXPECT_EQ(north.proxy_rules()
                .single_proxies.First()
                .First()
                .host_port_pair()
                .port(),
            10001);
  EXPECT_EQ(south.proxy_rules()
                .single_proxies.First()
                .First()
                .host_port_pair()
                .port(),
            10002);
}

}  // namespace
}  // namespace content::vpn_route
