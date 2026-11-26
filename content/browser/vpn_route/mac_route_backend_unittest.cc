// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/content/browser/vpn_route/mac_route_backend.h"

#include <memory>
#include <string>
#include <string_view>

#include "testing/gtest/include/gtest/gtest.h"

namespace content::vpn_route {
namespace {

class FakeMacRoutePlatform final : public MacRoutePlatform {
 public:
  bool BlockRoute(std::string_view route_id, std::string* error) override {
    last_route_id = route_id;
    ++block_count;
    if (!result && error) {
      *error = failure;
    }
    return result;
  }

  bool Connect(const RouteProfile& profile,
               std::string* tunnel_handle,
               std::string* error) override {
    last_profile_route_id = profile.route_id;
    *tunnel_handle = "fake-tunnel";
    if (!result && error) {
      *error = failure;
    }
    return result;
  }

  bool StartGateway(std::string_view route_id,
                    const RouteProfile& profile,
                    std::string_view tunnel_handle,
                    GatewayConfig* config,
                    std::string* error) override {
    last_route_id = route_id;
    last_tunnel_handle = tunnel_handle;
    config->proxy_rules = "socks5://127.0.0.1:1080";
    config->remote_dns = true;
    if (!result && error) {
      *error = failure;
    }
    return result;
  }

  bool BindRoute(std::string_view route_id,
                 std::string_view tunnel_handle,
                 std::string_view proxy_rules,
                 std::string* error) override {
    last_route_id = route_id;
    last_tunnel_handle = tunnel_handle;
    last_proxy_rules = proxy_rules;
    if (!result && error) {
      *error = failure;
    }
    return result;
  }

  bool AllowRoute(std::string_view route_id, std::string* error) override {
    last_route_id = route_id;
    ++allow_count;
    if (!result && error) {
      *error = failure;
    }
    return result;
  }

  bool VerifyReadiness(std::string_view route_id,
                       const RouteProfile& profile,
                       std::string_view tunnel_handle,
                       const GatewayConfig& config,
                       std::string* error) override {
    last_route_id = route_id;
    last_tunnel_handle = tunnel_handle;
    saw_remote_dns = config.remote_dns;
    ++verify_count;
    if (!result) {
      if (error) {
        *error = failure;
      }
      return false;
    }
    if (!readiness_proven) {
      *error = "test platform has no readiness proof";
      return false;
    }
    return result;
  }

  bool StopGateway(std::string_view route_id, std::string* error) override {
    last_route_id = route_id;
    ++stop_gateway_count;
    if (!result && error) {
      *error = failure;
    }
    return result;
  }

  bool Disconnect(std::string_view tunnel_handle,
                  std::string* error) override {
    last_tunnel_handle = tunnel_handle;
    ++disconnect_count;
    if (!result && error) {
      *error = failure;
    }
    return result;
  }

  bool result = true;
  bool readiness_proven = false;
  std::string failure = "test platform failure";
  int block_count = 0;
  int allow_count = 0;
  int verify_count = 0;
  int stop_gateway_count = 0;
  int disconnect_count = 0;
  bool saw_remote_dns = false;
  std::string last_route_id;
  std::string last_profile_route_id;
  std::string last_tunnel_handle;
  std::string last_proxy_rules;
};

TEST(MacRouteBackendTest, FactoryCreatesCompleteBundleAroundSharedPlatform) {
  auto platform = std::make_shared<FakeMacRoutePlatform>();
  MacRouteBackendFactory factory(platform);
  std::string error;

  std::unique_ptr<RouteBackendBundle> bundle = factory.Create(&error);

  ASSERT_TRUE(bundle);
  EXPECT_TRUE(error.empty());
  EXPECT_TRUE(bundle->tunnel);
  EXPECT_TRUE(bundle->gateway);
  EXPECT_TRUE(bundle->leak_protection);
}

TEST(MacRouteBackendTest, AdaptersDelegateLifecycleWithoutInventingReadiness) {
  auto platform = std::make_shared<FakeMacRoutePlatform>();
  MacRouteBackendFactory factory(platform);
  std::string error;
  auto bundle = factory.Create(&error);
  ASSERT_TRUE(bundle);

  RouteProfile profile{.route_id = "route-a", .country_code = "us"};
  std::string tunnel_handle;
  ASSERT_TRUE(bundle->leak_protection->BlockRoute(profile.route_id, &error));
  ASSERT_TRUE(bundle->tunnel->Connect(profile, &tunnel_handle, &error));
  GatewayConfig gateway;
  ASSERT_TRUE(bundle->gateway->Start(profile.route_id, profile, tunnel_handle,
                                     &gateway, &error));
  ASSERT_TRUE(bundle->leak_protection->BindRoute(
      profile.route_id, tunnel_handle, gateway.proxy_rules, &error));
  ASSERT_TRUE(bundle->leak_protection->AllowRoute(profile.route_id, &error));

  EXPECT_FALSE(bundle->gateway->VerifyReadiness(
      profile.route_id, profile, tunnel_handle, gateway, &error));
  EXPECT_EQ(error, "test platform has no readiness proof");
  EXPECT_EQ(platform->block_count, 1);
  EXPECT_EQ(platform->allow_count, 1);
  EXPECT_EQ(platform->verify_count, 1);
  EXPECT_TRUE(platform->saw_remote_dns);
  EXPECT_EQ(platform->last_route_id, profile.route_id);
  EXPECT_EQ(platform->last_tunnel_handle, tunnel_handle);

  ASSERT_TRUE(bundle->gateway->Stop(profile.route_id, &error));
  ASSERT_TRUE(bundle->tunnel->Disconnect(tunnel_handle, &error));
  EXPECT_EQ(platform->stop_gateway_count, 1);
  EXPECT_EQ(platform->disconnect_count, 1);
}

}  // namespace
}  // namespace content::vpn_route
