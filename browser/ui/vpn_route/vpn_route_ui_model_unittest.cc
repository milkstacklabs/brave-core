// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/browser/ui/vpn_route/vpn_route_ui_model.h"

#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "testing/gtest/include/gtest/gtest.h"

namespace brave {
namespace {

using content::VpnRouteState;
using brave::VpnRouteProfile;

class FakeVpnRouteUiClient final : public VpnRouteUiClient {
 public:
  bool IsAvailable() const override { return available; }

  std::vector<VpnRouteProfile> GetProfiles() const override { return profiles; }

  std::optional<std::string> GetAssignedRouteForTab() const override {
    return assigned_route_id.empty()
               ? std::nullopt
               : std::make_optional(assigned_route_id);
  }

  void GetRouteState(std::string route_id,
                     StateCallback callback) override {
    queried_route_id = std::move(route_id);
    std::move(callback).Run(route_state);
  }

  void StartRoute(VpnRouteProfile profile, Completion callback) override {
    started_profile = std::move(profile);
    ++start_calls;
    if (defer_start) {
      start_callback = std::move(callback);
      return;
    }
    std::move(callback).Run(start_succeeds, start_error);
  }

  void StopRoute(std::string route_id, Completion callback) override {
    stopped_route_id = std::move(route_id);
    ++stop_calls;
    std::move(callback).Run(stop_succeeds, stop_error);
  }

  void AssignRouteToTab(std::string route_id) override {
    assigned_route_id = std::move(route_id);
  }

  void ClearRouteFromTab() override {
    assigned_route_id.clear();
    ++clear_assignment_calls;
  }

  void CompleteDeferredStart(bool success, std::string error = {}) {
    std::move(start_callback).Run(success, std::move(error));
  }

  bool available = true;
  bool defer_start = false;
  bool start_succeeds = true;
  bool stop_succeeds = true;
  VpnRouteState route_state = VpnRouteState::kBlocked;
  std::string start_error = "test connect failure";
  std::string stop_error = "test disconnect failure";
  mutable std::string queried_route_id;
  VpnRouteProfile started_profile{"se-route", "SE",
                                  "test-only opaque config"};
  std::string stopped_route_id;
  std::string assigned_route_id;
  int start_calls = 0;
  int stop_calls = 0;
  int clear_assignment_calls = 0;
  Completion start_callback;
  std::vector<VpnRouteProfile> profiles{
      {"se-route", "SE", "test-only opaque config"},
      {"us-route", "US", "another test-only opaque config"}};
};

TEST(VpnRouteUiModelTest, UnavailableBackendNeverStartsRoute) {
  FakeVpnRouteUiClient client;
  client.available = false;
  VpnRouteUiModel model(client);

  model.Initialize();
  model.Connect();

  EXPECT_EQ(model.state(), VpnRouteUiState::kUnavailable);
  EXPECT_EQ(client.start_calls, 0);
  EXPECT_TRUE(client.assigned_route_id.empty());
}

TEST(VpnRouteUiModelTest, PendingThenReadyRouteIsAssignedOnlyWhenReady) {
  FakeVpnRouteUiClient client;
  client.defer_start = true;
  VpnRouteUiModel model(client);
  model.Initialize();

  model.Connect();
  EXPECT_EQ(model.state(), VpnRouteUiState::kConnecting);
  EXPECT_TRUE(client.assigned_route_id.empty());

  client.route_state = VpnRouteState::kReady;
  client.CompleteDeferredStart(/*success=*/true);

  EXPECT_EQ(model.state(), VpnRouteUiState::kConnected);
  EXPECT_EQ(client.assigned_route_id, "se-route");
  EXPECT_EQ(client.queried_route_id, "se-route");
}

TEST(VpnRouteUiModelTest, SuccessfulStartWithoutReadyStateIsNotProtected) {
  FakeVpnRouteUiClient client;
  VpnRouteUiModel model(client);
  model.Initialize();

  model.Connect();

  EXPECT_EQ(model.state(), VpnRouteUiState::kDisconnected);
  EXPECT_TRUE(client.assigned_route_id.empty());
}

TEST(VpnRouteUiModelTest, OpeningPopupDoesNotAssignReadyRouteToActiveTab) {
  FakeVpnRouteUiClient client;
  client.route_state = VpnRouteState::kReady;
  VpnRouteUiModel model(client);

  model.Initialize();

  EXPECT_EQ(model.state(), VpnRouteUiState::kDisconnected);
  EXPECT_TRUE(client.assigned_route_id.empty());
}

TEST(VpnRouteUiModelTest, ExistingTabAssignmentIsReportedAsConnected) {
  FakeVpnRouteUiClient client;
  client.route_state = VpnRouteState::kReady;
  client.assigned_route_id = "se-route";
  VpnRouteUiModel model(client);

  model.Initialize();

  EXPECT_EQ(model.state(), VpnRouteUiState::kConnected);
  EXPECT_EQ(client.assigned_route_id, "se-route");
}

TEST(VpnRouteUiModelTest, FailureShowsErrorAndRetryCanRecover) {
  FakeVpnRouteUiClient client;
  client.start_succeeds = false;
  VpnRouteUiModel model(client);
  model.Initialize();

  model.Connect();
  EXPECT_EQ(model.state(), VpnRouteUiState::kError);
  EXPECT_EQ(model.error(), vpn_route_ui_error::kReadiness);
  EXPECT_TRUE(client.assigned_route_id.empty());

  client.start_succeeds = true;
  client.route_state = VpnRouteState::kReady;
  model.Retry();

  EXPECT_EQ(model.state(), VpnRouteUiState::kConnected);
  EXPECT_EQ(client.start_calls, 1);
  EXPECT_EQ(client.assigned_route_id, "se-route");
}

TEST(VpnRouteUiModelTest, CountrySelectionAndDisconnectUseActualRouteState) {
  FakeVpnRouteUiClient client;
  VpnRouteUiModel model(client);
  model.Initialize();

  ASSERT_TRUE(model.SelectProfile("us-route"));
  EXPECT_EQ(model.selected_route_id(), "us-route");
  client.route_state = VpnRouteState::kReady;
  model.Connect();
  ASSERT_EQ(model.state(), VpnRouteUiState::kConnected);
  EXPECT_EQ(client.start_calls, 0);
  EXPECT_EQ(client.assigned_route_id, "us-route");

  client.route_state = VpnRouteState::kBlocked;
  model.Disconnect();
  EXPECT_EQ(model.state(), VpnRouteUiState::kDisconnected);
  EXPECT_TRUE(client.assigned_route_id.empty());
  EXPECT_EQ(client.stopped_route_id, "us-route");
  EXPECT_EQ(client.clear_assignment_calls, 1);
}

TEST(VpnRouteUiModelTest, FailedRouteIsNotAssignedAndCanBeRetried) {
  FakeVpnRouteUiClient client;
  client.route_state = VpnRouteState::kFailed;
  client.assigned_route_id = "se-route";
  VpnRouteUiModel model(client);
  model.Initialize();

  EXPECT_EQ(model.state(), VpnRouteUiState::kError);
  EXPECT_TRUE(client.assigned_route_id.empty());
  EXPECT_EQ(client.clear_assignment_calls, 1);
}

}  // namespace
}  // namespace brave
