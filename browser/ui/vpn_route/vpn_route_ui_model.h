// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_BROWSER_UI_VPN_ROUTE_VPN_ROUTE_UI_MODEL_H_
#define BRAVE_BROWSER_UI_VPN_ROUTE_VPN_ROUTE_UI_MODEL_H_

#include <optional>
#include <string>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/raw_ref.h"
#include "base/memory/weak_ptr.h"
#include "base/timer/timer.h"
#include "content/public/browser/browser_context.h"

namespace brave {

enum class VpnRouteUiState {
  kUnavailable,
  kDisconnected,
  kConnecting,
  kConnected,
  kDisconnecting,
  kError,
};

namespace vpn_route_ui_error {
inline constexpr char kReadiness[] = "vpn_route.readiness";
inline constexpr char kDisconnect[] = "vpn_route.disconnect";
}  // namespace vpn_route_ui_error

struct VpnRouteProfileChoice {
  std::string route_id;
  std::string country_code;
};

struct VpnRouteProfile {
  std::string route_id;
  std::string country_code;
  // Opaque in-memory provisioning data. Never expose through the View-facing
  // profile-choice list or persist in prefs.
  std::string provider_config;
};

// UI-facing service contract. Production implementations must route lifecycle
// calls through BrowserContext ownership and report RouteManager state; fakes
// belong in tests only. RouteProfile::provider_config is opaque and must never
// be rendered, logged, or persisted by this model.
class VpnRouteUiClient {
 public:
  using Completion = base::OnceCallback<void(bool, std::string)>;
  using StateCallback = content::VpnRouteStateCallback;

  virtual ~VpnRouteUiClient() = default;
  virtual bool IsAvailable() const = 0;
  virtual std::vector<VpnRouteProfile> GetProfiles() const = 0;
  virtual std::optional<std::string> GetAssignedRouteForTab() const = 0;
  virtual void GetRouteState(std::string route_id,
                             StateCallback callback) = 0;
  virtual void StartRoute(VpnRouteProfile profile,
                          Completion callback) = 0;
  virtual void StopRoute(std::string route_id, Completion callback) = 0;
  virtual void AssignRouteToTab(std::string route_id) = 0;
  virtual void ClearRouteFromTab() = 0;
};

// Small UI state coordinator. A start callback is not enough to display
// Connected: the model queries RouteManager and assigns the tab only when the
// reported state is kReady.
class VpnRouteUiModel {
 public:
  using StateChangedCallback =
      base::RepeatingCallback<void(VpnRouteUiState, const std::string&)>;

  explicit VpnRouteUiModel(VpnRouteUiClient& client);
  ~VpnRouteUiModel();

  VpnRouteUiModel(const VpnRouteUiModel&) = delete;
  VpnRouteUiModel& operator=(const VpnRouteUiModel&) = delete;

  void Initialize();
  void UpdateProfiles();
  bool SelectProfile(std::string route_id);
  void Connect();
  void Disconnect();
  void Retry();

  VpnRouteUiState state() const { return state_; }
  const std::string& selected_route_id() const { return selected_route_id_; }
  const std::string& error() const { return error_; }
  const std::vector<VpnRouteProfileChoice>& profiles() const {
    return profile_choices_;
  }
  void SetStateChangedCallback(StateChangedCallback callback);

 private:
  void OnStartComplete(std::string route_id,
                       bool success,
                       std::string error);
  void OnConnectRouteState(std::string route_id,
                           content::VpnRouteState route_state);
  void OnStopComplete(std::string route_id,
                      bool success,
                      std::string error);
  void RefreshRouteState(std::string route_id,
                         bool clear_assignment_if_blocked = false,
                         bool assign_when_ready = false);
  void OnRouteState(std::string route_id,
                    bool clear_assignment_if_blocked,
                    bool assign_when_ready,
                    content::VpnRouteState route_state);
  void ScheduleRouteStatePoll(std::string route_id,
                              bool clear_assignment_if_blocked,
                              bool assign_when_ready);
  void SetState(VpnRouteUiState state, std::string error = {});

  const raw_ref<VpnRouteUiClient> client_;
  std::vector<VpnRouteProfile> route_profiles_;
  std::vector<VpnRouteProfileChoice> profile_choices_;
  std::string selected_route_id_;
  std::string error_;
  VpnRouteUiState state_ = VpnRouteUiState::kUnavailable;
  StateChangedCallback state_changed_callback_;
  base::OneShotTimer route_state_poll_timer_;
  base::WeakPtrFactory<VpnRouteUiModel> weak_factory_{this};
};

}  // namespace brave

#endif  // BRAVE_BROWSER_UI_VPN_ROUTE_VPN_ROUTE_UI_MODEL_H_
