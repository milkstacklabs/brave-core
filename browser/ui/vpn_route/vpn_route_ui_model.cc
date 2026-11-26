// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/browser/ui/vpn_route/vpn_route_ui_model.h"

#include <algorithm>
#include <utility>

#include "base/functional/bind.h"
#include "base/location.h"
#include "base/time/time.h"

namespace brave {

VpnRouteUiModel::VpnRouteUiModel(VpnRouteUiClient& client) : client_(client) {}

VpnRouteUiModel::~VpnRouteUiModel() = default;

void VpnRouteUiModel::Initialize() {
  route_profiles_ = client_->GetProfiles();
  profile_choices_.clear();
  profile_choices_.reserve(route_profiles_.size());
  for (const auto& profile : route_profiles_) {
    profile_choices_.push_back({profile.route_id, profile.country_code});
  }
  if (!client_->IsAvailable() || route_profiles_.empty()) {
    route_profiles_.clear();
    profile_choices_.clear();
    selected_route_id_.clear();
    SetState(VpnRouteUiState::kUnavailable);
    return;
  }
  if (selected_route_id_.empty() ||
      std::ranges::none_of(route_profiles_, [this](const auto& profile) {
        return profile.route_id == selected_route_id_;
      })) {
    selected_route_id_ = route_profiles_.front().route_id;
  }
  RefreshRouteState(selected_route_id_);
}

void VpnRouteUiModel::UpdateProfiles() {
  Initialize();
}

bool VpnRouteUiModel::SelectProfile(std::string route_id) {
  if (state_ == VpnRouteUiState::kConnected ||
      state_ == VpnRouteUiState::kConnecting ||
      state_ == VpnRouteUiState::kDisconnecting) {
    return false;
  }
  const auto it = std::ranges::find(
      route_profiles_, route_id, &VpnRouteProfile::route_id);
  if (it == route_profiles_.end()) {
    return false;
  }
  selected_route_id_ = std::move(route_id);
  SetState(VpnRouteUiState::kDisconnected);
  RefreshRouteState(selected_route_id_);
  return true;
}

void VpnRouteUiModel::Connect() {
  if (state_ == VpnRouteUiState::kUnavailable ||
      selected_route_id_.empty() ||
      (state_ != VpnRouteUiState::kDisconnected &&
       state_ != VpnRouteUiState::kError)) {
    return;
  }
  const auto it = std::ranges::find(
      route_profiles_, selected_route_id_,
      &VpnRouteProfile::route_id);
  if (it == route_profiles_.end()) {
    SetState(VpnRouteUiState::kUnavailable);
    return;
  }
  SetState(VpnRouteUiState::kConnecting);
  client_->GetRouteState(
      selected_route_id_,
      base::BindOnce(&VpnRouteUiModel::OnConnectRouteState,
                     weak_factory_.GetWeakPtr(), selected_route_id_));
}

void VpnRouteUiModel::OnConnectRouteState(
    std::string route_id,
    content::VpnRouteState route_state) {
  if (route_id != selected_route_id_) {
    return;
  }
  if (route_state == content::VpnRouteState::kReady) {
    client_->AssignRouteToTab(route_id);
    SetState(VpnRouteUiState::kConnected);
    return;
  }
  if (route_state == content::VpnRouteState::kConnecting) {
    SetState(VpnRouteUiState::kConnecting);
    ScheduleRouteStatePoll(route_id,
                           /*clear_assignment_if_blocked=*/false,
                           /*assign_when_ready=*/true);
    return;
  }
  const auto it = std::ranges::find(
      route_profiles_, selected_route_id_, &VpnRouteProfile::route_id);
  if (it == route_profiles_.end()) {
    SetState(VpnRouteUiState::kUnavailable);
    return;
  }
  client_->StartRoute(
      *it, base::BindOnce(&VpnRouteUiModel::OnStartComplete,
                          weak_factory_.GetWeakPtr(), route_id));
}

void VpnRouteUiModel::Disconnect() {
  if (state_ != VpnRouteUiState::kConnected) {
    return;
  }
  SetState(VpnRouteUiState::kDisconnecting);
  client_->StopRoute(
      selected_route_id_,
      base::BindOnce(&VpnRouteUiModel::OnStopComplete,
                     weak_factory_.GetWeakPtr(), selected_route_id_));
}

void VpnRouteUiModel::Retry() {
  if (state_ != VpnRouteUiState::kError) {
    return;
  }
  Connect();
}

void VpnRouteUiModel::SetStateChangedCallback(
    StateChangedCallback callback) {
  state_changed_callback_ = std::move(callback);
}

void VpnRouteUiModel::OnStartComplete(std::string route_id,
                                      bool success,
                                      std::string) {
  if (!success) {
    const std::string failure = vpn_route_ui_error::kReadiness;
    client_->GetRouteState(
        route_id,
        base::BindOnce(
            [](base::WeakPtr<VpnRouteUiModel> model, std::string route_id,
               std::string error, content::VpnRouteState state) {
              if (!model || route_id != model->selected_route_id_) {
                return;
              }
              if (state == content::VpnRouteState::kReady) {
                model->client_->AssignRouteToTab(route_id);
                model->SetState(VpnRouteUiState::kConnected);
              } else if (state == content::VpnRouteState::kConnecting) {
                model->SetState(VpnRouteUiState::kConnecting);
                model->ScheduleRouteStatePoll(
                    route_id,
                    /*clear_assignment_if_blocked=*/false,
                    /*assign_when_ready=*/true);
              } else {
                model->SetState(VpnRouteUiState::kError, std::move(error));
              }
            },
            weak_factory_.GetWeakPtr(), route_id, failure));
    return;
  }
  RefreshRouteState(std::move(route_id),
                    /*clear_assignment_if_blocked=*/false,
                    /*assign_when_ready=*/true);
}

void VpnRouteUiModel::OnStopComplete(std::string route_id,
                                     bool success,
                                     std::string) {
  if (!success) {
    SetState(VpnRouteUiState::kError,
             vpn_route_ui_error::kDisconnect);
    return;
  }
  RefreshRouteState(std::move(route_id),
                    /*clear_assignment_if_blocked=*/true);
}

void VpnRouteUiModel::RefreshRouteState(std::string route_id,
                                        bool clear_assignment_if_blocked,
                                        bool assign_when_ready) {
  std::string callback_route_id = route_id;
  client_->GetRouteState(
      std::move(route_id),
      base::BindOnce(&VpnRouteUiModel::OnRouteState,
                     weak_factory_.GetWeakPtr(),
                     std::move(callback_route_id),
                     clear_assignment_if_blocked, assign_when_ready));
}

void VpnRouteUiModel::OnRouteState(
    std::string route_id,
    bool clear_assignment_if_blocked,
    bool assign_when_ready,
    content::VpnRouteState route_state) {
  if (route_id != selected_route_id_) {
    return;
  }
  switch (route_state) {
    case content::VpnRouteState::kBlocked:
      if (clear_assignment_if_blocked &&
          client_->GetAssignedRouteForTab() == route_id) {
        client_->ClearRouteFromTab();
      }
      SetState(VpnRouteUiState::kDisconnected);
      return;
    case content::VpnRouteState::kConnecting:
      SetState(VpnRouteUiState::kConnecting);
      ScheduleRouteStatePoll(route_id, clear_assignment_if_blocked,
                             assign_when_ready);
      return;
    case content::VpnRouteState::kReady:
      if (assign_when_ready) {
        client_->AssignRouteToTab(route_id);
      }
      SetState(client_->GetAssignedRouteForTab() == route_id
                   ? VpnRouteUiState::kConnected
                   : VpnRouteUiState::kDisconnected);
      return;
    case content::VpnRouteState::kFailed:
      if (client_->GetAssignedRouteForTab() == route_id) {
        client_->ClearRouteFromTab();
      }
      SetState(VpnRouteUiState::kError,
               vpn_route_ui_error::kReadiness);
      return;
  }
}

void VpnRouteUiModel::ScheduleRouteStatePoll(
    std::string route_id,
    bool clear_assignment_if_blocked,
    bool assign_when_ready) {
  route_state_poll_timer_.Start(
      FROM_HERE, base::Milliseconds(250),
      base::BindOnce(&VpnRouteUiModel::RefreshRouteState,
                     weak_factory_.GetWeakPtr(), std::move(route_id),
                     clear_assignment_if_blocked, assign_when_ready));
}

void VpnRouteUiModel::SetState(VpnRouteUiState state, std::string error) {
  state_ = state;
  error_ = std::move(error);
  if (state_changed_callback_) {
    state_changed_callback_.Run(state_, error_);
  }
}

}  // namespace brave
