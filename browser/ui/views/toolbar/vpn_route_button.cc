// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/browser/ui/views/toolbar/vpn_route_button.h"

#include <memory>
#include <algorithm>
#include <optional>
#include <utility>
#include <vector>

#include "base/functional/bind.h"
#include "base/task/single_thread_task_runner.h"
#include "base/location.h"
#include "base/logging.h"
#include "base/strings/string_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/uuid.h"
#include "brave/browser/ui/views/toolbar/vpn_route_bubble.h"
#include "brave/components/vector_icons/vector_icons.h"
#include "brave/grit/brave_generated_resources.h"
#include "chrome/browser/browser_process.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser_window/public/browser_window_interface.h"
#include "components/os_crypt/async/browser/os_crypt_async.h"
#include "components/tabs/public/tab_interface.h"
#include "ui/base/l10n/l10n_util.h"
#include "ui/base/metadata/metadata_impl_macros.h"
#include "ui/base/models/simple_combobox_model.h"
#include "ui/views/view_utils.h"
#include "ui/views/bubble/bubble_dialog_delegate_view.h"
#include "ui/views/bubble/bubble_dialog_model_host.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/combobox/combobox.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/textfield/textfield.h"
#include "ui/views/widget/widget.h"

namespace brave {
namespace {

std::string LocalizeVpnRouteError(const std::string& error) {
  if (error == vpn_route_ui_error::kReadiness) {
    return l10n_util::GetStringUTF8(IDS_BRAVE_VPN_ROUTE_READINESS_ERROR);
  }
  if (error == vpn_route_ui_error::kDisconnect) {
    return l10n_util::GetStringUTF8(IDS_BRAVE_VPN_ROUTE_DISCONNECT_ERROR);
  }
  if (error == vpn_route_profile_error::kStorageUnavailable) {
    return l10n_util::GetStringUTF8(IDS_BRAVE_VPN_ROUTE_STORAGE_UNAVAILABLE);
  }
  if (error == vpn_route_profile_error::kStorageRead) {
    return l10n_util::GetStringUTF8(IDS_BRAVE_VPN_ROUTE_STORAGE_READ_ERROR);
  }
  if (error == vpn_route_profile_error::kProfileInvalid) {
    return l10n_util::GetStringUTF8(IDS_BRAVE_VPN_ROUTE_PROFILE_INVALID);
  }
  if (error == vpn_route_profile_error::kProfileWrite) {
    return l10n_util::GetStringUTF8(IDS_BRAVE_VPN_ROUTE_PROFILE_WRITE_ERROR);
  }
  if (error == vpn_route_profile_error::kOperationInProgress) {
    return l10n_util::GetStringUTF8(
        IDS_BRAVE_VPN_ROUTE_PROFILE_OPERATION_IN_PROGRESS);
  }
  return error;
}

}  // namespace

VpnRouteButton::VpnRouteButton(BrowserWindowInterface* browser)
    : ToolbarButton(base::BindRepeating(&VpnRouteButton::ButtonPressed,
                                        base::Unretained(this))),
      profile_store_(browser->GetProfile()->GetPrefs(),
                     g_browser_process->os_crypt_async()),
      client_(browser->GetProfile(),
              browser->GetActiveTabInterface()
                  ? browser->GetActiveTabInterface()->GetContents()
                  : nullptr,
              &profile_store_),
      model_(client_) {
  SetVectorIcon(kLeoProductVpnIcon);
  SetTooltipText(
      l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_TOOLBAR_TOOLTIP));
  model_.SetStateChangedCallback(base::BindRepeating(
      &VpnRouteButton::OnStateChanged, weak_factory_.GetWeakPtr()));
  profile_store_.Load(base::BindOnce(&VpnRouteButton::OnProfilesLoaded,
                                     weak_factory_.GetWeakPtr()));
  model_.Initialize();
}

VpnRouteButton::~VpnRouteButton() {
  SetCallback(PressedCallback());
  if (bubble_widget_) {
    bubble_widget_->CloseNow();
  }
}

void VpnRouteButton::SetWebContents(content::WebContents* web_contents) {
  if (model_.state() == VpnRouteUiState::kConnecting ||
      model_.state() == VpnRouteUiState::kDisconnecting) {
    pending_web_contents_ = web_contents;
    has_pending_web_contents_ = true;
    return;
  }
  client_.SetWebContents(web_contents);
  model_.Initialize();
  RefreshBubble();
}

void VpnRouteButton::ButtonPressed() {
  if (bubble_widget_) {
    bubble_widget_->CloseWithReason(views::Widget::ClosedReason::kUnspecified);
    return;
  }
  ShowBubble();
}

void VpnRouteButton::OnProfilesLoaded(
    bool success,
    std::vector<VpnRouteProfile> profiles,
    std::string error) {
  profile_operation_in_progress_ = false;
  if (!success) {
    profile_store_error_ = std::move(error);
    model_.UpdateProfiles();
    RefreshBubble();
    return;
  }
  profile_store_error_.clear();
  client_.SetProfiles(std::move(profiles));
  model_.UpdateProfiles();
  RefreshBubble();
}

void VpnRouteButton::OnStateChanged(VpnRouteUiState state,
                                    const std::string&) {
  if (has_pending_web_contents_ &&
      state != VpnRouteUiState::kConnecting &&
      state != VpnRouteUiState::kDisconnecting) {
    content::WebContents* web_contents = pending_web_contents_;
    pending_web_contents_ = nullptr;
    has_pending_web_contents_ = false;
    client_.SetWebContents(web_contents);
    model_.Initialize();
  }
  RefreshBubble();
}

void VpnRouteButton::ShowBubble() {
  auto host = ShowVpnRouteBubble(
      this, model_.profiles(),
      base::BindRepeating(&VpnRouteButton::OnCountrySelected,
                          weak_factory_.GetWeakPtr()),
      base::BindRepeating(&VpnRouteButton::OnConnectPressed,
                          weak_factory_.GetWeakPtr()),
      base::BindRepeating(&VpnRouteButton::OnDisconnectPressed,
                          weak_factory_.GetWeakPtr()),
      base::BindRepeating(&VpnRouteButton::OnRetryPressed,
                          weak_factory_.GetWeakPtr()),
      base::BindRepeating(&VpnRouteButton::OnRemoveProfilePressed,
                          weak_factory_.GetWeakPtr()),
      base::BindRepeating(&VpnRouteButton::OnProvisionProfilePressed,
                          weak_factory_.GetWeakPtr()));
  bubble_widget_ = views::BubbleDialogDelegate::CreateBubble(
      host.release(),
      base::BindOnce(&VpnRouteButton::OnBubbleClosing,
                     weak_factory_.GetWeakPtr()));
  auto* contents = bubble_widget_->GetContentsView();
  status_label_ = views::AsViewClass<views::Label>(
      contents->GetViewByID(kVpnRouteStatusViewId));
  error_label_ = views::AsViewClass<views::Label>(
      contents->GetViewByID(kVpnRouteErrorViewId));
  country_combobox_ = views::AsViewClass<views::Combobox>(
      contents->GetViewByID(kVpnRouteCountryViewId));
  connect_button_ = views::AsViewClass<views::Button>(
      contents->GetViewByID(kVpnRouteConnectViewId));
  disconnect_button_ = views::AsViewClass<views::Button>(
      contents->GetViewByID(kVpnRouteDisconnectViewId));
  retry_button_ = views::AsViewClass<views::Button>(
      contents->GetViewByID(kVpnRouteRetryViewId));
  remove_button_ = views::AsViewClass<views::Button>(
      contents->GetViewByID(kVpnRouteRemoveViewId));
  account_field_ = views::AsViewClass<views::Textfield>(
      contents->GetViewByID(kVpnRouteAccountViewId));
  new_country_combobox_ = views::AsViewClass<views::Combobox>(
      contents->GetViewByID(kVpnRouteNewCountryViewId));
  provision_button_ = views::AsViewClass<views::Button>(
      contents->GetViewByID(kVpnRouteProvisionViewId));
  RefreshBubble();
  bubble_widget_->Show();
}

void VpnRouteButton::OnBubbleClosing(views::Widget::ClosedReason) {
  status_label_ = nullptr;
  error_label_ = nullptr;
  country_combobox_ = nullptr;
  connect_button_ = nullptr;
  disconnect_button_ = nullptr;
  retry_button_ = nullptr;
  remove_button_ = nullptr;
  account_field_ = nullptr;
  new_country_combobox_ = nullptr;
  provision_button_ = nullptr;
  base::SingleThreadTaskRunner::GetCurrentDefault()->DeleteSoon(
      FROM_HERE, bubble_widget_.release());
}

void VpnRouteButton::RefreshBubble() {
  if (!bubble_widget_) {
    return;
  }
  UpdateVpnRouteBubble(
      model_.state(),
      LocalizeVpnRouteError(model_.error().empty() ? profile_store_error_
                                                   : model_.error()),
      model_.profiles(), model_.selected_route_id(), status_label_,
      error_label_, country_combobox_, connect_button_, disconnect_button_,
      retry_button_, remove_button_);
}

void VpnRouteButton::OnCountrySelected() {
  if (!country_combobox_) {
    return;
  }
  const std::optional<size_t> index = country_combobox_->GetSelectedIndex();
  if (!index || *index >= model_.profiles().size()) {
    return;
  }
  model_.SelectProfile(model_.profiles()[*index].route_id);
}

void VpnRouteButton::OnConnectPressed() {
  model_.Connect();
}

void VpnRouteButton::OnDisconnectPressed() {
  model_.Disconnect();
}

void VpnRouteButton::OnRetryPressed() {
  model_.Retry();
}

void VpnRouteButton::OnRemoveProfilePressed() {
  if (profile_operation_in_progress_) {
    return;
  }
  const std::string route_id = model_.selected_route_id();
  if (route_id.empty()) {
    return;
  }
  profile_operation_in_progress_ = true;
  if (remove_button_) {
    remove_button_->SetEnabled(false);
  }
  client_.GetRouteState(
      route_id, base::BindOnce(&VpnRouteButton::OnRemoveProfileRouteState,
                               weak_factory_.GetWeakPtr(), route_id));
}

void VpnRouteButton::OnRemoveProfileRouteState(
    std::string route_id,
    content::VpnRouteState state) {
  if (state == content::VpnRouteState::kReady ||
      state == content::VpnRouteState::kConnecting) {
    profile_operation_in_progress_ = false;
    profile_store_error_ = l10n_util::GetStringUTF8(
        IDS_BRAVE_VPN_ROUTE_REMOVE_ACTIVE_PROFILE_ERROR);
    RefreshBubble();
    return;
  }
  profile_store_error_.clear();
  profile_store_.RemoveProfile(
      route_id, base::BindOnce(&VpnRouteButton::OnProfilesLoaded,
                               weak_factory_.GetWeakPtr()));
}

void VpnRouteButton::OnProvisionProfilePressed() {
  if (profile_operation_in_progress_ || !account_field_ ||
      !new_country_combobox_) {
    return;
  }
  std::string account = base::UTF16ToUTF8(account_field_->GetText());
  account_field_->SetText(std::u16string());
  std::erase(account, ' ');
  const std::optional<size_t> country_index =
      new_country_combobox_->GetSelectedIndex();
  std::string country =
      country_index ? GetVpnRouteProvisionCountryCode(*country_index)
                    : std::string();
  if (account.size() != 16 ||
      !std::ranges::all_of(account, [](unsigned char c) {
        return c >= '0' && c <= '9';
      }) ||
       country.size() != 2) {
    profile_store_error_ =
        "Enter a valid Mullvad account number and select a location";
    RefreshBubble();
    return;
  }
  if (profile_operation_in_progress_) {
    return;
  }
  profile_operation_in_progress_ = true;
  pending_country_ = std::move(country);
  pending_route_id_ =
      "mullvad-" + base::Uuid::GenerateRandomV4().AsLowercaseString();
  if (provision_button_) {
    provision_button_->SetEnabled(false);
  }
  profile_store_error_ = "Registering a WireGuard key with Mullvad…";
  RefreshBubble();
  client_.CreateMullvadProfile(
      std::move(account), pending_country_,
      base::BindOnce(&VpnRouteButton::OnMullvadProfileCreated,
                     weak_factory_.GetWeakPtr()));
}

void VpnRouteButton::OnMullvadProfileCreated(bool success,
                                             std::string profile_or_error) {
  if (!success) {
    LOG(ERROR) << "Mullvad profile setup failed: " << profile_or_error;
    profile_operation_in_progress_ = false;
    pending_country_.clear();
    pending_route_id_.clear();
    if (provision_button_) {
      provision_button_->SetEnabled(true);
    }
    profile_store_error_ = "Mullvad setup failed: " + profile_or_error;
    RefreshBubble();
    return;
  }
  profile_store_.SaveProfile(
      {pending_route_id_, pending_country_, std::move(profile_or_error)},
      base::BindOnce(&VpnRouteButton::OnMullvadProfileStored,
                     weak_factory_.GetWeakPtr()));
}

void VpnRouteButton::OnMullvadProfileStored(
    bool success,
    std::vector<VpnRouteProfile> profiles,
    std::string error) {
  profile_operation_in_progress_ = false;
  pending_country_.clear();
  pending_route_id_.clear();
  if (provision_button_) {
    provision_button_->SetEnabled(true);
  }
  if (!success) {
    LOG(ERROR) << "Mullvad profile encrypted save failed: " << error;
    profile_store_error_ =
        "Mullvad location was registered but could not be saved securely: " +
        error;
    RefreshBubble();
    return;
  }
  profile_store_error_.clear();
  client_.SetProfiles(std::move(profiles));
  model_.UpdateProfiles();
  RefreshBubble();
}

BEGIN_METADATA(VpnRouteButton)
END_METADATA

}  // namespace brave
