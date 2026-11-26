// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/browser/ui/views/toolbar/vpn_route_bubble.h"

#include <memory>
#include <array>
#include <utility>
#include <vector>

#include "base/strings/utf_string_conversions.h"
#include "base/strings/string_util.h"
#include "brave/grit/brave_generated_resources.h"
#include "ui/base/l10n/l10n_util.h"
#include "ui/base/models/dialog_model.h"
#include "ui/base/models/simple_combobox_model.h"
#include "ui/gfx/text_constants.h"
#include "ui/views/bubble/bubble_border.h"
#include "ui/views/bubble/bubble_dialog_model_host.h"
#include "ui/views/controls/button/md_text_button.h"
#include "ui/views/controls/combobox/combobox.h"
#include "ui/views/controls/label.h"
#include "ui/views/controls/textfield/textfield.h"
#include "ui/views/layout/box_layout_view.h"

namespace brave {
namespace {

struct MullvadCountry {
  const char* name;
  const char* code;
};

constexpr std::array<MullvadCountry, 32> kMullvadCountries = {{
    {"Sweden", "se"},        {"Australia", "au"},    {"Austria", "at"},
    {"Belgium", "be"},       {"Brazil", "br"},       {"Canada", "ca"},
    {"Denmark", "dk"},       {"Finland", "fi"},      {"France", "fr"},
    {"Germany", "de"},       {"Hong Kong", "hk"},    {"Ireland", "ie"},
    {"Italy", "it"},         {"Japan", "jp"},        {"Mexico", "mx"},
    {"Netherlands", "nl"},   {"New Zealand", "nz"},  {"Norway", "no"},
    {"Poland", "pl"},        {"Portugal", "pt"},     {"Romania", "ro"},
    {"Singapore", "sg"},     {"South Africa", "za"}, {"Spain", "es"},
    {"Switzerland", "ch"},   {"Turkey", "tr"},       {"United Kingdom", "gb"},
    {"United States", "us"}, {"Czechia", "cz"},      {"Greece", "gr"},
    {"Iceland", "is"},       {"Ukraine", "ua"},
}};

std::vector<ui::SimpleComboboxModel::Item> BuildProvisionCountryItems() {
  std::vector<ui::SimpleComboboxModel::Item> items;
  items.reserve(kMullvadCountries.size());
  for (const auto& country : kMullvadCountries) {
    items.emplace_back(base::UTF8ToUTF16(country.name));
  }
  return items;
}

std::u16string GetCountryDisplayName(std::string_view code) {
  for (const auto& country : kMullvadCountries) {
    if (code == country.code) {
      return base::UTF8ToUTF16(country.name);
    }
  }
  return base::UTF8ToUTF16(code);
}

std::vector<ui::SimpleComboboxModel::Item> BuildCountryItems(
    const std::vector<VpnRouteProfileChoice>& profiles) {
  std::vector<ui::SimpleComboboxModel::Item> items;
  items.reserve(profiles.size());
  for (const auto& profile : profiles) {
    std::u16string label = GetCountryDisplayName(profile.country_code);
    label += u" (";
    label += base::UTF8ToUTF16(base::ToUpperASCII(profile.country_code));
    label += u")";
    items.emplace_back(std::move(label));
  }
  return items;
}

std::u16string GetStateText(VpnRouteUiState state) {
  switch (state) {
    case VpnRouteUiState::kUnavailable:
      return l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_UNAVAILABLE);
    case VpnRouteUiState::kDisconnected:
      return l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_DISCONNECTED);
    case VpnRouteUiState::kConnecting:
      return l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_CONNECTING);
    case VpnRouteUiState::kConnected:
      return l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_CONNECTED);
    case VpnRouteUiState::kDisconnecting:
      return l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_DISCONNECTING);
    case VpnRouteUiState::kError:
      return l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_ERROR);
  }
}

}  // namespace

std::string GetVpnRouteProvisionCountryCode(size_t index) {
  if (index >= kMullvadCountries.size()) {
    return {};
  }
  return kMullvadCountries[index].code;
}

std::unique_ptr<views::BubbleDialogModelHost> ShowVpnRouteBubble(
    views::View* anchor,
    const std::vector<VpnRouteProfileChoice>& profiles,
    base::RepeatingClosure country_changed,
    base::RepeatingClosure connect,
    base::RepeatingClosure disconnect,
    base::RepeatingClosure retry,
    base::RepeatingClosure remove_profile,
    base::RepeatingClosure provision_profile) {
  auto container = std::make_unique<views::BoxLayoutView>();
  container->SetOrientation(views::BoxLayout::Orientation::kVertical);
  container->SetBetweenChildSpacing(8);

  auto* status =
      container->AddChildView(std::make_unique<views::Label>(std::u16string()));
  status->SetID(kVpnRouteStatusViewId);
  status->SetHorizontalAlignment(gfx::ALIGN_LEFT);
  auto* account = container->AddChildView(
      std::make_unique<views::Textfield>());
  account->SetID(kVpnRouteAccountViewId);
  account->SetPlaceholderText(u"Mullvad account number");
  account->SetAccessibleName(u"Mullvad account number");
  container->AddChildView(
      std::make_unique<views::Label>(u"New Mullvad location"));
  auto* new_country = container->AddChildView(std::make_unique<views::Combobox>(
      std::make_unique<ui::SimpleComboboxModel>(BuildProvisionCountryItems())));
  new_country->SetID(kVpnRouteNewCountryViewId);
  new_country->SetAccessibleName(u"New Mullvad location");
  auto* provision = container->AddChildView(
      std::make_unique<views::MdTextButton>(std::move(provision_profile),
                                            u"Add Mullvad location"));
  provision->SetID(kVpnRouteProvisionViewId);

  auto* error =
      container->AddChildView(std::make_unique<views::Label>(std::u16string()));
  error->SetID(kVpnRouteErrorViewId);
  error->SetMultiLine(true);
  error->SetHorizontalAlignment(gfx::ALIGN_LEFT);

  container->AddChildView(std::make_unique<views::Label>(
      l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_COUNTRY)));
  auto* country = container->AddChildView(std::make_unique<views::Combobox>(
      std::make_unique<ui::SimpleComboboxModel>(
          BuildCountryItems(profiles))));
  country->SetID(kVpnRouteCountryViewId);
  country->SetAccessibleName(
      l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_COUNTRY));
  country->SetCallback(std::move(country_changed));

  auto* connect_button = container->AddChildView(
      std::make_unique<views::MdTextButton>(std::move(connect),
                                            l10n_util::GetStringUTF16(
                                                IDS_BRAVE_VPN_ROUTE_CONNECT)));
  connect_button->SetID(kVpnRouteConnectViewId);
  auto* disconnect_button = container->AddChildView(
      std::make_unique<views::MdTextButton>(
          std::move(disconnect),
          l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_DISCONNECT)));
  disconnect_button->SetID(kVpnRouteDisconnectViewId);
  auto* retry_button = container->AddChildView(
      std::make_unique<views::MdTextButton>(
          std::move(retry), l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_RETRY)));
  retry_button->SetID(kVpnRouteRetryViewId);
  auto* remove_button = container->AddChildView(
      std::make_unique<views::MdTextButton>(
          std::move(remove_profile),
          l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_REMOVE_PROFILE)));
  remove_button->SetID(kVpnRouteRemoveViewId);

  auto dialog_model =
      ui::DialogModel::Builder()
          .SetTitle(l10n_util::GetStringUTF16(IDS_BRAVE_VPN_ROUTE_TITLE))
          .OverrideShowCloseButton(true)
          .AddCustomField(
              std::make_unique<views::BubbleDialogModelHost::CustomView>(
                  std::move(container),
                  views::BubbleDialogModelHost::FieldType::kControl))
          .Build();
  auto bubble = std::make_unique<views::BubbleDialogModelHost>(
      std::move(dialog_model), anchor, views::BubbleBorder::TOP_RIGHT);
  bubble->set_fixed_width(300);
  return bubble;
}

void UpdateVpnRouteBubble(
    VpnRouteUiState state,
    const std::string& error,
    const std::vector<VpnRouteProfileChoice>& profiles,
    const std::string& selected_route_id,
    views::Label* status_label,
    views::Label* error_label,
    views::Combobox* country_combobox,
    views::Button* connect_button,
    views::Button* disconnect_button,
    views::Button* retry_button,
    views::Button* remove_button) {
  if (!status_label) {
    return;
  }
  status_label->SetText(GetStateText(state));
  if (error_label) {
    error_label->SetText(base::UTF8ToUTF16(error));
    error_label->SetVisible(!error.empty());
  }
  const bool has_profiles = !profiles.empty();
  const bool busy = state == VpnRouteUiState::kConnecting ||
                    state == VpnRouteUiState::kDisconnecting;
  if (country_combobox) {
    auto* model = static_cast<ui::SimpleComboboxModel*>(
        country_combobox->GetModel());
    model->UpdateItemList(BuildCountryItems(profiles));
    country_combobox->SetEnabled(has_profiles && !busy &&
                                 state != VpnRouteUiState::kConnected);
    std::optional<size_t> selected_index;
    for (size_t i = 0; i < profiles.size(); ++i) {
      if (profiles[i].route_id == selected_route_id) {
        selected_index = i;
        break;
      }
    }
    country_combobox->SetSelectedIndex(selected_index);
  }
  if (connect_button) {
    connect_button->SetVisible(state != VpnRouteUiState::kConnected);
    connect_button->SetEnabled(has_profiles && !busy &&
                               state != VpnRouteUiState::kUnavailable);
  }
  if (disconnect_button) {
    disconnect_button->SetVisible(state == VpnRouteUiState::kConnected);
    disconnect_button->SetEnabled(state == VpnRouteUiState::kConnected);
  }
  if (retry_button) {
    retry_button->SetVisible(state == VpnRouteUiState::kError);
    retry_button->SetEnabled(state == VpnRouteUiState::kError && has_profiles);
  }
  if (remove_button) {
    remove_button->SetVisible(has_profiles);
    remove_button->SetEnabled(!busy &&
                              state != VpnRouteUiState::kConnected);
  }
}

}  // namespace brave
