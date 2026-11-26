// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_BROWSER_UI_VIEWS_TOOLBAR_VPN_ROUTE_BUBBLE_H_
#define BRAVE_BROWSER_UI_VIEWS_TOOLBAR_VPN_ROUTE_BUBBLE_H_

#include <memory>
#include <string>
#include <vector>

#include "base/functional/callback.h"
#include "brave/browser/ui/vpn_route/vpn_route_ui_model.h"

namespace views {
class BubbleDialogModelHost;
class Button;
class Combobox;
class Label;
class View;
}  // namespace views

namespace brave {

inline constexpr int kVpnRouteStatusViewId = 15360;
inline constexpr int kVpnRouteErrorViewId = 15361;
inline constexpr int kVpnRouteCountryViewId = 15362;
inline constexpr int kVpnRouteConnectViewId = 15363;
inline constexpr int kVpnRouteDisconnectViewId = 15364;
inline constexpr int kVpnRouteRetryViewId = 15365;
inline constexpr int kVpnRouteRemoveViewId = 15366;
inline constexpr int kVpnRouteAccountViewId = 15367;
inline constexpr int kVpnRouteNewCountryViewId = 15368;
inline constexpr int kVpnRouteProvisionViewId = 15369;

std::unique_ptr<views::BubbleDialogModelHost> ShowVpnRouteBubble(
    views::View* anchor,
    const std::vector<VpnRouteProfileChoice>& profiles,
    base::RepeatingClosure country_changed,
    base::RepeatingClosure connect,
    base::RepeatingClosure disconnect,
    base::RepeatingClosure retry,
    base::RepeatingClosure remove_profile,
    base::RepeatingClosure provision_profile);

std::string GetVpnRouteProvisionCountryCode(size_t index);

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
    views::Button* remove_button);

}  // namespace brave

#endif  // BRAVE_BROWSER_UI_VIEWS_TOOLBAR_VPN_ROUTE_BUBBLE_H_
