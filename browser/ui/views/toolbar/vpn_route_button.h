// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_BROWSER_UI_VIEWS_TOOLBAR_VPN_ROUTE_BUTTON_H_
#define BRAVE_BROWSER_UI_VIEWS_TOOLBAR_VPN_ROUTE_BUTTON_H_

#include <memory>
#include <string>
#include <vector>

#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "brave/browser/ui/vpn_route/browser_context_vpn_route_client.h"
#include "brave/browser/ui/vpn_route/vpn_route_profile_store.h"
#include "brave/browser/ui/vpn_route/vpn_route_ui_model.h"
#include "chrome/browser/ui/views/toolbar/toolbar_button.h"
#include "ui/base/metadata/metadata_header_macros.h"
#include "ui/views/widget/widget.h"

namespace ui {
class SimpleComboboxModel;
}  // namespace ui

namespace views {
class BubbleDialogModelHost;
class Button;
class Combobox;
class Label;
class Textfield;
class Widget;
}  // namespace views

class BrowserWindowInterface;

namespace brave {

class VpnRouteButton : public ToolbarButton {
  METADATA_HEADER(VpnRouteButton, ToolbarButton)
 public:
  explicit VpnRouteButton(BrowserWindowInterface* browser);
  ~VpnRouteButton() override;

  VpnRouteButton(const VpnRouteButton&) = delete;
  VpnRouteButton& operator=(const VpnRouteButton&) = delete;

  void SetWebContents(content::WebContents* web_contents);

 private:
  void ButtonPressed();
  void OnProfilesLoaded(bool success,
                        std::vector<VpnRouteProfile> profiles,
                        std::string error);
  void OnStateChanged(VpnRouteUiState state, const std::string& error);
  void ShowBubble();
  void OnBubbleClosing(views::Widget::ClosedReason);
  void RefreshBubble();
  void OnCountrySelected();
  void OnConnectPressed();
  void OnDisconnectPressed();
  void OnRetryPressed();
  void OnRemoveProfilePressed();
  void OnRemoveProfileRouteState(std::string route_id,
                                 content::VpnRouteState state);
  void OnProvisionProfilePressed();
  void OnMullvadProfileCreated(bool success,
                               std::string profile_or_error);
  void OnMullvadProfileStored(bool success,
                              std::vector<VpnRouteProfile> profiles,
                              std::string error);

  VpnRouteProfileStore profile_store_;
  BrowserContextVpnRouteClient client_;
  VpnRouteUiModel model_;
  std::unique_ptr<views::Widget> bubble_widget_;
  std::string profile_store_error_;
  bool profile_operation_in_progress_ = false;
  raw_ptr<views::Label> status_label_ = nullptr;
  raw_ptr<views::Label> error_label_ = nullptr;
  raw_ptr<views::Combobox> country_combobox_ = nullptr;
  raw_ptr<views::Button> connect_button_ = nullptr;
  raw_ptr<views::Button> disconnect_button_ = nullptr;
  raw_ptr<views::Button> retry_button_ = nullptr;
  raw_ptr<views::Button> remove_button_ = nullptr;
  raw_ptr<views::Textfield> account_field_ = nullptr;
  raw_ptr<views::Combobox> new_country_combobox_ = nullptr;
  raw_ptr<views::Button> provision_button_ = nullptr;
  std::string pending_country_;
  std::string pending_route_id_;
  raw_ptr<content::WebContents> pending_web_contents_ = nullptr;
  bool has_pending_web_contents_ = false;
  base::WeakPtrFactory<VpnRouteButton> weak_factory_{this};
};

}  // namespace brave

#endif  // BRAVE_BROWSER_UI_VIEWS_TOOLBAR_VPN_ROUTE_BUTTON_H_
