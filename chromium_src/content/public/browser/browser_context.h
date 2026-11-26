/* Copyright (c) 2020 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef BRAVE_CHROMIUM_SRC_CONTENT_PUBLIC_BROWSER_BROWSER_CONTEXT_H_
#define BRAVE_CHROMIUM_SRC_CONTENT_PUBLIC_BROWSER_BROWSER_CONTEXT_H_

#include <string>
#include <optional>

#include "base/functional/callback_forward.h"
#include "base/files/file_path.h"

namespace content {
namespace vpn_route {
struct RouteProfile;
}  // namespace vpn_route

enum class VpnRouteState {
  kBlocked,
  kConnecting,
  kReady,
  kFailed,
};

using VpnRouteCompletionCallback =
    base::OnceCallback<void(bool success, std::string error)>;
using VpnRouteStateCallback =
    base::OnceCallback<void(VpnRouteState state)>;
}  // namespace content

#define IsOffTheRecord                \
  IsTor() const;                      \
  virtual bool IsAIChatAgent() const; \
  void StartVpnRoute(vpn_route::RouteProfile profile, \
                     VpnRouteCompletionCallback callback); \
  void StartVpnRoute(std::string route_id, \
                     std::string country_code, \
                     std::string provider_config, \
                     VpnRouteCompletionCallback callback); \
  void CreateMullvadVpnRouteProfile(std::string account_number, \
                                    std::string country_code, \
                                    VpnRouteCompletionCallback callback); \
  void StopVpnRoute(std::string route_id, \
                    VpnRouteCompletionCallback callback); \
  void GetVpnRouteState(std::string route_id, \
                        VpnRouteStateCallback callback); \
  void AssignVpnRouteToTab(int root_frame_tree_node_id, \
                           std::string route_id); \
  void ClearVpnRouteFromTab(int root_frame_tree_node_id); \
  std::optional<std::string> GetVpnRouteAssignmentForTab( \
      int root_frame_tree_node_id) const; \
  void SetVpnDestinationRoute(std::string host, std::string route_id); \
  std::optional<std::string> GetVpnRouteForNavigation( \
      int root_frame_tree_node_id, const std::string& host, \
      bool is_top_level) const; \
  bool IsVpnRouteReadyForNavigation(const std::string& route_id) const; \
  std::optional<std::string> GetVpnRoutePartitionNameForNavigation( \
      int root_frame_tree_node_id, const std::string& host, \
      bool is_top_level); \
  bool IsVpnRoutePartitionPath(const base::FilePath& relative_path) const; \
  std::optional<std::string> GetVpnRouteForPartitionPath( \
      const base::FilePath& relative_path) const; \
  virtual bool IsOffTheRecord
#include <content/public/browser/browser_context.h>  // IWYU pragma: export

#include <optional>
#undef IsOffTheRecord

#include <string>

#include "components/services/storage/public/mojom/blob_storage_context.mojom.h"
#include "content/common/content_export.h"
#include "mojo/public/cpp/bindings/pending_receiver.h"

namespace content {

class WebContents;
class SessionStorageNamespaceHandle;
class StoragePartition;

CONTENT_EXPORT mojo::PendingRemote<storage::mojom::BlobStorageContext>
GetRemoteBlobStorageContextFor(BrowserContext* browser_context);

CONTENT_EXPORT scoped_refptr<content::SessionStorageNamespaceHandle>
CreateSessionStorageNamespace(
    content::StoragePartition* partition,
    const std::string& namespace_id,
    std::optional<std::string> clone_from_namespace_id);

CONTENT_EXPORT std::string GetSessionStorageNamespaceId(WebContents*);

}  // namespace content

#endif  // BRAVE_CHROMIUM_SRC_CONTENT_PUBLIC_BROWSER_BROWSER_CONTEXT_H_
