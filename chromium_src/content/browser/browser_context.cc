/* Copyright (c) 2020 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "content/public/browser/browser_context.h"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "base/check.h"
#include "base/check_op.h"
#include "base/functional/bind.h"
#include "base/containers/span.h"
#include "base/files/file_path.h"
#include "base/functional/callback_helpers.h"
#include "base/location.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/weak_ptr.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/task/single_thread_task_runner.h"
#include "base/time/time.h"
#include "brave/components/ai_chat/core/common/buildflags/buildflags.h"
#include "brave/content/browser/vpn_route/browser_context_route_owner.h"
#include "brave/content/browser/vpn_route/route_manager.h"
#include "crypto/hash.h"
#include "content/browser/blob_storage/chrome_blob_storage_context.h"
#include "content/browser/dom_storage/dom_storage_context_wrapper.h"
#include "content/browser/dom_storage/session_storage_namespace_handle_impl.h"
#include "content/browser/renderer_host/frame_tree_node.h"
#include "content/browser/renderer_host/navigation_controller_impl.h"
#include "content/browser/renderer_host/render_view_host_delegate.h"
#include "content/browser/site_instance_impl.h"
#include "content/public/browser/back_forward_cache.h"
#include "content/public/browser/render_view_host.h"
#include "content/public/browser/session_storage_namespace_handle.h"
#include "content/public/browser/storage_partition_config.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/web_contents.h"
#include "content/public/browser/browser_thread.h"
#include "content/public/browser/web_contents_observer.h"
#include "services/network/public/mojom/cookie_manager.mojom.h"

namespace content {
namespace {

const int kVpnRouteOwnerUserDataKey = 0;
constexpr size_t kStoragePartitionNameHashBytes = 6;

class VpnRouteOwnerData;

class VpnRouteTabObserver final : public WebContentsObserver {
 public:
  VpnRouteTabObserver(WebContents* web_contents,
                      base::WeakPtr<VpnRouteOwnerData> owner_data,
                      int root_frame_tree_node_id);
  ~VpnRouteTabObserver() override = default;

  void WebContentsDestroyed() override;

 private:
  base::WeakPtr<VpnRouteOwnerData> owner_data_;
  const int root_frame_tree_node_id_;
};

base::FilePath GetVpnRoutePartitionDomainPath() {
  return base::FilePath(FILE_PATH_LITERAL("Storage"))
      .Append(FILE_PATH_LITERAL("ext"))
      .AppendASCII(vpn_route::kVpnRoutePartitionDomain);
}

std::string GetVpnRoutePartitionName(int root_frame_tree_node_id,
                                     std::string_view route_id) {
  return base::StrCat({"tab-", base::NumberToString(root_frame_tree_node_id),
                       "-route-", route_id});
}

base::FilePath GetVpnRoutePartitionPath(int root_frame_tree_node_id,
                                        std::string_view route_id) {
  const auto hash =
      crypto::hash::Sha256(GetVpnRoutePartitionName(root_frame_tree_node_id,
                                                     route_id));
  const auto truncated_hash =
      base::span(hash).first<kStoragePartitionNameHashBytes>();
  return GetVpnRoutePartitionDomainPath().AppendASCII(
      base::HexEncode(truncated_hash));
}

void FlushTabBackForwardCache(BrowserContext* browser_context,
                              int root_frame_tree_node_id) {
  FrameTreeNode* node = FrameTreeNode::GloballyFindByID(
      FrameTreeNodeId(root_frame_tree_node_id));
  if (!node) {
    return;
  }
  WebContents* web_contents =
      WebContents::FromRenderFrameHost(node->current_frame_host());
  if (web_contents && web_contents->GetBrowserContext() == browser_context) {
    web_contents->GetController().GetBackForwardCache().Flush();
  }
}

class VpnRouteOwnerData final : public base::SupportsUserData::Data {
 public:
  explicit VpnRouteOwnerData(BrowserContext* browser_context)
      : browser_context_(browser_context),
        owner_(reinterpret_cast<std::uintptr_t>(browser_context)) {}
  ~VpnRouteOwnerData() override;

  vpn_route::BrowserContextRouteOwner& owner() { return owner_; }
  std::map<int, std::string>& tab_routes() { return tab_routes_; }
  std::map<std::string, std::string, std::less<>>& destination_routes() {
    return destination_routes_;
  }
  const std::map<int, std::string>& tab_routes() const { return tab_routes_; }
  const std::map<std::string, std::string, std::less<>>& destination_routes()
      const {
    return destination_routes_;
  }
  void ObserveTab(WebContents* web_contents, int root_frame_tree_node_id) {
    if (web_contents && !tab_observers_.contains(root_frame_tree_node_id)) {
      tab_observers_.emplace(
          root_frame_tree_node_id,
          std::make_unique<VpnRouteTabObserver>(
              web_contents, weak_factory_.GetWeakPtr(),
              root_frame_tree_node_id));
    }
  }
  void ClearRouteForTab(int root_frame_tree_node_id) {
    auto route = tab_routes_.find(root_frame_tree_node_id);
    if (route != tab_routes_.end()) {
      const std::string partition_name =
          GetVpnRoutePartitionName(root_frame_tree_node_id, route->second);
      const StoragePartitionConfig config = StoragePartitionConfig::Create(
          browser_context_, vpn_route::kVpnRoutePartitionDomain,
          partition_name, /*in_memory=*/true);
      if (StoragePartition* partition =
              browser_context_->GetStoragePartition(config,
                                                    /*can_create=*/false)) {
        partition->ClearData(
            StoragePartition::REMOVE_DATA_MASK_ALL,
            /*filter_builder=*/nullptr,
            /*storage_key_policy_matcher=*/{},
            /*cookie_deletion_filter=*/
            network::mojom::CookieDeletionFilter::New(),
            /*perform_storage_cleanup=*/true, base::Time(),
            base::Time::Max(), base::DoNothing());
      }
      tab_routes_.erase(route);
    }
  }
  std::optional<std::string> GetRouteForTab(int root_frame_tree_node_id) const {
    auto route = tab_routes_.find(root_frame_tree_node_id);
    return route == tab_routes_.end()
               ? std::nullopt
               : std::make_optional(route->second);
  }
  bool AssignRouteToTab(int root_frame_tree_node_id, std::string route_id) {
    auto current = tab_routes_.find(root_frame_tree_node_id);
    if (current != tab_routes_.end() && current->second == route_id) {
      return false;
    }
    if (current != tab_routes_.end()) {
      ClearRouteForTab(root_frame_tree_node_id);
    }
    tab_routes_[root_frame_tree_node_id] = std::move(route_id);
    return true;
  }
  void OnTabDestroyed(int root_frame_tree_node_id) {
    ClearRouteForTab(root_frame_tree_node_id);
    tab_observers_.erase(root_frame_tree_node_id);
  }
  base::WeakPtr<VpnRouteOwnerData> GetWeakPtr() {
    return weak_factory_.GetWeakPtr();
  }

 private:
  raw_ptr<BrowserContext> browser_context_;
  vpn_route::BrowserContextRouteOwner owner_;
  // Policies are browser-owned and accessed only on the UI sequence.
  std::map<int, std::string> tab_routes_;
  std::map<std::string, std::string, std::less<>> destination_routes_;
  std::map<int, std::unique_ptr<VpnRouteTabObserver>> tab_observers_;
  base::WeakPtrFactory<VpnRouteOwnerData> weak_factory_{this};
};

VpnRouteTabObserver::VpnRouteTabObserver(
    WebContents* web_contents,
    base::WeakPtr<VpnRouteOwnerData> owner_data,
    int root_frame_tree_node_id)
    : WebContentsObserver(web_contents),
      owner_data_(std::move(owner_data)),
      root_frame_tree_node_id_(root_frame_tree_node_id) {}

void VpnRouteTabObserver::WebContentsDestroyed() {
  base::SingleThreadTaskRunner::GetCurrentDefault()->PostTask(
      FROM_HERE,
      base::BindOnce(&VpnRouteOwnerData::OnTabDestroyed, owner_data_,
                     root_frame_tree_node_id_));
  Observe(nullptr);
}

VpnRouteOwnerData::~VpnRouteOwnerData() = default;

vpn_route::BrowserContextRouteOwner& GetVpnRouteOwner(
    BrowserContext* browser_context) {
  auto* owner_data = static_cast<VpnRouteOwnerData*>(
      browser_context->GetUserData(&kVpnRouteOwnerUserDataKey));
  if (!owner_data) {
    browser_context->SetUserData(
        &kVpnRouteOwnerUserDataKey,
        std::make_unique<VpnRouteOwnerData>(
            browser_context));
    owner_data = static_cast<VpnRouteOwnerData*>(
        browser_context->GetUserData(&kVpnRouteOwnerUserDataKey));
  }
  return owner_data->owner();
}

}  // namespace

mojo::PendingRemote<storage::mojom::BlobStorageContext>
GetRemoteBlobStorageContextFor(BrowserContext* browser_context) {
  return content::ChromeBlobStorageContext::GetRemoteFor(browser_context);
}

scoped_refptr<content::SessionStorageNamespaceHandle>
CreateSessionStorageNamespace(
    content::StoragePartition* partition,
    const std::string& namespace_id,
    std::optional<std::string> clone_from_namespace_id) {
  content::DOMStorageContextWrapper* context_wrapper =
      static_cast<content::DOMStorageContextWrapper*>(
          partition->GetDOMStorageContext());

  if (clone_from_namespace_id) {
    return content::SessionStorageNamespaceHandleImpl::CloneFrom(
        context_wrapper, namespace_id, clone_from_namespace_id.value(), true);
  } else {
    return content::SessionStorageNamespaceHandleImpl::Create(context_wrapper,
                                                              namespace_id);
  }
}

std::string GetSessionStorageNamespaceId(WebContents* web_contents) {
  SiteInstanceImpl* site_instance_impl =
      static_cast<SiteInstanceImpl*>(web_contents->GetSiteInstance());
  DCHECK(site_instance_impl);

  return static_cast<NavigationControllerImpl&>(web_contents->GetController())
      .GetSessionStorageNamespace(site_instance_impl->GetSecurityPrincipal()
                                      .GetStoragePartitionConfig())
      ->id();
}

}  // namespace content

namespace content {

void BrowserContext::StartVpnRoute(
    vpn_route::RouteProfile profile,
    VpnRouteCompletionCallback callback) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  CHECK(callback);
  GetVpnRouteOwner(this).StartRoute(std::move(profile), std::move(callback));
}

void BrowserContext::StartVpnRoute(
    std::string route_id,
    std::string country_code,
    std::string provider_config,
    VpnRouteCompletionCallback callback) {
  StartVpnRoute(vpn_route::RouteProfile{std::move(route_id),
                                        std::move(country_code),
                                        std::move(provider_config)},
                std::move(callback));
}

void BrowserContext::CreateMullvadVpnRouteProfile(
    std::string account_number,
    std::string country_code,
    VpnRouteCompletionCallback callback) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  CHECK(callback);
  GetVpnRouteOwner(this).CreateMullvadProfile(
      std::move(account_number), std::move(country_code),
      std::move(callback));
}

void BrowserContext::StopVpnRoute(
    std::string route_id,
    VpnRouteCompletionCallback callback) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  CHECK(callback);
  GetVpnRouteOwner(this).StopRoute(std::move(route_id), std::move(callback));
}

void BrowserContext::GetVpnRouteState(
    std::string route_id,
    VpnRouteStateCallback callback) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  CHECK(callback);
  GetVpnRouteOwner(this).GetRouteState(
      std::move(route_id),
      base::BindOnce(
          [](VpnRouteStateCallback callback, vpn_route::RouteState state) {
            VpnRouteState public_state = VpnRouteState::kBlocked;
            switch (state) {
              case vpn_route::RouteState::kBlocked:
                public_state = VpnRouteState::kBlocked;
                break;
              case vpn_route::RouteState::kConnecting:
                public_state = VpnRouteState::kConnecting;
                break;
              case vpn_route::RouteState::kReady:
                public_state = VpnRouteState::kReady;
                break;
              case vpn_route::RouteState::kFailed:
                public_state = VpnRouteState::kFailed;
                break;
            }
            std::move(callback).Run(public_state);
          },
          std::move(callback)));
}

void BrowserContext::AssignVpnRouteToTab(int root_frame_tree_node_id,
                                         std::string route_id) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  CHECK_NE(root_frame_tree_node_id, -1);
  CHECK(!route_id.empty());
  auto* data = static_cast<VpnRouteOwnerData*>(
      GetUserData(&kVpnRouteOwnerUserDataKey));
  if (!data) {
    GetVpnRouteOwner(this);
    data = static_cast<VpnRouteOwnerData*>(
        GetUserData(&kVpnRouteOwnerUserDataKey));
  }
  const bool route_changed =
      data->AssignRouteToTab(root_frame_tree_node_id, std::move(route_id));
  if (route_changed) {
    FlushTabBackForwardCache(this, root_frame_tree_node_id);
  }
  if (FrameTreeNode* node =
          FrameTreeNode::GloballyFindByID(
              FrameTreeNodeId(root_frame_tree_node_id))) {
    WebContents* web_contents =
        WebContents::FromRenderFrameHost(node->current_frame_host());
    if (web_contents && web_contents->GetBrowserContext() == this) {
      data->ObserveTab(web_contents, root_frame_tree_node_id);
    }
  }
}

void BrowserContext::ClearVpnRouteFromTab(int root_frame_tree_node_id) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  auto* data = static_cast<VpnRouteOwnerData*>(
      GetUserData(&kVpnRouteOwnerUserDataKey));
  if (data) {
    const bool had_route =
        data->tab_routes().contains(root_frame_tree_node_id);
    data->ClearRouteForTab(root_frame_tree_node_id);
    if (had_route) {
      FlushTabBackForwardCache(this, root_frame_tree_node_id);
    }
  }
}

std::optional<std::string> BrowserContext::GetVpnRouteAssignmentForTab(
    int root_frame_tree_node_id) const {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  const auto* data = static_cast<const VpnRouteOwnerData*>(
      GetUserData(&kVpnRouteOwnerUserDataKey));
  return data ? data->GetRouteForTab(root_frame_tree_node_id) : std::nullopt;
}

void BrowserContext::SetVpnDestinationRoute(std::string host,
                                            std::string route_id) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  CHECK(!host.empty());
  auto* data = static_cast<VpnRouteOwnerData*>(
      GetUserData(&kVpnRouteOwnerUserDataKey));
  if (!data) {
    GetVpnRouteOwner(this);
    data = static_cast<VpnRouteOwnerData*>(
        GetUserData(&kVpnRouteOwnerUserDataKey));
  }
  if (route_id.empty()) {
    data->destination_routes().erase(host);
    return;
  }
  data->destination_routes()[std::move(host)] = std::move(route_id);
}

std::optional<std::string> BrowserContext::GetVpnRouteForNavigation(
    int root_frame_tree_node_id,
    const std::string& host,
    bool is_top_level) const {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  const auto* data = static_cast<const VpnRouteOwnerData*>(
      GetUserData(&kVpnRouteOwnerUserDataKey));
  if (!data) {
    return std::nullopt;
  }
  // An established tab assignment is the route identity for that tab. A
  // host-specific rule may select a route on an unassigned tab, but must not
  // silently switch a tab that already has a route identity.
  auto tab = data->tab_routes().find(root_frame_tree_node_id);
  if (tab != data->tab_routes().end()) {
    return tab->second;
  }
  if (is_top_level) {
    auto destination = data->destination_routes().find(host);
    if (destination != data->destination_routes().end()) {
      return destination->second;
    }
  }
  return std::nullopt;
}

bool BrowserContext::IsVpnRouteReadyForNavigation(
    const std::string& route_id) const {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  return vpn_route::RouteManager::GetReadyGatewayForNetworkContext(
             reinterpret_cast<std::uintptr_t>(this), route_id)
      .has_value();
}

std::optional<std::string>
BrowserContext::GetVpnRoutePartitionNameForNavigation(
    int root_frame_tree_node_id,
    const std::string& host,
    bool is_top_level) {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  std::optional<std::string> route =
      GetVpnRouteForNavigation(root_frame_tree_node_id, host, is_top_level);
  if (!route) {
    return std::nullopt;
  }
  auto* data = static_cast<VpnRouteOwnerData*>(
      GetUserData(&kVpnRouteOwnerUserDataKey));
  CHECK(data);
  // Latch an exact-host selection to the tab before the first request. This
  // makes later redirects/history/process changes retain one route identity.
  const bool established_route =
      data->tab_routes().try_emplace(root_frame_tree_node_id, *route).second;
  if (established_route) {
    FlushTabBackForwardCache(this, root_frame_tree_node_id);
  }
  if (FrameTreeNode* node =
          FrameTreeNode::GloballyFindByID(
              FrameTreeNodeId(root_frame_tree_node_id))) {
    WebContents* web_contents =
        WebContents::FromRenderFrameHost(node->current_frame_host());
    if (web_contents && web_contents->GetBrowserContext() == this) {
      data->ObserveTab(web_contents, root_frame_tree_node_id);
    }
  }
  return GetVpnRoutePartitionName(root_frame_tree_node_id, *route);
}

bool BrowserContext::IsVpnRoutePartitionPath(
    const base::FilePath& relative_path) const {
  return relative_path.DirName() == GetVpnRoutePartitionDomainPath();
}

std::optional<std::string> BrowserContext::GetVpnRouteForPartitionPath(
    const base::FilePath& relative_path) const {
  DCHECK_CURRENTLY_ON(BrowserThread::UI);
  if (!IsVpnRoutePartitionPath(relative_path)) {
    return std::nullopt;
  }
  const auto* data = static_cast<const VpnRouteOwnerData*>(
      GetUserData(&kVpnRouteOwnerUserDataKey));
  if (!data) {
    return std::nullopt;
  }
  for (const auto& [tab_id, route_id] : data->tab_routes()) {
    if (GetVpnRoutePartitionPath(tab_id, route_id) == relative_path) {
      return route_id;
    }
  }
  return std::nullopt;
}

bool BrowserContext::IsTor() const {
  return false;
}

bool BrowserContext::IsAIChatAgent() const {
  NOTREACHED() << "Use Profile::IsAIChatAgent() instead";
}
}  // namespace content

#include <content/browser/browser_context.cc>
