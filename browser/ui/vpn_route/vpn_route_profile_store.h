// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#ifndef BRAVE_BROWSER_UI_VPN_ROUTE_VPN_ROUTE_PROFILE_STORE_H_
#define BRAVE_BROWSER_UI_VPN_ROUTE_VPN_ROUTE_PROFILE_STORE_H_

#include <string>
#include <vector>

#include "base/functional/callback.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/memory/weak_ptr.h"
#include "brave/browser/ui/vpn_route/vpn_route_ui_model.h"

class PrefRegistrySimple;
class PrefService;

namespace os_crypt_async {
class OSCryptAsync;
class Encryptor;
}  // namespace os_crypt_async

namespace brave {

namespace vpn_route_profile_error {
inline constexpr char kStorageUnavailable[] =
    "vpn_route_profile.storage_unavailable";
inline constexpr char kStorageRead[] = "vpn_route_profile.storage_read";
inline constexpr char kProfileInvalid[] = "vpn_route_profile.invalid";
inline constexpr char kProfileWrite[] = "vpn_route_profile.write";
inline constexpr char kOperationInProgress[] =
    "vpn_route_profile.operation_in_progress";
}  // namespace vpn_route_profile_error

// Stores the complete profile catalog as one OSCrypt-encrypted, base64-encoded
// profile-pref value. The serialized provider configuration is never written
// to a plaintext pref or exposed by the profile-choice UI.
class VpnRouteProfileStore {
 public:
  using ResultCallback =
      base::OnceCallback<void(bool, std::vector<VpnRouteProfile>, std::string)>;

  static constexpr char kEncryptedProfilesPref[] =
      "brave.vpn_route.encrypted_profiles";

  static void RegisterProfilePrefs(PrefRegistrySimple* registry);

  VpnRouteProfileStore(PrefService* prefs, os_crypt_async::OSCryptAsync* crypt);
  ~VpnRouteProfileStore();

  VpnRouteProfileStore(const VpnRouteProfileStore&) = delete;
  VpnRouteProfileStore& operator=(const VpnRouteProfileStore&) = delete;

  void Load(ResultCallback callback);
  void SaveProfile(VpnRouteProfile profile, ResultCallback callback);
  void RemoveProfile(std::string route_id, ResultCallback callback);

 private:
  void OnLoadEncryptor(ResultCallback callback,
                       scoped_refptr<os_crypt_async::Encryptor> encryptor);
  void OnMutationLoaded(VpnRouteProfile profile,
                        std::string route_id,
                        bool remove,
                        ResultCallback callback,
                        bool success,
                        std::vector<VpnRouteProfile> profiles,
                        std::string error);
  void Persist(std::vector<VpnRouteProfile> profiles,
               ResultCallback callback);
  void OnPersistEncryptor(std::vector<VpnRouteProfile> profiles,
                          ResultCallback callback,
                          scoped_refptr<os_crypt_async::Encryptor> encryptor);
  void OnMutationComplete(ResultCallback callback,
                          bool success,
                          std::vector<VpnRouteProfile> profiles,
                          std::string error);
  void Complete(ResultCallback callback,
                bool success,
                std::vector<VpnRouteProfile> profiles,
                std::string error);

  const raw_ptr<PrefService> prefs_;
  const raw_ptr<os_crypt_async::OSCryptAsync> crypt_;
  bool mutation_in_progress_ = false;
  base::WeakPtrFactory<VpnRouteProfileStore> weak_factory_{this};
};

}  // namespace brave

#endif  // BRAVE_BROWSER_UI_VPN_ROUTE_VPN_ROUTE_PROFILE_STORE_H_
