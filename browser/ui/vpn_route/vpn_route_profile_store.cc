// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/browser/ui/vpn_route/vpn_route_profile_store.h"

#include <algorithm>
#include <optional>
#include <utility>

#include "base/base64.h"
#include "base/check.h"
#include "base/json/json_reader.h"
#include "base/json/json_writer.h"
#include "base/values.h"
#include "components/os_crypt/async/browser/os_crypt_async.h"
#include "components/os_crypt/async/common/encryptor.h"
#include "components/prefs/pref_registry_simple.h"
#include "components/prefs/pref_service.h"

namespace brave {
namespace {

std::optional<std::string> SerializeProfiles(
    const std::vector<VpnRouteProfile>& profiles) {
  base::ListValue list;
  for (const auto& profile : profiles) {
    base::DictValue entry;
    entry.Set("route_id", profile.route_id);
    entry.Set("country_code", profile.country_code);
    entry.Set("provider_config", base::Base64Encode(profile.provider_config));
    list.Append(std::move(entry));
  }
  base::DictValue root;
  root.Set("version", 1);
  root.Set("profiles", std::move(list));
  std::string json;
  if (!base::JSONWriter::Write(base::Value(std::move(root)), &json)) {
    return std::nullopt;
  }
  return json;
}

bool ParseProfiles(const std::string& json,
                   std::vector<VpnRouteProfile>* profiles) {
  std::optional<base::Value> value =
      base::JSONReader::Read(json, base::JSON_PARSE_RFC);
  if (!value || !value->is_dict() ||
      value->GetDict().FindInt("version") != 1) {
    return false;
  }
  const base::ListValue* entries = value->GetDict().FindList("profiles");
  if (!entries) {
    return false;
  }
  std::vector<VpnRouteProfile> parsed;
  for (const auto& entry : *entries) {
    if (!entry.is_dict()) {
      return false;
    }
    const std::string* route_id = entry.GetDict().FindString("route_id");
    const std::string* country_code =
        entry.GetDict().FindString("country_code");
    const std::string* encoded_config =
        entry.GetDict().FindString("provider_config");
    if (!route_id || route_id->empty() || !country_code ||
        country_code->empty() || !encoded_config ||
        std::ranges::any_of(parsed, [&route_id](const auto& profile) {
          return profile.route_id == *route_id;
        })) {
      return false;
    }
    std::string provider_config;
    if (!base::Base64Decode(*encoded_config, &provider_config) ||
        provider_config.empty()) {
      return false;
    }
    parsed.push_back({*route_id, *country_code, std::move(provider_config)});
  }
  *profiles = std::move(parsed);
  return true;
}

}  // namespace

// static
void VpnRouteProfileStore::RegisterProfilePrefs(PrefRegistrySimple* registry) {
  registry->RegisterStringPref(kEncryptedProfilesPref, "");
}

VpnRouteProfileStore::VpnRouteProfileStore(
    PrefService* prefs,
    os_crypt_async::OSCryptAsync* crypt)
    : prefs_(prefs), crypt_(crypt) {
  CHECK(prefs_);
}

VpnRouteProfileStore::~VpnRouteProfileStore() = default;

void VpnRouteProfileStore::Load(ResultCallback callback) {
  if (!crypt_) {
    Complete(std::move(callback), false, {},
             vpn_route_profile_error::kStorageUnavailable);
    return;
  }
  crypt_->GetInstance(base::BindOnce(&VpnRouteProfileStore::OnLoadEncryptor,
                                    weak_factory_.GetWeakPtr(),
                                    std::move(callback)));
}

void VpnRouteProfileStore::SaveProfile(VpnRouteProfile profile,
                                       ResultCallback callback) {
  if (mutation_in_progress_) {
    Complete(std::move(callback), false, {},
             vpn_route_profile_error::kOperationInProgress);
    return;
  }
  mutation_in_progress_ = true;
  Load(base::BindOnce(&VpnRouteProfileStore::OnMutationLoaded,
                      weak_factory_.GetWeakPtr(), std::move(profile),
                      std::string(), false, std::move(callback)));
}

void VpnRouteProfileStore::RemoveProfile(std::string route_id,
                                         ResultCallback callback) {
  if (mutation_in_progress_) {
    Complete(std::move(callback), false, {},
             vpn_route_profile_error::kOperationInProgress);
    return;
  }
  mutation_in_progress_ = true;
  Load(base::BindOnce(&VpnRouteProfileStore::OnMutationLoaded,
                      weak_factory_.GetWeakPtr(), VpnRouteProfile(),
                      std::move(route_id), true, std::move(callback)));
}

void VpnRouteProfileStore::OnLoadEncryptor(
    ResultCallback callback,
    scoped_refptr<os_crypt_async::Encryptor> encryptor) {
  if (!encryptor || !encryptor->IsDecryptionAvailable()) {
    Complete(std::move(callback), false, {},
             vpn_route_profile_error::kStorageUnavailable);
    return;
  }
  const std::string& encoded = prefs_->GetString(kEncryptedProfilesPref);
  if (encoded.empty()) {
    Complete(std::move(callback), true, {}, {});
    return;
  }

  std::string ciphertext;
  std::string plaintext;
  std::vector<VpnRouteProfile> profiles;
  if (!base::Base64Decode(encoded, &ciphertext) ||
      !encryptor->DecryptString(ciphertext, &plaintext) ||
      !ParseProfiles(plaintext, &profiles)) {
    Complete(std::move(callback), false, {},
             vpn_route_profile_error::kStorageRead);
    return;
  }
  Complete(std::move(callback), true, std::move(profiles), {});
}

void VpnRouteProfileStore::OnMutationLoaded(
    VpnRouteProfile profile,
    std::string route_id,
    bool remove,
    ResultCallback callback,
    bool success,
    std::vector<VpnRouteProfile> profiles,
    std::string error) {
  if (!success) {
    OnMutationComplete(std::move(callback), false, {}, std::move(error));
    return;
  }

  auto it = std::ranges::find(profiles, remove ? route_id : profile.route_id,
                              &VpnRouteProfile::route_id);
  if (remove) {
    if (it != profiles.end()) {
      profiles.erase(it);
    }
  } else {
    if (profile.route_id.empty() || profile.country_code.empty() ||
        profile.provider_config.empty()) {
      OnMutationComplete(std::move(callback), false, {},
                         vpn_route_profile_error::kProfileInvalid);
      return;
    }
    if (it == profiles.end()) {
      profiles.push_back(std::move(profile));
    } else {
      *it = std::move(profile);
    }
  }
  Persist(std::move(profiles), std::move(callback));
}

void VpnRouteProfileStore::Persist(std::vector<VpnRouteProfile> profiles,
                                   ResultCallback callback) {
  if (!crypt_) {
    OnMutationComplete(std::move(callback), false, std::move(profiles),
                       vpn_route_profile_error::kStorageUnavailable);
    return;
  }
  crypt_->GetInstance(base::BindOnce(&VpnRouteProfileStore::OnPersistEncryptor,
                                    weak_factory_.GetWeakPtr(),
                                    std::move(profiles),
                                    base::BindOnce(
                                        &VpnRouteProfileStore::OnMutationComplete,
                                        weak_factory_.GetWeakPtr(),
                                        std::move(callback))));
}

void VpnRouteProfileStore::OnPersistEncryptor(
    std::vector<VpnRouteProfile> profiles,
    ResultCallback callback,
    scoped_refptr<os_crypt_async::Encryptor> encryptor) {
  if (!encryptor || !encryptor->IsEncryptionAvailable()) {
    Complete(std::move(callback), false, std::move(profiles),
             vpn_route_profile_error::kStorageUnavailable);
    return;
  }

  std::optional<std::string> plaintext = SerializeProfiles(profiles);
  if (!plaintext) {
    OnMutationComplete(std::move(callback), false, std::move(profiles),
                       vpn_route_profile_error::kProfileWrite);
    return;
  }
  std::string ciphertext;
  if (!encryptor->EncryptString(*plaintext, &ciphertext)) {
    Complete(std::move(callback), false, std::move(profiles),
             vpn_route_profile_error::kProfileWrite);
    return;
  }
  prefs_->SetString(kEncryptedProfilesPref, base::Base64Encode(ciphertext));
  Complete(std::move(callback), true, std::move(profiles), {});
}

void VpnRouteProfileStore::Complete(
    ResultCallback callback,
    bool success,
    std::vector<VpnRouteProfile> profiles,
    std::string error) {
  if (callback) {
    std::move(callback).Run(success, std::move(profiles), std::move(error));
  }
}

void VpnRouteProfileStore::OnMutationComplete(
    ResultCallback callback,
    bool success,
    std::vector<VpnRouteProfile> profiles,
    std::string error) {
  mutation_in_progress_ = false;
  Complete(std::move(callback), success, std::move(profiles), std::move(error));
}

}  // namespace brave
