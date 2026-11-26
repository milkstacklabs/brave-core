// Copyright 2026 The Brave Authors. All rights reserved.
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this file,
// You can obtain one at https://mozilla.org/MPL/2.0/.

#include "brave/browser/ui/vpn_route/vpn_route_profile_store.h"

#include <memory>
#include <string>
#include <vector>

#include "base/test/test_future.h"
#include "components/os_crypt/async/browser/os_crypt_async.h"
#include "components/os_crypt/async/browser/test_utils.h"
#include "components/prefs/testing_pref_service.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace brave {
namespace {

TEST(VpnRouteProfileStoreTest, EncryptsPersistsLoadsAndRemovesProfiles) {
  TestingPrefServiceSimple prefs;
  VpnRouteProfileStore::RegisterProfilePrefs(prefs.registry());
  auto crypt =
      os_crypt_async::GetTestOSCryptAsyncForTesting(/*is_sync_for_unittests=*/true);
  VpnRouteProfileStore store(&prefs, crypt.get());

  base::test::TestFuture<bool, std::vector<VpnRouteProfile>, std::string>
      save_future;
  store.SaveProfile({"route-se", "SE", "private-key-material"},
                    save_future.GetCallback());
  ASSERT_TRUE(save_future.Get<0>()) << save_future.Get<2>();
  ASSERT_EQ(save_future.Get<1>().size(), 1u);

  const std::string stored =
      prefs.GetString(VpnRouteProfileStore::kEncryptedProfilesPref);
  EXPECT_FALSE(stored.empty());
  EXPECT_EQ(stored.find("private-key-material"), std::string::npos);

  base::test::TestFuture<bool, std::vector<VpnRouteProfile>, std::string>
      load_future;
  store.Load(load_future.GetCallback());
  ASSERT_TRUE(load_future.Get<0>()) << load_future.Get<2>();
  ASSERT_EQ(load_future.Get<1>().size(), 1u);
  EXPECT_EQ(load_future.Get<1>()[0].route_id, "route-se");
  EXPECT_EQ(load_future.Get<1>()[0].country_code, "SE");
  EXPECT_EQ(load_future.Get<1>()[0].provider_config, "private-key-material");

  base::test::TestFuture<bool, std::vector<VpnRouteProfile>, std::string>
      remove_future;
  store.RemoveProfile("route-se", remove_future.GetCallback());
  ASSERT_TRUE(remove_future.Get<0>()) << remove_future.Get<2>();
  EXPECT_TRUE(remove_future.Get<1>().empty());
}

TEST(VpnRouteProfileStoreTest, RejectsInvalidProvisionedProfile) {
  TestingPrefServiceSimple prefs;
  VpnRouteProfileStore::RegisterProfilePrefs(prefs.registry());
  auto crypt =
      os_crypt_async::GetTestOSCryptAsyncForTesting(/*is_sync_for_unittests=*/true);
  VpnRouteProfileStore store(&prefs, crypt.get());

  base::test::TestFuture<bool, std::vector<VpnRouteProfile>, std::string>
      future;
  store.SaveProfile({"route-se", "SE", ""}, future.GetCallback());

  EXPECT_FALSE(future.Get<0>());
  EXPECT_TRUE(prefs.GetString(VpnRouteProfileStore::kEncryptedProfilesPref)
                  .empty());
}

}  // namespace
}  // namespace brave
