// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "brave/content/browser/vpn_route/vpn_route_navigation_throttle.h"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "base/functional/bind.h"
#include "base/memory/raw_ptr.h"
#include "base/synchronization/waitable_event.h"
#include "base/test/bind.h"
#include "base/test/scoped_feature_list.h"
#include "base/test/task_environment.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/threading/thread_restrictions.h"
#include "brave/content/browser/vpn_route/route_manager.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_throttle.h"
#include "content/public/common/content_features.h"
#include "content/public/test/mock_navigation_handle.h"
#include "content/public/test/mock_navigation_throttle_registry.h"
#include "content/public/test/test_browser_context.h"
#include "content/public/test/test_renderer_host.h"
#include "content/public/test/web_contents_tester.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "url/gurl.h"

namespace content::vpn_route {
namespace {

class VpnRouteNavigationThrottleTest : public RenderViewHostTestHarness {
 public:
  VpnRouteNavigationThrottleTest()
      : RenderViewHostTestHarness(
            base::test::TaskEnvironment::TimeSource::MOCK_TIME) {}
};

class MutableMockNavigationHandle final : public MockNavigationHandle {
 public:
  explicit MutableMockNavigationHandle(WebContents* web_contents)
      : MockNavigationHandle(web_contents), web_contents_(web_contents) {}

  WebContents* GetWebContents() override { return web_contents_; }
  FrameTreeNodeId GetFrameTreeNodeId() override {
    return frame_alive_ ? MockNavigationHandle::GetFrameTreeNodeId()
                        : FrameTreeNodeId();
  }

  void SetWebContents(WebContents* web_contents) {
    web_contents_ = web_contents;
  }
  void SetFrameAlive(bool frame_alive) { frame_alive_ = frame_alive; }

 private:
  raw_ptr<WebContents> web_contents_;
  bool frame_alive_ = true;
};

class ReadyTunnelBackend final : public TunnelBackend {
 public:
  ReadyTunnelBackend(base::WaitableEvent* connect_started = nullptr,
                     base::WaitableEvent* continue_connect = nullptr)
      : connect_started_(connect_started),
        continue_connect_(continue_connect) {}

  bool Connect(const RouteProfile&,
               std::string* tunnel_handle,
               std::string*) override {
    if (connect_started_) {
      connect_started_->Signal();
      base::ScopedAllowBaseSyncPrimitivesForTesting allow_wait;
      continue_connect_->Wait();
    }
    *tunnel_handle = "fake-tunnel";
    return true;
  }
  bool Disconnect(std::string_view, std::string*) override { return true; }

 private:
  raw_ptr<base::WaitableEvent> connect_started_ = nullptr;
  raw_ptr<base::WaitableEvent> continue_connect_ = nullptr;
};

class ReadyRouteGateway final : public RouteGateway {
 public:
  bool Start(std::string_view,
             const RouteProfile&,
             std::string_view,
             GatewayConfig* config,
             std::string*) override {
    config->proxy_rules = "socks5://127.0.0.1:1080";
    config->remote_dns = true;
    return true;
  }
  bool VerifyReadiness(std::string_view,
                       const RouteProfile&,
                       std::string_view,
                       const GatewayConfig&,
                       std::string*) override {
    return true;
  }
  bool Stop(std::string_view, std::string*) override { return true; }
};

class ReadyLeakProtection final : public LeakProtection {
 public:
  bool BlockRoute(std::string_view, std::string*) override { return true; }
  bool BindRoute(std::string_view,
                 std::string_view,
                 std::string_view,
                 std::string*) override {
    return true;
  }
  bool AllowRoute(std::string_view, std::string*) override { return true; }
};

void IncrementCounter(int* counter) {
  ++*counter;
}

void RecordCancel(int* cancel_count,
                  NavigationThrottle::ThrottleAction* cancel_action,
                  NavigationThrottle::ThrottleCheckResult result) {
  ++*cancel_count;
  *cancel_action = result.action();
}

void ObserveDeferredThrottle(NavigationThrottle& throttle,
                             int* resume_count,
                             int* cancel_count,
                             NavigationThrottle::ThrottleAction* cancel_action) {
  throttle.set_resume_callback_for_testing(
      base::BindRepeating(&IncrementCounter, resume_count));
  throttle.set_cancel_deferred_navigation_callback_for_testing(
      base::BindRepeating(&RecordCancel, cancel_count, cancel_action));
}

std::unique_ptr<RouteManager> CreateReadyRouteManager(
    BrowserContext* browser_context,
    ReadyTunnelBackend& tunnel,
    ReadyRouteGateway& gateway,
    ReadyLeakProtection& leak_protection) {
  auto manager = std::make_unique<RouteManager>(
      tunnel, gateway, leak_protection,
      reinterpret_cast<std::uintptr_t>(browser_context));
  std::string error;
  CHECK(manager->StartRoute({"north", "SE", "fake-profile"}, &error)) << error;
  return manager;
}

TEST_F(VpnRouteNavigationThrottleTest, AssignedTabStartWaitsForReadiness) {
  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::DEFER);
}

TEST_F(VpnRouteNavigationThrottleTest,
       RedirectIntoHostOverrideWaitsForReadinessBeforeNextRequest) {
  browser_context()->SetVpnDestinationRoute("vpn.example.test", "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://ordinary.example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::PROCEED);
  handle.set_url(GURL("https://vpn.example.test/"));
  EXPECT_EQ(registry.throttles().back()->WillRedirectRequest().action(),
            NavigationThrottle::DEFER);
}

TEST_F(VpnRouteNavigationThrottleTest,
       RoutePolicyAlsoBlocksNoLoaderCommitAndOrdinaryTabsProceed) {
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://ordinary.example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::PROCEED);

  browser_context()->AssignVpnRouteToTab(
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue(),
      "north");
  EXPECT_EQ(
      registry.throttles().back()->WillCommitWithoutUrlLoader().action(),
      NavigationThrottle::DEFER);
}

TEST_F(VpnRouteNavigationThrottleTest,
       AssignedRouteWithoutPublishedGatewayDefers) {
  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::DEFER);
}

TEST_F(VpnRouteNavigationThrottleTest,
       PublishedReadyGatewayAllowsAssignedRoute) {
  base::test::ScopedFeatureList feature_list;
  feature_list.InitAndEnableFeature(features::kPerTabVpnRoutingDev);

  ReadyTunnelBackend tunnel;
  ReadyRouteGateway gateway;
  ReadyLeakProtection leak_protection;
  const std::uintptr_t scope =
      reinterpret_cast<std::uintptr_t>(browser_context());
  RouteManager manager(tunnel, gateway, leak_protection, scope);
  std::string error;
  ASSERT_TRUE(manager.StartRoute({"north", "SE", "fake-profile"}, &error))
      << error;

  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);

  ASSERT_EQ(registry.throttles().size(), 1u);
  EXPECT_EQ(registry.throttles().back()->WillStartRequest().action(),
            NavigationThrottle::PROCEED);
}

TEST_F(VpnRouteNavigationThrottleTest,
       AsyncReadinessPublicationResumesExactlyOnce) {
  base::test::ScopedFeatureList feature_list;
  feature_list.InitAndEnableFeature(features::kPerTabVpnRoutingDev);

  base::WaitableEvent connect_started(
      base::WaitableEvent::ResetPolicy::MANUAL,
      base::WaitableEvent::InitialState::NOT_SIGNALED);
  base::WaitableEvent continue_connect(
      base::WaitableEvent::ResetPolicy::MANUAL,
      base::WaitableEvent::InitialState::NOT_SIGNALED);
  base::WaitableEvent route_started(
      base::WaitableEvent::ResetPolicy::MANUAL,
      base::WaitableEvent::InitialState::NOT_SIGNALED);
  ReadyTunnelBackend tunnel(&connect_started, &continue_connect);
  ReadyRouteGateway gateway;
  ReadyLeakProtection leak_protection;
  const std::uintptr_t scope =
      reinterpret_cast<std::uintptr_t>(browser_context());
  RouteManager manager(tunnel, gateway, leak_protection, scope);
  bool start_succeeded = false;
  std::string start_error;
  base::ThreadPool::PostTask(
      FROM_HERE, {base::MayBlock()},
      base::BindLambdaForTesting([&]() {
        start_succeeded =
            manager.StartRoute({"north", "SE", "fake-profile"}, &start_error);
        route_started.Signal();
      }));
  ASSERT_TRUE(connect_started.TimedWait(base::Seconds(5)));

  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);
  ASSERT_EQ(registry.throttles().size(), 1u);

  int resume_count = 0;
  int cancel_count = 0;
  auto cancel_action = NavigationThrottle::PROCEED;
  NavigationThrottle& throttle = *registry.throttles().back();
  ObserveDeferredThrottle(throttle, &resume_count, &cancel_count,
                          &cancel_action);
  EXPECT_EQ(throttle.WillStartRequest().action(), NavigationThrottle::DEFER);

  continue_connect.Signal();
  ASSERT_TRUE(route_started.TimedWait(base::Seconds(5))) << start_error;
  ASSERT_TRUE(start_succeeded) << start_error;
  task_environment()->FastForwardBy(base::Milliseconds(50));
  EXPECT_EQ(resume_count, 1);
  EXPECT_EQ(cancel_count, 0);

  task_environment()->FastForwardBy(base::Seconds(1));
  EXPECT_EQ(resume_count, 1);
  EXPECT_EQ(cancel_count, 0);
}

TEST_F(VpnRouteNavigationThrottleTest,
       DeferredNavigationTimesOutWithCancelAndNeverProceedsDirectly) {
  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);
  ASSERT_EQ(registry.throttles().size(), 1u);

  int resume_count = 0;
  int cancel_count = 0;
  auto cancel_action = NavigationThrottle::PROCEED;
  NavigationThrottle& throttle = *registry.throttles().back();
  ObserveDeferredThrottle(throttle, &resume_count, &cancel_count,
                          &cancel_action);
  ASSERT_EQ(throttle.WillStartRequest().action(), NavigationThrottle::DEFER);

  task_environment()->FastForwardBy(
      VpnRouteNavigationThrottle::kDefaultReadinessTimeout);
  EXPECT_EQ(resume_count, 0);
  EXPECT_EQ(cancel_count, 1);
  EXPECT_EQ(cancel_action, NavigationThrottle::CANCEL);
  task_environment()->FastForwardBy(base::Seconds(1));
  EXPECT_EQ(cancel_count, 1);
  EXPECT_EQ(resume_count, 0);
}

TEST_F(VpnRouteNavigationThrottleTest,
       RouteReassignmentWhileDeferredCancelsOriginalRoute) {
  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);
  NavigationThrottle& throttle = *registry.throttles().back();
  int resume_count = 0;
  int cancel_count = 0;
  auto cancel_action = NavigationThrottle::PROCEED;
  ObserveDeferredThrottle(throttle, &resume_count, &cancel_count,
                          &cancel_action);
  ASSERT_EQ(throttle.WillStartRequest().action(), NavigationThrottle::DEFER);

  browser_context()->AssignVpnRouteToTab(root_id, "south");
  task_environment()->FastForwardBy(base::Milliseconds(50));
  EXPECT_EQ(resume_count, 0);
  EXPECT_EQ(cancel_count, 1);
  EXPECT_EQ(cancel_action, NavigationThrottle::CANCEL);
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                root_id, "example.test", /*is_top_level=*/true),
            "south");
}

TEST_F(VpnRouteNavigationThrottleTest,
       DeferredNavigationCancelsIfFrameOrWebContentsDisappears) {
  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");

  for (bool destroy_frame : {true, false}) {
    SCOPED_TRACE(destroy_frame ? "frame disappeared" : "context disappeared");
    MutableMockNavigationHandle handle(web_contents());
    handle.set_url(GURL("https://example.test/"));
    MockNavigationThrottleRegistry registry(
        &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
    VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);
    NavigationThrottle& throttle = *registry.throttles().back();
    int resume_count = 0;
    int cancel_count = 0;
    auto cancel_action = NavigationThrottle::PROCEED;
    ObserveDeferredThrottle(throttle, &resume_count, &cancel_count,
                            &cancel_action);
    ASSERT_EQ(throttle.WillStartRequest().action(), NavigationThrottle::DEFER);

    if (destroy_frame) {
      handle.SetFrameAlive(false);
    } else {
      handle.SetWebContents(nullptr);
    }
    task_environment()->FastForwardBy(base::Milliseconds(50));
    EXPECT_EQ(resume_count, 0);
    EXPECT_EQ(cancel_count, 1);
    EXPECT_EQ(cancel_action, NavigationThrottle::CANCEL);
  }
}

TEST_F(VpnRouteNavigationThrottleTest,
       SameRouteReadyInDifferentBrowserContextDoesNotResume) {
  base::test::ScopedFeatureList feature_list;
  feature_list.InitAndEnableFeature(features::kPerTabVpnRoutingDev);
  content::TestBrowserContext other_context;
  auto other_contents =
      content::WebContentsTester::CreateTestWebContents(&other_context,
                                                        /*site_instance=*/nullptr);
  ReadyTunnelBackend tunnel;
  ReadyRouteGateway gateway;
  ReadyLeakProtection leak_protection;
  auto other_manager = CreateReadyRouteManager(
      &other_context, tunnel, gateway, leak_protection);

  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MutableMockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);
  NavigationThrottle& throttle = *registry.throttles().back();
  int resume_count = 0;
  int cancel_count = 0;
  auto cancel_action = NavigationThrottle::PROCEED;
  ObserveDeferredThrottle(throttle, &resume_count, &cancel_count,
                          &cancel_action);
  ASSERT_EQ(throttle.WillStartRequest().action(), NavigationThrottle::DEFER);

  handle.SetWebContents(other_contents.get());
  task_environment()->FastForwardBy(base::Milliseconds(50));
  EXPECT_EQ(resume_count, 0);
  EXPECT_EQ(cancel_count, 1);
  EXPECT_EQ(cancel_action, NavigationThrottle::CANCEL);
}

TEST_F(VpnRouteNavigationThrottleTest,
       DestroyingDeferredThrottleStopsItsTimer) {
  const int root_id =
      web_contents()->GetPrimaryMainFrame()
          ->GetFrameTreeNodeId()
          .GetUnsafeValue();
  browser_context()->AssignVpnRouteToTab(root_id, "north");
  MockNavigationHandle handle(web_contents());
  handle.set_url(GURL("https://example.test/"));
  MockNavigationThrottleRegistry registry(
      &handle, MockNavigationThrottleRegistry::RegistrationMode::kHold);
  VpnRouteNavigationThrottle::MaybeCreateAndAdd(registry);
  auto* throttle = registry.throttles().back().get();
  int resume_count = 0;
  int cancel_count = 0;
  auto cancel_action = NavigationThrottle::PROCEED;
  ObserveDeferredThrottle(*throttle, &resume_count, &cancel_count,
                          &cancel_action);
  ASSERT_EQ(throttle->WillStartRequest().action(), NavigationThrottle::DEFER);

  registry.throttles().clear();
  task_environment()->FastForwardBy(
      VpnRouteNavigationThrottle::kDefaultReadinessTimeout);
  EXPECT_EQ(resume_count, 0);
  EXPECT_EQ(cancel_count, 0);
}

}  // namespace
}  // namespace content::vpn_route
