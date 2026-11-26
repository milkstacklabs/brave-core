// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "chrome/test/base/in_process_browser_test.h"

#include "base/run_loop.h"
#include "brave/content/browser/vpn_route/route_manager.h"
#include "chrome/browser/ui/browser.h"
#include "chrome/browser/ui/browser_commands.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/test/base/ui_test_utils.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/common/referrer.h"
#include "content/public/browser/storage_partition_config.h"
#include "content/public/test/browser_test.h"
#include "content/public/test/browser_test_utils.h"
#include "content/public/test/test_utils.h"
#include "content/public/common/content_switches.h"
#include "net/dns/mock_host_resolver.h"
#include "net/test/embedded_test_server/embedded_test_server.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "ui/base/page_transition_types.h"
#include "url/gurl.h"

namespace {

class VpnRouteLifecycleBrowserTest : public InProcessBrowserTest {
 public:
  VpnRouteLifecycleBrowserTest() = default;

  void SetUpCommandLine(base::CommandLine* command_line) override {
    InProcessBrowserTest::SetUpCommandLine(command_line);
    command_line->AppendSwitch(switches::kSitePerProcess);
  }

  void SetUpOnMainThread() override {
    host_resolver()->AddRule("*", "127.0.0.1");
    ASSERT_TRUE(embedded_test_server()->Start());
  }

 protected:
  content::WebContents* contents() {
    return browser()->tab_strip_model()->GetActiveWebContents();
  }

  int RootFrameTreeNodeId(content::WebContents* web_contents) {
    return web_contents->GetPrimaryMainFrame()
        ->GetFrameTreeNodeId()
        .GetUnsafeValue();
  }

  content::BrowserContext* browser_context() {
    return browser()->profile();
  }
};

IN_PROC_BROWSER_TEST_F(VpnRouteLifecycleBrowserTest,
                       OrdinaryNavigationKeepsDefaultStoragePartition) {
  const GURL url = embedded_test_server()->GetURL("ordinary.test", "/title1.html");
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), url));

  const content::StoragePartitionConfig& config =
      contents()->GetPrimaryMainFrame()
          ->GetSiteInstance()
          ->GetSecurityPrincipal()
          .GetStoragePartitionConfig();
  EXPECT_EQ(config,
            content::StoragePartitionConfig::CreateDefault(browser_context()));
  EXPECT_FALSE(browser_context()->GetVpnRouteForNavigation(
      RootFrameTreeNodeId(contents()), "ordinary.test",
      /*is_top_level=*/true));
}

IN_PROC_BROWSER_TEST_F(VpnRouteLifecycleBrowserTest,
                       RouteIdentitySurvivesSiteInstanceAndSubframeChanges) {
  const GURL first_url =
      embedded_test_server()->GetURL("a.test", "/title1.html");
  const GURL second_url =
      embedded_test_server()->GetURL("b.test", "/title2.html");
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), first_url));

  content::WebContents* web_contents = contents();
  const int root_id = RootFrameTreeNodeId(web_contents);
  const auto first_site_instance =
      web_contents->GetPrimaryMainFrame()->GetSiteInstance();

  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), second_url));
  ASSERT_EQ(RootFrameTreeNodeId(web_contents), root_id);
  EXPECT_NE(web_contents->GetPrimaryMainFrame()->GetSiteInstance(),
            first_site_instance);

  const GURL subframe_url =
      embedded_test_server()->GetURL("c.test", "/title1.html");
  EXPECT_TRUE(content::EvalJs(web_contents, content::JsReplace(R"(
    new Promise(resolve => {
      const frame = document.createElement('iframe');
      frame.onload = () => resolve(true);
      frame.src = $1;
      document.body.appendChild(frame);
    })",
                                             subframe_url.spec()))
                  .ExtractBool());
  content::RenderFrameHost* child =
      web_contents->GetPrimaryMainFrame()->child_at(0);
  ASSERT_TRUE(child);
  EXPECT_NE(child->GetSiteInstance(),
            web_contents->GetPrimaryMainFrame()->GetSiteInstance());

  browser_context()->AssignVpnRouteToTab(root_id, "route-north");
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                root_id, "b.test", /*is_top_level=*/true),
            "route-north");
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                root_id, child->GetLastCommittedURL().host(),
                /*is_top_level=*/false),
            "route-north");
}

IN_PROC_BROWSER_TEST_F(VpnRouteLifecycleBrowserTest,
                       ReassignmentUsesNewPerTabPartitionAndCloseClearsRoute) {
  ASSERT_TRUE(ui_test_utils::NavigateToURL(
      browser(), embedded_test_server()->GetURL("a.test", "/title1.html")));
  content::WebContents* first_tab = contents();
  const int first_root_id = RootFrameTreeNodeId(first_tab);
  browser_context()->AssignVpnRouteToTab(first_root_id, "route-north");
  const std::string first_partition =
      *browser_context()->GetVpnRoutePartitionNameForNavigation(
          first_root_id, "a.test", /*is_top_level=*/true);

  chrome::AddTabAt(browser(), GURL("about:blank"), -1, true);
  content::WebContents* second_tab = contents();
  const int second_root_id = RootFrameTreeNodeId(second_tab);
  browser_context()->AssignVpnRouteToTab(second_root_id, "route-south");
  const std::string second_partition =
      *browser_context()->GetVpnRoutePartitionNameForNavigation(
          second_root_id, "a.test", /*is_top_level=*/true);

  EXPECT_NE(first_partition, second_partition);
  EXPECT_NE(
      content::StoragePartitionConfig::Create(
          browser_context(), content::vpn_route::kVpnRoutePartitionDomain,
          first_partition, /*in_memory=*/true),
      content::StoragePartitionConfig::Create(
          browser_context(), content::vpn_route::kVpnRoutePartitionDomain,
          second_partition, /*in_memory=*/true));

  browser_context()->AssignVpnRouteToTab(first_root_id, "route-south");
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                first_root_id, "a.test", /*is_top_level=*/true),
            "route-south");
  const std::string reassigned_partition =
      *browser_context()->GetVpnRoutePartitionNameForNavigation(
          first_root_id, "a.test", /*is_top_level=*/true);
  EXPECT_NE(first_partition, reassigned_partition);

  const int first_index = browser()->tab_strip_model()->GetIndexOfWebContents(
      first_tab);
  ASSERT_NE(first_index, -1);
  browser()->tab_strip_model()->CloseWebContentsAt(
      first_index, TabCloseTypes::CLOSE_NONE);
  base::RunLoop().RunUntilIdle();
  EXPECT_FALSE(browser_context()->GetVpnRouteForNavigation(
      first_root_id, "a.test", /*is_top_level=*/true));
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                second_root_id, "a.test", /*is_top_level=*/true),
            "route-south");
}

IN_PROC_BROWSER_TEST_F(VpnRouteLifecycleBrowserTest,
                       RouteHistoryRedirectAndBfcacheRemainFailClosed) {
  const GURL first_url =
      embedded_test_server()->GetURL("a.test", "/title1.html");
  const GURL second_url =
      embedded_test_server()->GetURL("b.test", "/title2.html");
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), first_url));
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), second_url));

  content::WebContents* web_contents = contents();
  const int root_id = RootFrameTreeNodeId(web_contents);
  browser_context()->AssignVpnRouteToTab(root_id, "route-unready");

  content::TestNavigationObserver history_observer(web_contents);
  web_contents->GetController().GoBack();
  history_observer.Wait();
  EXPECT_FALSE(history_observer.last_navigation_succeeded());
  EXPECT_EQ(web_contents->GetLastCommittedURL(), second_url);
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                root_id, "a.test", /*is_top_level=*/true),
            "route-unready");

  browser_context()->ClearVpnRouteFromTab(root_id);
  browser_context()->SetVpnDestinationRoute("routed.test", "route-unready");
  const GURL redirect_url = embedded_test_server()->GetURL(
      "a.test", "/server-redirect?http://routed.test/title1.html");
  content::TestNavigationObserver redirect_observer(web_contents);
  web_contents->GetController().LoadURL(
      redirect_url, content::Referrer(), ui::PAGE_TRANSITION_LINK,
      std::string());
  redirect_observer.Wait();
  EXPECT_FALSE(redirect_observer.last_navigation_succeeded());
  EXPECT_EQ(web_contents->GetLastCommittedURL(), second_url);
}

}  // namespace
