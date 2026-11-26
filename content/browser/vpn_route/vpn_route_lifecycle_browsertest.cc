// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include "chrome/test/base/in_process_browser_test.h"

#include <atomic>
#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "build/build_config.h"
#if BUILDFLAG(IS_POSIX)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "base/containers/span.h"
#include "base/run_loop.h"
#include "base/strings/string_util.h"
#include "base/test/bind.h"
#include "base/test/scoped_feature_list.h"
#include "base/time/time.h"
#include "brave/content/browser/vpn_route/route_manager.h"
#include "brave/content/browser/vpn_route/vpn_route_network_context.h"
#include "brave/components/containers/content/browser/storage_partition_utils.h"
#include "content/public/common/content_features.h"
#include "chrome/browser/profiles/profile.h"
#include "chrome/browser/ui/browser.h"
#include "chrome/browser/ui/browser_commands.h"
#include "chrome/browser/ui/browser_tabstrip.h"
#include "chrome/browser/ui/navigator/browser_navigator_params.h"
#include "chrome/browser/ui/tabs/tab_strip_model.h"
#include "chrome/test/base/ui_test_utils.h"
#include "content/public/browser/browser_context.h"
#include "content/public/browser/navigation_controller.h"
#include "content/public/browser/render_frame_host.h"
#include "content/public/browser/render_process_host.h"
#include "content/public/browser/storage_partition.h"
#include "content/public/browser/storage_partition_config.h"
#include "content/public/browser/security_principal.h"
#include "content/public/test/browser_test.h"
#include "content/public/test/browser_test_utils.h"
#include "content/public/test/test_navigation_observer.h"
#include "content/public/common/content_switches.h"
#include "content/public/common/referrer.h"
#include "net/dns/mock_host_resolver.h"
#include "net/base/net_errors.h"
#include "net/cookies/canonical_cookie.h"
#include "net/cookies/cookie_options.h"
#include "net/cookies/cookie_partition_key_collection.h"
#include "net/cookies/cookie_util.h"
#include "net/test/embedded_test_server/embedded_test_server.h"
#include "net/test/embedded_test_server/http_request.h"
#include "net/test/embedded_test_server/http_response.h"
#include "services/network/public/mojom/network_context.mojom.h"
#include "components/proxy_config/proxy_config_dictionary.h"
#include "components/proxy_config/proxy_config_pref_names.h"
#include "components/prefs/pref_service.h"
#include "mojo/public/cpp/bindings/receiver.h"
#include "net/base/network_anonymization_key.h"
#include "net/proxy_resolution/proxy_info.h"
#include "services/network/public/mojom/cookie_manager.mojom.h"
#include "services/network/public/mojom/proxy_lookup_client.mojom.h"
#include "testing/gtest/include/gtest/gtest.h"
#include "ui/base/page_transition_types.h"
#include "url/gurl.h"

namespace {

class BrowserTestProxyLookupClient final
    : public network::mojom::ProxyLookupClient {
 public:
  void Start(const GURL& url, network::mojom::NetworkContext* context) {
    context->LookUpProxyForURL(url, net::NetworkAnonymizationKey(),
                               receiver_.BindNewPipeAndPassRemote());
  }

  void Wait() { run_loop_.Run(); }

  void OnProxyLookupComplete(
      int32_t net_error,
      const std::optional<net::ProxyInfo>& proxy_info) override {
    net_error_ = net_error;
    proxy_info_ = proxy_info;
    receiver_.reset();
    run_loop_.Quit();
  }

  int net_error() const { return net_error_; }
  const std::optional<net::ProxyInfo>& proxy_info() const {
    return proxy_info_;
  }

 private:
  mojo::Receiver<network::mojom::ProxyLookupClient> receiver_{this};
  base::RunLoop run_loop_;
  int net_error_ = net::ERR_UNEXPECTED;
  std::optional<net::ProxyInfo> proxy_info_;
};

// This fake stack is intentionally local to browser tests. It exercises the
// normal readiness publication path without claiming to establish a tunnel.
class BrowserTestTunnelBackend final : public content::vpn_route::TunnelBackend {
 public:
  bool Connect(const content::vpn_route::RouteProfile&,
               std::string* tunnel_handle,
               std::string*) override {
    *tunnel_handle = "browser-test-only";
    return true;
  }

  bool Disconnect(std::string_view, std::string*) override { return true; }
};

class BrowserTestRouteGateway final : public content::vpn_route::RouteGateway {
 public:
  explicit BrowserTestRouteGateway(
      std::string proxy_rules = "socks5://127.0.0.1:1")
      : proxy_rules_(std::move(proxy_rules)) {}

  bool Start(std::string_view,
             const content::vpn_route::RouteProfile&,
             std::string_view,
             content::vpn_route::GatewayConfig* config,
             std::string*) override {
    config->proxy_rules = proxy_rules_;
    config->remote_dns = true;
    return true;
  }

  bool VerifyReadiness(std::string_view,
                       const content::vpn_route::RouteProfile&,
                       std::string_view,
                       const content::vpn_route::GatewayConfig&,
                       std::string*) override {
    return true;
  }

  bool Stop(std::string_view, std::string*) override { return true; }

 private:
  const std::string proxy_rules_;
};

#if BUILDFLAG(IS_POSIX)
// A deliberately small test-only SOCKS5 CONNECT proxy. It forwards one HTTP
// request to the embedded origin and records both proxy and forwarding events.
class BrowserTestSocks5Server {
 public:
  explicit BrowserTestSocks5Server(uint16_t origin_port)
      : origin_port_(origin_port) {}

  ~BrowserTestSocks5Server() { Stop(); }

  bool Start() {
    listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0)
      return false;
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = 0;
    if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&address),
             sizeof(address)) != 0 ||
        listen(listen_fd_, 4) != 0) {
      Stop();
      return false;
    }
    socklen_t address_size = sizeof(address);
    if (getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&address),
                    &address_size) != 0) {
      Stop();
      return false;
    }
    port_ = ntohs(address.sin_port);
    server_thread_ = std::thread([this] { AcceptLoop(); });
    return true;
  }

  void Stop() {
    stopping_.store(true);
    if (listen_fd_ >= 0) {
      shutdown(listen_fd_, SHUT_RDWR);
      close(listen_fd_);
    }
    if (server_thread_.joinable())
      server_thread_.join();
    listen_fd_ = -1;
  }

  uint16_t port() const { return port_; }
  int connections() const { return connections_.load(); }
  int forwarded_requests() const { return forwarded_requests_.load(); }

 private:
  static bool ReadExact(int fd, base::span<uint8_t> bytes) {
    size_t read_size = 0;
    while (read_size < bytes.size()) {
      auto remaining = bytes.subspan(read_size);
      ssize_t result = recv(fd, remaining.data(), remaining.size(), 0);
      if (result <= 0)
        return false;
      read_size += static_cast<size_t>(result);
    }
    return true;
  }

  static bool WriteAll(int fd, std::string_view data) {
    size_t written = 0;
    while (written < data.size()) {
      std::string_view remaining = data.substr(written);
      ssize_t result =
          send(fd, remaining.data(), remaining.size(), MSG_NOSIGNAL);
      if (result <= 0)
        return false;
      written += static_cast<size_t>(result);
    }
    return true;
  }

  void AcceptLoop() {
    while (!stopping_.load()) {
      int client = accept(listen_fd_, nullptr, nullptr);
      if (client < 0) {
        if (stopping_.load())
          return;
        continue;
      }
      connections_.fetch_add(1);
      HandleConnection(client);
      close(client);
    }
  }

  void HandleConnection(int client) {
    uint8_t greeting[2];
    if (!ReadExact(client, greeting) || greeting[0] != 5)
      return;
    std::vector<uint8_t> methods(greeting[1]);
    if (!ReadExact(client, methods) ||
        !WriteAll(client, std::string_view("\x05\x00", 2))) {
      return;
    }

    uint8_t request[4];
    if (!ReadExact(client, request) || request[0] != 5 ||
        request[1] != 1) {
      return;
    }
    size_t address_size = 0;
    switch (request[3]) {
      case 1:
        address_size = 4;
        break;
      case 3: {
        std::array<uint8_t, 1> domain_size;
        if (!ReadExact(client, domain_size))
          return;
        address_size = domain_size[0];
        break;
      }
      case 4:
        address_size = 16;
        break;
      default:
        return;
    }
    std::vector<uint8_t> destination(address_size + 2);
    if (!ReadExact(client, destination))
      return;

    int origin = socket(AF_INET, SOCK_STREAM, 0);
    if (origin < 0)
      return;
    sockaddr_in origin_address = {};
    origin_address.sin_family = AF_INET;
    origin_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    origin_address.sin_port = htons(origin_port_);
    if (connect(origin, reinterpret_cast<sockaddr*>(&origin_address),
                sizeof(origin_address)) != 0) {
      close(origin);
      return;
    }
    constexpr std::string_view kConnectSuccess("\x05\x00\x00\x01"
                                                "\x7f\x00\x00\x01\x00\x00",
                                                10);
    if (!WriteAll(client, kConnectSuccess)) {
      close(origin);
      return;
    }

    std::string request_data;
    std::array<char, 4096> buffer;
    while (request_data.find("\r\n\r\n") == std::string::npos) {
      ssize_t size = recv(client, buffer.data(), buffer.size(), 0);
      if (size <= 0) {
        close(origin);
        return;
      }
      request_data.append(buffer.data(), static_cast<size_t>(size));
    }
    if (!WriteAll(origin, request_data)) {
      close(origin);
      return;
    }
    const size_t request_line_end = request_data.find("\r\n");
    if (request_data.substr(0, request_line_end)
            .find("/vpn-route-socks5") != std::string::npos) {
      forwarded_requests_.fetch_add(1);
    }

    while (true) {
      ssize_t size = recv(origin, buffer.data(), buffer.size(), 0);
      if (size <= 0)
        break;
      if (!WriteAll(client,
                    std::string_view(buffer.data(), static_cast<size_t>(size)))) {
        break;
      }
    }
    close(origin);
  }

  const uint16_t origin_port_;
  int listen_fd_ = -1;
  uint16_t port_ = 0;
  std::atomic<bool> stopping_{false};
  std::atomic<int> connections_{0};
  std::atomic<int> forwarded_requests_{0};
  std::thread server_thread_;
};
#endif  // BUILDFLAG(IS_POSIX)

class BrowserTestLeakProtection final
    : public content::vpn_route::LeakProtection {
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

void SetPartitionCookie(content::BrowserContext* browser_context,
                        const content::StoragePartitionConfig& config,
                        const GURL& url,
                        const std::string& cookie_line) {
  auto cookie = net::CanonicalCookie::CreateForTesting(
      url, cookie_line, base::Time::Now(), net::CookieSourceType::kOther);
  ASSERT_TRUE(cookie);
  net::CookieOptions options;
  options.set_same_site_cookie_context(
      net::CookieOptions::SameSiteCookieContext::MakeInclusive());
  base::RunLoop run_loop;
  browser_context->GetStoragePartition(config)
      ->GetCookieManagerForBrowserProcess()
      ->SetCanonicalCookie(
          *cookie, url, options,
          base::BindLambdaForTesting(
              [&](net::CookieAccessResult) { run_loop.Quit(); }));
  run_loop.Run();
}

std::string GetPartitionCookies(content::BrowserContext* browser_context,
                                const content::StoragePartitionConfig& config,
                                const GURL& url) {
  net::CookieOptions options;
  options.set_same_site_cookie_context(
      net::CookieOptions::SameSiteCookieContext::MakeInclusive());
  net::CookieList cookies;
  base::RunLoop run_loop;
  browser_context->GetStoragePartition(config)
      ->GetCookieManagerForBrowserProcess()
      ->GetCookieList(
          url, options, net::CookiePartitionKeyCollection(),
          base::BindLambdaForTesting(
              [&](const net::CookieAccessResultList& cookie_list,
                  const net::CookieAccessResultList&) {
                cookies = net::cookie_util::StripAccessResults(cookie_list);
                run_loop.Quit();
              }));
  run_loop.Run();
  return net::CanonicalCookie::BuildCookieLine(cookies);
}

class VpnRouteLifecycleBrowserTest : public InProcessBrowserTest {
 public:
  VpnRouteLifecycleBrowserTest() = default;

  void SetUpCommandLine(base::CommandLine* command_line) override {
    InProcessBrowserTest::SetUpCommandLine(command_line);
    command_line->AppendSwitch(switches::kSitePerProcess);
  }

  void SetUpOnMainThread() override {
    host_resolver()->AddRule("*", "127.0.0.1");
    embedded_test_server()->RegisterRequestHandler(base::BindRepeating(
        [](std::atomic<int>* origin_requests,
           const net::test_server::HttpRequest& request)
            -> std::unique_ptr<net::test_server::HttpResponse> {
          if (!base::StartsWith(request.relative_url, "/vpn-route-proxy") &&
              !base::StartsWith(request.relative_url, "/vpn-route-socks5")) {
            return nullptr;
          }
          ++*origin_requests;
          auto response =
              std::make_unique<net::test_server::BasicHttpResponse>();
          response->set_code(net::HTTP_OK);
          response->set_content("<title>origin</title>");
          response->set_content_type("text/html");
          response->AddCustomHeader("Connection", "close");
          return response;
        },
        base::Unretained(&origin_requests_)));
    ASSERT_TRUE(embedded_test_server()->Start());
  }

 protected:
  void StartTestReadyRoute(
      std::string proxy_rules = "socks5://127.0.0.1:1") {
    tunnel_backend_ = std::make_unique<BrowserTestTunnelBackend>();
    route_gateway_ =
        std::make_unique<BrowserTestRouteGateway>(std::move(proxy_rules));
    leak_protection_ = std::make_unique<BrowserTestLeakProtection>();
    route_manager_ = std::make_unique<content::vpn_route::RouteManager>(
        *tunnel_backend_, *route_gateway_, *leak_protection_,
        reinterpret_cast<std::uintptr_t>(browser_context()));
    std::string error;
    ASSERT_TRUE(route_manager_->StartRoute(
        {.route_id = "browser-test-route",
         .country_code = "ZZ",
         .provider_config = "browser-test-only"},
        &error))
        << error;
    ASSERT_EQ(route_manager_->GetState("browser-test-route"),
              content::vpn_route::RouteState::kReady);
    ASSERT_TRUE(browser_context()->IsVpnRouteReadyForNavigation(
        "browser-test-route"));
  }

  content::WebContents* contents() {
    return browser()->tab_strip_model()->GetActiveWebContents();
  }

  int RootFrameTreeNodeId(content::WebContents* web_contents) {
    return web_contents->GetPrimaryMainFrame()
        ->GetFrameTreeNodeId()
        .GetUnsafeValue();
  }

  content::BrowserContext* browser_context() {
    return browser()->GetProfile();
  }

  int origin_requests() const { return origin_requests_.load(); }

 private:
  std::atomic<int> origin_requests_{0};
  std::unique_ptr<BrowserTestTunnelBackend> tunnel_backend_;
  std::unique_ptr<BrowserTestRouteGateway> route_gateway_;
  std::unique_ptr<BrowserTestLeakProtection> leak_protection_;
  std::unique_ptr<content::vpn_route::RouteManager> route_manager_;
};

class VpnRouteReadyBrowserTest : public VpnRouteLifecycleBrowserTest {
 protected:
  void SetUp() override {
    scoped_feature_list_.InitAndEnableFeature(
        features::kPerTabVpnRoutingDev);
    VpnRouteLifecycleBrowserTest::SetUp();
  }

 private:
  base::test::ScopedFeatureList scoped_feature_list_;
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

IN_PROC_BROWSER_TEST_F(VpnRouteReadyBrowserTest,
                       ReadyRouteBlocksExplicitFixedPartitionConflict) {
  StartTestReadyRoute();
  const GURL initial_url =
      embedded_test_server()->GetURL("fixed.test", "/title1.html");
  const auto fixed_partition = content::StoragePartitionConfig::Create(
      browser_context(), containers::kContainersStoragePartitionDomain,
      "container-7",
      /*in_memory=*/true);

  NavigateParams params(browser(), initial_url, ui::PAGE_TRANSITION_LINK);
  params.disposition = ui::mojom::WindowOpenDisposition::kNewForegroundTab;
  params.storage_partition_config = fixed_partition;
  ui_test_utils::NavigateToURL(&params);

  content::WebContents* fixed_contents =
      browser()->tab_strip_model()->GetActiveWebContents();
  ASSERT_EQ(fixed_contents->GetLastCommittedURL(), initial_url);
  EXPECT_EQ(fixed_contents->GetPrimaryMainFrame()
                ->GetSiteInstance()
                ->GetSecurityPrincipal()
                .GetStoragePartitionConfig(),
            fixed_partition);
  BrowserTestProxyLookupClient fixed_proxy_lookup;
  fixed_proxy_lookup.Start(
      initial_url,
      browser_context()->GetStoragePartition(fixed_partition)
          ->GetNetworkContext());
  fixed_proxy_lookup.Wait();
  ASSERT_EQ(fixed_proxy_lookup.net_error(), net::OK);
  ASSERT_TRUE(fixed_proxy_lookup.proxy_info());
  EXPECT_NE(fixed_proxy_lookup.proxy_info()->ToDebugString(),
            "SOCKS5 127.0.0.1:1");
  const int fixed_root_id = RootFrameTreeNodeId(fixed_contents);

  browser_context()->SetVpnDestinationRoute("fixed.test",
                                             "browser-test-route");
  ASSERT_EQ(browser_context()->GetVpnRouteForNavigation(
                fixed_root_id, "fixed.test", /*is_top_level=*/true),
            "browser-test-route");
  ASSERT_TRUE(browser_context()->IsVpnRouteReadyForNavigation(
      "browser-test-route"));

  const GURL conflicting_url =
      embedded_test_server()->GetURL("fixed.test", "/vpn-route-proxy-fixed");
  content::TestNavigationObserver navigation_observer(fixed_contents);
  fixed_contents->GetController().LoadURL(
      conflicting_url, content::Referrer(), ui::PAGE_TRANSITION_TYPED,
      std::string());
  navigation_observer.Wait();
  EXPECT_FALSE(navigation_observer.last_navigation_succeeded());
  EXPECT_NE(fixed_contents->GetLastCommittedURL(), conflicting_url);
  EXPECT_EQ(fixed_contents->GetLastCommittedURL(), initial_url);
  EXPECT_EQ(origin_requests(), 0);
}

IN_PROC_BROWSER_TEST_F(VpnRouteReadyBrowserTest,
                       RouteBoundNavigationDoesNotUseProfileProxyContext) {
  std::atomic<int> first_proxy_requests{0};
  std::atomic<int> updated_proxy_requests{0};
  std::atomic<int> first_proxy_routed_requests{0};
  std::atomic<int> updated_proxy_routed_requests{0};
  net::test_server::EmbeddedTestServer first_proxy(
      net::test_server::EmbeddedTestServer::TYPE_HTTP);
  net::test_server::EmbeddedTestServer updated_proxy(
      net::test_server::EmbeddedTestServer::TYPE_HTTP);
  auto register_proxy_handler = [](net::test_server::EmbeddedTestServer* proxy,
                                   std::atomic<int>* requests,
                                   std::atomic<int>* routed_requests) {
    proxy->RegisterRequestHandler(base::BindRepeating(
        [](std::atomic<int>* request_count,
           std::atomic<int>* routed_request_count,
           const net::test_server::HttpRequest& request)
            -> std::unique_ptr<net::test_server::HttpResponse> {
          ++*request_count;
          if (request.relative_url.find("/vpn-route-proxy-routed") !=
              std::string::npos) {
            ++*routed_request_count;
          }
          auto response =
              std::make_unique<net::test_server::BasicHttpResponse>();
          response->set_code(net::HTTP_OK);
          response->set_content("<title>profile-proxy</title>");
          response->set_content_type("text/html");
          return response;
        },
        base::Unretained(requests), base::Unretained(routed_requests)));
  };
  register_proxy_handler(&first_proxy, &first_proxy_requests,
                         &first_proxy_routed_requests);
  register_proxy_handler(&updated_proxy, &updated_proxy_requests,
                         &updated_proxy_routed_requests);
  ASSERT_TRUE(first_proxy.Start());
  ASSERT_TRUE(updated_proxy.Start());

  browser()->GetProfile()->GetPrefs()->SetDict(
      proxy_config::prefs::kProxy,
      ProxyConfigDictionary::CreateFixedServers(
          first_proxy.host_port_pair().ToString(), std::string()));
  const GURL target =
      embedded_test_server()->GetURL("proxy-target.test",
                                     "/vpn-route-proxy-target");
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), target));
  EXPECT_GT(first_proxy_requests.load(), 0);
  StartTestReadyRoute();
  content::WebContents* routed_contents = contents();
  const int route_tab_id = RootFrameTreeNodeId(routed_contents);
  browser_context()->AssignVpnRouteToTab(route_tab_id, "browser-test-route");
  ASSERT_TRUE(
      browser_context()->IsVpnRouteReadyForNavigation("browser-test-route"));
  ASSERT_EQ(browser_context()->GetVpnRouteForNavigation(
                route_tab_id, "proxy-target.test", /*is_top_level=*/true),
            "browser-test-route");
  const GURL first_routed_url = embedded_test_server()->GetURL(
      "proxy-target.test", "/vpn-route-proxy-routed");
  const int proxy_a_routed_hits_before_route =
      first_proxy_routed_requests.load();
  content::TestNavigationObserver first_route_observer(routed_contents);
  routed_contents->GetController().LoadURL(
      first_routed_url, content::Referrer(), ui::PAGE_TRANSITION_TYPED,
      std::string());
  first_route_observer.Wait();
  EXPECT_FALSE(first_route_observer.last_navigation_succeeded());
  EXPECT_TRUE(first_route_observer.last_net_error_code() ==
                  net::ERR_PROXY_CONNECTION_FAILED ||
              first_route_observer.last_net_error_code() ==
                  net::ERR_SOCKS_CONNECTION_FAILED);
  EXPECT_EQ(first_proxy_routed_requests.load(),
            proxy_a_routed_hits_before_route);
  EXPECT_EQ(origin_requests(), 0);

  const auto route_partition_name =
      browser_context()->GetVpnRoutePartitionNameForNavigation(
          route_tab_id, "proxy-target.test", /*is_top_level=*/true);
  ASSERT_TRUE(route_partition_name);
  ASSERT_TRUE(browser_context()->IsVpnRouteReadyForNavigation(
      "browser-test-route"));
  const auto route_config = content::StoragePartitionConfig::Create(
      browser_context(), content::vpn_route::kVpnRoutePartitionDomain,
      *route_partition_name, /*in_memory=*/true);
  BrowserTestProxyLookupClient route_proxy_lookup;
  route_proxy_lookup.Start(
      first_routed_url,
      browser_context()->GetStoragePartition(route_config)->GetNetworkContext());
  route_proxy_lookup.Wait();
  ASSERT_EQ(route_proxy_lookup.net_error(), net::OK);
  ASSERT_TRUE(route_proxy_lookup.proxy_info());
  EXPECT_EQ(route_proxy_lookup.proxy_info()->ToDebugString(),
            "SOCKS5 127.0.0.1:1");

  // Update the profile proxy, then prove a new ordinary tab follows it while
  // the route partition remains bound to its test-only unreachable SOCKS5
  // endpoint.
  browser()->GetProfile()->GetPrefs()->SetDict(
      proxy_config::prefs::kProxy,
      ProxyConfigDictionary::CreateFixedServers(
          updated_proxy.host_port_pair().ToString(), std::string()));
  chrome::AddTabAt(browser(), GURL("about:blank"), -1, true);
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), target));
  EXPECT_GT(updated_proxy_requests.load(), 0);
  const int proxy_b_routed_hits_before_retry =
      updated_proxy_routed_requests.load();

  content::TestNavigationObserver routed_retry_observer(routed_contents);
  routed_contents->GetController().LoadURL(
      embedded_test_server()->GetURL("proxy-target.test",
                                     "/vpn-route-proxy-routed-again"),
      content::Referrer(), ui::PAGE_TRANSITION_TYPED, std::string());
  routed_retry_observer.Wait();
  EXPECT_FALSE(routed_retry_observer.last_navigation_succeeded());
  EXPECT_TRUE(routed_retry_observer.last_net_error_code() ==
                  net::ERR_PROXY_CONNECTION_FAILED ||
              routed_retry_observer.last_net_error_code() ==
                  net::ERR_SOCKS_CONNECTION_FAILED);
  EXPECT_EQ(updated_proxy_routed_requests.load(),
            proxy_b_routed_hits_before_retry);
  EXPECT_EQ(origin_requests(), 0);
}

#if BUILDFLAG(IS_POSIX)
IN_PROC_BROWSER_TEST_F(VpnRouteReadyBrowserTest,
                       ReadyRouteNavigatesThroughDedicatedSocksGateway) {
  std::atomic<int> profile_proxy_requests{0};
  std::atomic<int> profile_proxy_routed_requests{0};
  net::test_server::EmbeddedTestServer profile_proxy(
      net::test_server::EmbeddedTestServer::TYPE_HTTP);
  profile_proxy.RegisterRequestHandler(base::BindRepeating(
      [](std::atomic<int>* requests, std::atomic<int>* routed_requests,
         const net::test_server::HttpRequest& request)
          -> std::unique_ptr<net::test_server::HttpResponse> {
        ++*requests;
        if (base::StartsWith(request.relative_url, "/vpn-route-socks5"))
          ++*routed_requests;
        auto response = std::make_unique<net::test_server::BasicHttpResponse>();
        response->set_code(net::HTTP_OK);
        response->set_content("<title>profile-proxy</title>");
        response->set_content_type("text/html");
        return response;
      },
      base::Unretained(&profile_proxy_requests),
      base::Unretained(&profile_proxy_routed_requests)));
  ASSERT_TRUE(profile_proxy.Start());

  browser()->GetProfile()->GetPrefs()->SetDict(
      proxy_config::prefs::kProxy,
      ProxyConfigDictionary::CreateFixedServers(
          profile_proxy.host_port_pair().ToString(), std::string()));
  ASSERT_TRUE(ui_test_utils::NavigateToURL(
      browser(), embedded_test_server()->GetURL("ordinary.test", "/title1.html")));
  ASSERT_GT(profile_proxy_requests.load(), 0);

  BrowserTestSocks5Server socks_gateway(
      embedded_test_server()->host_port_pair().port());
  ASSERT_TRUE(socks_gateway.Start());
  StartTestReadyRoute("socks5://127.0.0.1:" +
                      std::to_string(socks_gateway.port()));

  content::WebContents* first_tab = contents();
  const int first_tab_id = RootFrameTreeNodeId(first_tab);
  browser_context()->AssignVpnRouteToTab(first_tab_id, "browser-test-route");
  ASSERT_TRUE(browser_context()->IsVpnRouteReadyForNavigation(
      "browser-test-route"));
  const std::string first_partition_name =
      *browser_context()->GetVpnRoutePartitionNameForNavigation(
          first_tab_id, "proxy-target.test", /*is_top_level=*/true);
  const auto first_partition = content::StoragePartitionConfig::Create(
      browser_context(), content::vpn_route::kVpnRoutePartitionDomain,
      first_partition_name, /*in_memory=*/true);
  const GURL first_url = embedded_test_server()->GetURL(
      "proxy-target.test", "/vpn-route-socks5-first");
  const int first_origin_count = origin_requests();
  content::TestNavigationObserver first_navigation(first_tab);
  first_tab->GetController().LoadURL(first_url, content::Referrer(),
                                     ui::PAGE_TRANSITION_TYPED, std::string());
  first_navigation.Wait();
  ASSERT_TRUE(first_navigation.last_navigation_succeeded());
  EXPECT_EQ(first_tab->GetLastCommittedURL(), first_url);
  EXPECT_EQ(first_tab->GetPrimaryMainFrame()
                ->GetSiteInstance()
                ->GetSecurityPrincipal()
                .GetStoragePartitionConfig(),
            first_partition);
  EXPECT_EQ(origin_requests(), first_origin_count + 1);
  EXPECT_GE(socks_gateway.connections(), 1);
  EXPECT_EQ(socks_gateway.forwarded_requests(), 1);
  EXPECT_EQ(profile_proxy_routed_requests.load(), 0);
  EXPECT_EQ(content::EvalJs(first_tab, "document.title"), "origin");

  chrome::AddTabAt(browser(), GURL("about:blank"), -1, true);
  content::WebContents* second_tab = contents();
  const int second_tab_id = RootFrameTreeNodeId(second_tab);
  browser_context()->AssignVpnRouteToTab(second_tab_id, "browser-test-route");
  const std::string second_partition_name =
      *browser_context()->GetVpnRoutePartitionNameForNavigation(
          second_tab_id, "proxy-target.test", /*is_top_level=*/true);
  const auto second_partition = content::StoragePartitionConfig::Create(
      browser_context(), content::vpn_route::kVpnRoutePartitionDomain,
      second_partition_name, /*in_memory=*/true);
  ASSERT_NE(first_partition, second_partition);
  const GURL second_url = embedded_test_server()->GetURL(
      "proxy-target.test", "/vpn-route-socks5-second");
  const int second_origin_count = origin_requests();
  content::TestNavigationObserver second_navigation(second_tab);
  second_tab->GetController().LoadURL(
      second_url, content::Referrer(), ui::PAGE_TRANSITION_TYPED,
      std::string());
  second_navigation.Wait();
  ASSERT_TRUE(second_navigation.last_navigation_succeeded());
  EXPECT_EQ(second_tab->GetLastCommittedURL(), second_url);
  EXPECT_EQ(second_tab->GetPrimaryMainFrame()
                ->GetSiteInstance()
                ->GetSecurityPrincipal()
                .GetStoragePartitionConfig(),
            second_partition);
  EXPECT_EQ(origin_requests(), second_origin_count + 1);
  EXPECT_GE(socks_gateway.connections(), 2);
  EXPECT_EQ(socks_gateway.forwarded_requests(), 2);
  EXPECT_EQ(profile_proxy_routed_requests.load(), 0);
  EXPECT_EQ(content::EvalJs(second_tab, "document.title"), "origin");

  socks_gateway.Stop();
  const int origin_count_after_stop = origin_requests();
  const GURL stopped_url = embedded_test_server()->GetURL(
      "proxy-target.test", "/vpn-route-socks5-after-stop");
  content::TestNavigationObserver stopped_navigation(first_tab);
  first_tab->GetController().LoadURL(
      stopped_url, content::Referrer(), ui::PAGE_TRANSITION_TYPED,
      std::string());
  stopped_navigation.Wait();
  EXPECT_FALSE(stopped_navigation.last_navigation_succeeded());
  EXPECT_TRUE(stopped_navigation.last_net_error_code() ==
                  net::ERR_PROXY_CONNECTION_FAILED ||
              stopped_navigation.last_net_error_code() ==
                  net::ERR_SOCKS_CONNECTION_FAILED);
  EXPECT_EQ(origin_requests(), origin_count_after_stop);
  EXPECT_EQ(socks_gateway.forwarded_requests(), 2);
  EXPECT_EQ(profile_proxy_routed_requests.load(), 0);
}
#endif  // BUILDFLAG(IS_POSIX)

IN_PROC_BROWSER_TEST_F(VpnRouteLifecycleBrowserTest,
                       RouteIdentitySurvivesSiteInstanceAndSubframeChanges) {
  const GURL first_url =
      embedded_test_server()->GetURL("a.test", "/title1.html");
  const GURL second_url =
      embedded_test_server()->GetURL("b.test", "/title2.html");
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), first_url));

  content::WebContents* web_contents = contents();
  const int root_id = RootFrameTreeNodeId(web_contents);
  const auto first_process_id =
      web_contents->GetPrimaryMainFrame()->GetProcess()->GetID();
  auto* const first_site_instance =
      web_contents->GetPrimaryMainFrame()->GetSiteInstance();

  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), second_url));
  ASSERT_EQ(RootFrameTreeNodeId(web_contents), root_id);
  EXPECT_NE(web_contents->GetPrimaryMainFrame()->GetSiteInstance(),
            first_site_instance);
  EXPECT_NE(web_contents->GetPrimaryMainFrame()->GetProcess()->GetID(),
            first_process_id);

  const GURL subframe_url =
      embedded_test_server()->GetURL("c.test", "/title1.html");
  EXPECT_TRUE(content::EvalJs(web_contents, content::JsReplace(R"JS(
    new Promise(function(resolve) {
      const frame = document.createElement('iframe');
      frame.onload = function() { resolve(true); };
      frame.src = $1;
      document.body.appendChild(frame);
    })
)JS",
                                              subframe_url))
                  .ExtractBool());
  content::RenderFrameHost* child =
      content::ChildFrameAt(web_contents->GetPrimaryMainFrame(), 0);
  ASSERT_TRUE(child);
  EXPECT_NE(child->GetSiteInstance(),
            web_contents->GetPrimaryMainFrame()->GetSiteInstance());

  browser_context()->AssignVpnRouteToTab(root_id, "route-north");
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                root_id, "b.test", /*is_top_level=*/true),
            "route-north");
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                root_id, std::string(child->GetLastCommittedURL().host()),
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
  content::RenderFrameHost* first_rfh =
      contents()->GetPrimaryMainFrame();
  const std::string page_probe = "kept-only-in-back-forward-cache";
  ASSERT_TRUE(content::ExecJs(
      contents(),
      content::JsReplace("window.__vpnBfcacheProbe = $1;", page_probe)));
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), second_url));
  ASSERT_TRUE(first_rfh->IsInLifecycleState(
      content::RenderFrameHost::LifecycleState::kInBackForwardCache));

  content::WebContents* web_contents = contents();
  const int root_id = RootFrameTreeNodeId(web_contents);
  browser_context()->AssignVpnRouteToTab(root_id, "route-unready");
  const std::string route_partition =
      *browser_context()->GetVpnRoutePartitionNameForNavigation(
          root_id, "a.test", /*is_top_level=*/true);
  const auto route_config = content::StoragePartitionConfig::Create(
      browser_context(), content::vpn_route::kVpnRoutePartitionDomain,
      route_partition, /*in_memory=*/true);
  const auto default_config =
      content::StoragePartitionConfig::CreateDefault(browser_context());
  SetPartitionCookie(browser_context(), default_config, first_url,
                     "partition_probe=ordinary");
  SetPartitionCookie(browser_context(), route_config, first_url,
                     "partition_probe=routed");
  EXPECT_THAT(GetPartitionCookies(browser_context(), default_config, first_url),
              testing::HasSubstr("partition_probe=ordinary"));
  EXPECT_THAT(GetPartitionCookies(browser_context(), default_config, first_url),
              testing::Not(testing::HasSubstr("partition_probe=routed")));
  EXPECT_THAT(GetPartitionCookies(browser_context(), route_config, first_url),
              testing::HasSubstr("partition_probe=routed"));
  EXPECT_THAT(GetPartitionCookies(browser_context(), route_config, first_url),
              testing::Not(testing::HasSubstr("partition_probe=ordinary")));

  content::TestNavigationObserver history_observer(web_contents);
  web_contents->GetController().GoBack();
  history_observer.Wait();
  EXPECT_FALSE(history_observer.last_navigation_succeeded());
  EXPECT_EQ(web_contents->GetLastCommittedURL(), second_url);
  EXPECT_EQ(browser_context()->GetVpnRouteForNavigation(
                root_id, "a.test", /*is_top_level=*/true),
            "route-unready");

  browser_context()->ClearVpnRouteFromTab(root_id);
  content::TestNavigationObserver restored_observer(web_contents);
  web_contents->GetController().GoBack();
  restored_observer.Wait();
  ASSERT_TRUE(restored_observer.last_navigation_succeeded());
  EXPECT_EQ(content::EvalJs(web_contents, "window.__vpnBfcacheProbe || ''")
                .ExtractString(),
            "");
  ASSERT_TRUE(ui_test_utils::NavigateToURL(browser(), second_url));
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
