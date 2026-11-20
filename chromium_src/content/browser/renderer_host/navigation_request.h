/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef BRAVE_CHROMIUM_SRC_CONTENT_BROWSER_RENDERER_HOST_NAVIGATION_REQUEST_H_
#define BRAVE_CHROMIUM_SRC_CONTENT_BROWSER_RENDERER_HOST_NAVIGATION_REQUEST_H_

// Keep Chromium's implementation available to the Brave wrapper while
// preserving the public NavigationRequest::GetUrlInfo() entry point.
#define GetUrlInfo GetUrlInfo_ChromiumImpl(); UrlInfo GetUrlInfo
#include <content/browser/renderer_host/navigation_request.h>  // IWYU pragma: export
#undef GetUrlInfo

#endif  // BRAVE_CHROMIUM_SRC_CONTENT_BROWSER_RENDERER_HOST_NAVIGATION_REQUEST_H_
