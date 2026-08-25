# TMetric Lite Stock — Universal2

Native Swift/AppKit/WebKit replacement experiment for TMetric Desktop.

Mode: **Stock-like**

- Universal2: x86_64 + arm64
- no Electron / Chromium runtime
- persistent WKWebView for https://app.tmetric.com
- native OAuth 2.0 / OIDC using TMetric desktop client ID `tmetric_desktop2`
- refresh token stored in macOS Keychain under service `TMetricLiteNative`
- foreground app via NSWorkspace
- focused-window title via macOS Accessibility API
- Safari/Chromium-family active tab URL via Apple Events
- timer state: `GET /api/v3/accounts/:accountId/timeentries/latest`
- apps/sites upload: `POST /api/timeline/:accountId`
- activity aggregated into 10-minute timeline buckets, matching the desktop client's structure

## Modes

Stock-like:
- timeline aggregation tick: 1 second
- active-window detail helper: adaptive 0.5–3.5 seconds

Fixed 1s:
- full app/window/site capture once per second

Fixed 60s:
- full app/window/site capture once per minute

## Permissions

This app is intentionally **not sandboxed** because its purpose requires:
- Accessibility permission to read focused-window titles
- Automation / Apple Events permission to read active browser URLs

macOS will prompt when those features are first used.

## Login

The tracker has its own OAuth login button. It does not import or modify the official Electron client's refresh token.

The embedded web app uses its own persistent WKWebView session, so the first web login may be separate from the tracker OAuth login.

## Testing note

Do not run all three variants simultaneously while comparing activity results: they would all upload the same machine activity to the same TMetric account.

## v1.1 compile fix

- `@main` entry point runs on `@MainActor`;
- Timer callbacks hop explicitly to `@MainActor`;
- OAuth listener one-shot state is lock-protected for Swift 6 concurrency;
- unused `MainActor.run` result fixed.

This addresses the GitHub Actions compile failure:
`call to main actor-isolated initializer 'init()' in a synchronous nonisolated context`.

## v1.2 popup/login fix

- `about:blank` stays inside WebKit and is never sent to Finder/LaunchServices;
- `WKUIDelegate` added;
- `target=_blank` / `window.open()` HTTP(S) login flows are loaded into the main WKWebView;
- only real non-HTTP custom schemes are opened through macOS.
