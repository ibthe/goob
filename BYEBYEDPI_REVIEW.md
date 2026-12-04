# ByeByeDPI archive review for goob (macOS)

## Scope and source limits

Reviewed the user-supplied `ByeByeDPI-master.zip` archive. It contains an Android application, JNI/C integration, domain test lists and a 60-line `proxytest_strategies.list`. The archive does not contain populated `byedpi` or `hev-socks5-tunnel` submodule sources; it only contains `.gitmodules`. Therefore the exact submodule commits used to build that Android APK cannot be established from this archive.

This review distinguishes Android-only functionality from material that can be adapted safely to the macOS build of goob.

## What is useful and has been adapted

### 1. Broader service-domain coverage

The archive separates test domains into YouTube, GoogleVideo, Discord, Telegram, social, Cloudflare and general lists. This is a useful diagnostic model: a single homepage is not a complete proxy-health check.

Adapted into goob:
- Added `webk.telegram.org` as a separate optional Telegram Web endpoint, alongside `web.telegram.org`.
- Kept the existing live GoogleVideo redirector test, which obtains a current `*.googlevideo.com` host instead of relying only on a static host list.
- Kept service results separate rather than treating every domain from a long list as a separate mandatory service.

Not copied wholesale: many entries are mirrors, auxiliary CDNs, deprecated aliases or endpoints with no useful root resource. Testing all of them for every strategy would multiply requests and can make provider throttling and transient failures look like DPI failures.

### 2. Correct protocol-level checks

The source archive's `SiteCheckUtils.kt` counts a request as successful when the declared body length is absent or the body is fully read. It does not reject HTTP 403, 404 or 451 by status. This may produce false positives for block pages.

goob keeps its stricter status validation and adds two narrow protocol-aware cases:
- `i.ytimg.com` root may return HTTP 404 with an `image/*` content type. That is a normal CDN response and proves the CDN answered; a 404 with HTML is still rejected.
- Discord Gateway is checked with a real WebSocket HTTP Upgrade (101) and validated `Sec-WebSocket-Accept`, rather than treating a plain GET to the gateway root as a meaningful health check.

The Gateway endpoint uses the documented Discord WebSocket URL shape: `wss://gateway.discord.gg/` with the version and encoding query parameters.

### 3. Strategy catalogue and evaluation discipline

The archive contains 60 strategy command lines and uses one strategy process at a time. The catalogue explores repeated split/disorder positions, OOB/disOOB, TLS record placement, HTTP modification, auto-detection and fake-packet modes.

Adapted into goob:
- Added a bounded set of extra TCP strategy profiles inspired by the catalogue's sequence patterns.
- Reduced macOS strategy concurrency from four processes to two. This is a compromise: fewer simultaneous ciadpi instances reduce network contention and test cross-talk while retaining some parallelism.
- The macOS launcher now requests an available loopback port dynamically, retries a bind collision, and confirms that the child actually opened the port before considering it started.

The new profiles are not claimed to be universally effective. A DPI strategy is network- and provider-dependent; the live probe remains the authority.

## What was deliberately not transplanted

| Source feature | Why it is not a safe direct port to goob/macOS |
|---|---|
| `--fake` / `--fake-sni` profiles | In upstream ciadpi these options are guarded by `FAKE_SUPPORT`. The current macOS workflow builds with the upstream Makefile without defining that macro. |
| `--md5sig` | Upstream exposes this only under `__linux__`; it is not a macOS option. |
| `--udp-fake` | The Android app has a VPN/tunnel path. goob's local front server currently supports SOCKS5 CONNECT for TCP and does not implement SOCKS5 UDP ASSOCIATE, so UDP-only options would not help the traffic path currently configured by goob. |
| Android VPN service, JNI lifecycle, Android preferences and `hev-socks5-tunnel` | These rely on Android platform APIs and a different traffic-routing architecture. |
| All 60 strategy lines verbatim | Several depend on compile-time or platform-specific flags, and some legacy option values do not match the current upstream help text. The macOS build must be validated against the ciadpi binary it actually ships. |

The upstream current `main.c` documents the compile-time guards and option availability. The upstream Makefile does not define `FAKE_SUPPORT` by default. The macOS build in goob uses that Makefile without adding the missing define. This is why fake-packet and Linux-only profiles were excluded.

## Validation still required on hardware

GitHub Actions can verify source formatting, Go tests, static analysis and produce the macOS app. It cannot reproduce a particular ISP's DPI behaviour. The final strategy choice, browser routing, macOS proxy settings and recovery after a real process crash still need confirmation on the target Mac and network.

## References

- User-supplied ByeByeDPI archive: `README.md`, `app/src/main/assets/proxytest_strategies.list`, `app/src/main/assets/proxytest_*.sites`, `app/src/main/java/io/github/romanvht/byedpi/utility/SiteCheckUtils.kt`, `app/src/main/java/io/github/romanvht/byedpi/services/TestService.kt`.
- ByeByeDPI project: https://github.com/romanvht/ByeDPIAndroid
- ciadpi option table: https://github.com/hufrea/byedpi/blob/main/main.c
- ciadpi build flags: https://github.com/hufrea/byedpi/blob/main/Makefile
- Discord Gateway API documentation: https://discord.com/developers/docs/events/gateway
