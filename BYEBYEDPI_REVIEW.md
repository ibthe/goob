# ByeByeDPI archive review for goob (macOS)

## Scope and source limits

Reviewed the user-supplied `ByeByeDPI-master.zip` archive. It contains an Android application, JNI/C integration, domain test lists and a 60-line `proxytest_strategies.list`. The archive does not contain populated `byedpi` or `hev-socks5-tunnel` submodule sources; it only contains `.gitmodules`. Therefore the exact submodule commits used to build that Android APK cannot be established from this archive.

This review distinguishes Android-only functionality from material that can be adapted safely to the macOS build of goob.

## What is useful and has been adapted

### 1. Broader service-domain coverage

The archive contains eight domain lists: YouTube (13 entries), GoogleVideo (19), Discord (21), Telegram (52), social (16), Cloudflare (4), general (6) and Türkiye-specific sites (8). This is a useful diagnostic model: a single homepage is not a complete proxy-health check.

Adapted into goob:
- Added `webk.telegram.org` as a separate optional Telegram Web endpoint, alongside `web.telegram.org`.
- Kept the existing live GoogleVideo redirector test, which obtains a current `*.googlevideo.com` host instead of relying only on a static host list.
- Kept service results separate rather than treating every domain from a long list as a separate mandatory service.

Not copied wholesale: many entries are mirrors, auxiliary CDNs, deprecated aliases or endpoints with no useful root resource. The archive's `SiteCheckUtils.kt` runs domain checks concurrently (default request limit 20) with configurable retries/timeouts; applying that full matrix to every candidate strategy would multiply traffic substantially and can make provider throttling and transient failures look like DPI failures. We chose a smaller service-level set and a specific Telegram Web fallback instead.

### 2. Correct protocol-level checks

The source archive's `SiteCheckUtils.kt` counts a request as successful when the declared body length is absent or the body is fully read. It does not reject HTTP 403, 404 or 451 by status. This may produce false positives for block pages.

goob keeps its stricter status validation and adds two narrow protocol-aware cases:
- `i.ytimg.com` root may return HTTP 404 with `image/jpeg` and a real JPEG signature. That is a normal CDN response and proves the CDN answered; a 404 with HTML is still rejected.
- Discord Gateway is checked with a real WebSocket HTTP Upgrade (101) and validated `Sec-WebSocket-Accept`, rather than treating a plain GET to the gateway root as a meaningful health check.

The Gateway endpoint uses the documented Discord WebSocket URL shape: `wss://gateway.discord.gg/` with the version and encoding query parameters.

### 3. Strategy catalogue and evaluation discipline

The archive contains 60 strategy command lines and uses one strategy process at a time. The catalogue explores repeated split/disorder positions, OOB/disOOB, TLS record placement, HTTP modification, auto-detection and fake-packet modes.

Adapted into goob:
- Added a bounded set of extra TCP strategy profiles inspired by the catalogue's sequence patterns.
- Reduced macOS strategy concurrency from four processes to two. This is a compromise: fewer simultaneous ciadpi instances reduce network contention and test cross-talk while retaining some parallelism.
- The macOS launcher now requests an available loopback port dynamically, retries a bind collision, and confirms that the child actually opened the port before considering it started.

The current strategy builder has 47 existing candidates and now appends a curated set of 13 distinct profiles inspired by the source catalogue; duplicate argument sequences are skipped. Split offsets in the imported repeated-split candidate are ordered by their resolved byte positions, not by the literal numbers: `+s` adds the parsed SNI start offset, so `4` precedes `3+s` in that candidate. This follows upstream `gen_offset()` and its ascending-position requirement. The app now runs two candidate processes concurrently rather than four, reducing test cross-talk on one network connection.

The new profiles are not claimed to be universally effective. A DPI strategy is network- and provider-dependent; the live probe remains the authority.

## What was deliberately not transplanted

| Source feature | Why it is not a safe direct port to goob/macOS |
|---|---|
| `--fake` / `--fake-sni` profiles | In upstream ciadpi these options are guarded by `FAKE_SUPPORT`, which the Makefile does not enable. More importantly, the `send_fake()` implementation exists only in the Linux `vmsplice/splice` block and the Windows `TransmitFile` block; there is no Darwin implementation. Defining `FAKE_SUPPORT` for macOS alone would therefore not produce a usable fake-packet path. A separate BSD/macOS implementation and real-network validation would be required. |
| `--md5sig` | Upstream exposes this only under `__linux__`; it is not a macOS option. |
| `--udp-fake` | The Android app has a VPN/tunnel path. goob's local front server currently supports SOCKS5 CONNECT for TCP and does not implement SOCKS5 UDP ASSOCIATE, so UDP-only options would not help the traffic path currently configured by goob. |
| Android VPN service, JNI lifecycle, Android preferences and `hev-socks5-tunnel` | These rely on Android platform APIs and a different traffic-routing architecture. |
| All 60 strategy lines verbatim | Several depend on compile-time or platform-specific flags, and some legacy option values do not match the current upstream help text. The macOS build must be validated against the ciadpi binary it actually ships. |

The pinned upstream `main.c` documents the compile-time guards and option availability; `desync.c` shows that `send_fake()` is implemented only for Linux (`vmsplice/splice`) and Windows (`TransmitFile`). The upstream Makefile does not define `FAKE_SUPPORT` by default, and the current macOS build uses it unchanged. This is why fake-packet profiles and Linux-only `--md5sig` were excluded. The macOS workflow is pinned to upstream ciadpi commit `97bdf6b4735ae0d004bed76aee4af0372cd55ab7` so the shipped parser and strategy assumptions do not silently drift with `main`.

The archive's `TestService.kt` runs strategies sequentially, saves results to an atomic JSON file and records whether the prior run was interrupted. goob already has a single automatic selection loop plus a rotated diagnostic log, so a second independent user-facing strategy-test service was not copied; the valuable parts (bounded choices, clear failures and crash diagnostics) were adapted into the existing engine.



## Additional fixes found during integration (goob audit)

These are not copied from the Android source; they were found by following how the current macOS backend actually routes traffic.

1. **Protocol mismatch fixed.** `networksetup` sets HTTP and HTTPS system proxies to `127.0.0.1:1079`. The original front listener accepted only SOCKS5, so programs using the system HTTP proxy sent HTTP CONNECT to a SOCKS-only server. The listener now detects SOCKS5 vs HTTP, supports HTTP CONNECT for HTTPS, and rewrites absolute-form HTTP requests to origin-form before forwarding.
2. **The final health probe follows the user route.** During candidate selection the engine still tests each private ciadpi SOCKS port. After enabling the chosen strategy, health checks and the video speed probe switch to the user-facing HTTP proxy at `127.0.0.1:1079`. A green state therefore checks the same HTTP proxy protocol configured in macOS Network settings, not only the internal SOCKS listener.
3. **Port collision protection.** ciadpi now gets a dynamically selected loopback port, retries bind collisions, and must actually accept a local connection before it is considered started. The front SOCKS/HTTP listener remains on its documented fixed port.
4. **Crash-safe proxy restoration.** The pre-goob SOCKS/HTTP/HTTPS server/port/enabled state is written atomically in a user-private config file. Quit restores only proxy types that still point at goob. After a crash, cleanup attempts the same restore without opening an administrator prompt; if macOS rejects those commands, the snapshot remains on disk for the next normal retry. If the user manually changes one type while goob is running, that type is not overwritten. `networksetup` does not expose stored authenticated-proxy passwords through the queried settings, so those credentials cannot be guaranteed by this snapshot mechanism.
5. **Real target checks.** YouTube images tolerate only the known CDN case (HTTP 404 with `image/jpeg` plus JPEG magic bytes); other 404s and fake image headers remain failures. Discord Gateway now requires a valid WebSocket upgrade and a matching `Sec-WebSocket-Accept` value. The GoogleVideo probe rejects non-success HTTP statuses from both its redirector and the selected `*.googlevideo.com` host.

Regression tests were added for the HTTP forward-proxy route, HTTPS CONNECT tunnelling, buffered CONNECT payloads, persisted proxy snapshots, and ownership-safe restoration.

## Validation still required on hardware

GitHub Actions can verify source formatting, Go tests, static analysis and produce the macOS app. It cannot reproduce a particular ISP's DPI behaviour. The final strategy choice, browser routing, macOS proxy settings and recovery after a real process crash still need confirmation on the target Mac and network.

## References

- User-supplied ByeByeDPI archive: `README.md`, `app/src/main/assets/proxytest_strategies.list`, `app/src/main/assets/proxytest_*.sites`, `app/src/main/java/io/github/romanvht/byedpi/utility/SiteCheckUtils.kt`, `app/src/main/java/io/github/romanvht/byedpi/services/TestService.kt`.
- ByeByeDPI project: https://github.com/romanvht/ByeDPIAndroid
- ciadpi option table: https://github.com/hufrea/byedpi/blob/main/main.c
- ciadpi build flags: https://github.com/hufrea/byedpi/blob/main/Makefile
- Discord Gateway API documentation: https://discord.com/developers/docs/events/gateway
