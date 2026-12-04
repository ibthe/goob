# goob — audit of errors and discrepancies

Scope: all 21 tracked files at `47ced08` (branch `arena/2901a8e8-goob`).
Goal: find what is wrong and decide **what must be added** and **what must be removed**.

---

## 0. How this was verified

| Check | Result |
|---|---|
| `gofmt -l` over the tree | `autostart_other.go` is not gofmt-clean (only file) |
| `go vet` (linux) / `go build` for `windows/amd64`, `darwin/arm64` of all non-GUI files (`backend.go`, `engine.go`, `netutil.go`, `autostart_*`, `elevate_*`, `proc_*`) | **compiles clean on all three** — no type errors |
| Fyne API usage checked against real `fyne.io/fyne/v2@v2.8.0` source (`app.NewWithID`, `fyne.Do`, `desktop.App`, `container.NewGridWrap`, `widget.NewAccordion`, `theme.*Icon`, `canvas.Text`, `dialog.ShowError`) | all present and correctly used |
| winws flags/modes cross-checked against `bol-van/zapret` `nfq/nfqws.c` + `nfq/desync.c` option table | every strategy string is valid; modes `syndata`,`multidisorder`,`fakedsplit`,`hostfakesplit`,`split2`,`disorder2`,`split-seqovl-pattern`,`fooling=badseq/md5sig/ts`, `fake-tls-mod=rnd,dupsid,sni=` all exist |
| ciadpi flags cross-checked against `hufrea/byedpi` `main.c` option table + `parse_offset()` | every `--split/--oob/--disoob/--disorder/--tlsrec` position form used (incl. `3+s`, `1+s`) parses |
| zapret-win-bundle tree inspected via GitHub API | **CI packaging bug confirmed** (see C1) |
| Upstream licences read (`zapret/docs/LICENSE.txt` = MIT, `byedpi/LICENSE` = MIT, fyne = BSD-3) | **no licence file in repo** (see C2) |
| `go.sum` in git / in history | **absent** (see C3) |
| Fyne GUI build, Windows/macOS runtime | **not executed** (no Fyne modules reachable from this sandbox; no Windows/macOS host) — findings about behaviour come from code reading plus upstream sources |

Nothing below is speculative guesswork about "style"; each item names the file/line and the consequence.

---

## 1. Critical — the app can report success while the user stays blocked

### C1. macOS: only a SOCKS proxy is configured, and the app never tests the path users actually use
`backend.go:299-314` sets `-setsocksfirewallproxy` / `-setsocksfirewallproxystate` and nothing else.
Consequences:

* Any program that does not consult the macOS **SOCKS** setting (curl without `ALL_PROXY`, Java, .NET, most Electron/Electron-like apps and embedded updaters, many CLI tools) is **not** routed through ciadpi. HTTP/HTTPS proxy settings are never touched.
* The engine's own health checks (`engine.go:203`, `probe(proxy)`) dial `socks5://127.0.0.1:1080` **directly**, so they succeed even when the user's browser is not covered. The UI says «Работает» and shows green ticks while the browser is still blocked. This is the worst possible failure mode for this kind of tool: a false green.

**Fix:** either (a) also set `-setwebproxy` / `-setsecurewebproxy` to the front port and teach `frontServer` (`netutil.go:333-428`) to speak HTTP `CONNECT` in addition to SOCKS5 (it currently only speaks SOCKS5), or (b) accept SOCKS-only explicitly, document it, and add a UI hint plus a “скопировать адрес SOCKS5 127.0.0.1:1079” action. Option (a) is the honest fix.

### C2. `PhaseOn` is published even when the final start delivers zero working targets
`engine.go:194-209`: after `choose()` returns a strategy, the process is started **again** on slot 0 and `probe()` re-runs, but the result is never inspected — `e.set(State{Phase: PhaseOn, ...})` is called unconditionally. If the second start silently fails (port taken, WinDivert busy, driver not loaded), the user sees «Работает» with 0/9 services and the failure is only discovered at the next 5‑minute tick. `e.b.Enable()` failure is merely logged (`engine.go:199-201`).

**Fix:** if `countOK(checks)` after the real start is 0 (or ≤ `baseOK`), log it, kill, and return to the search loop or `PhaseError`.

### C3. Windows: Discord voice ports are filtered out, so the UDP profile never sees the traffic
`backend.go:133-137,176`:

```
--filter-udp=50000-50100 --filter-l7=discord,stun ...
--wf-udp=443,50000-50100
```

zapret's own Discord-media recipe (`init.d/custom.d.examples.linux/50-discord-media`) uses **`50000-50099,19294-19344`** — the `19294-19344` range is Discord's voice IP-discovery/STUN family. Those packets are outside `--wf-udp`, so WinDivert never hands them to winws and the `discord,stun` desync rule is dead code for exactly the flow it was written for. Discord text/voice keeps breaking while the app claims the strategy covers it.

**Fix:** `--wf-udp=443,19294-19344,50000-50099` and `--filter-udp=19294-19344,50000-50099`.

### C4. Packaging: CI mixes WinDivert architectures and overwrites files non-deterministically
`.github/workflows/build-windows.yml:41-49` and `build.yml:29-37` run

```
find zapret-win-bundle \( -iname 'winws.exe' -o -iname 'WinDivert*' -o -iname 'cygwin1.dll' -o -iname '*.bin' \) | while read … cp
```

The bundle tree (verified via API) contains **six** `WinDivert64.sys` — including `arm64/WinDivert64.sys` — three `WinDivert.dll`, two different `winws.exe` (from `zapret-winws/` and `blockcheck/zapret/nfq/`), and two `cygwin1.dll`. `find` output order is arbitrary, and each `cp` overwrites the previous one. The shipped AMD64 zip can therefore contain the **ARM64 driver** (winws then fails at `windivert_init`) or a mismatched `winws.exe`/`cygwin1.dll` pair. This is a silent, machine-dependent broken release.

**Fix:** copy deterministically from `zapret-winws/` only (`winws.exe`, `WinDivert.dll`, `WinDivert64.sys`, `cygwin1.dll`, `files/*.bin`) and add an explicit guard, e.g. `test -f dist/goob/WinDivert64.sys && test -f dist/goob/cygwin1.dll`. README must also state that `cygwin1.dll` and the `*.bin` payloads are required (it currently says only `winws.exe` + `WinDivert*`).

### C5. macOS: stopping the engine destroys the user's own proxy configuration
`backend.go:316-326` `Disable()` unconditionally runs `-setsocksfirewallproxystate … off` for **every** network service. `Cleanup()` (`backend.go:329-339`) does the right thing (it only disables the proxy if it still points at 127.0.0.1:1079/1080). Because `run()`'s deferred cleanup (`engine.go:158-164`) calls `Disable()`, **quitting goob, or any failed start, silently wipes a SOCKS proxy the user configured for something else**. Additionally, if the user cancels the admin password dialog, the off-command fails silently and goob leaves the proxy forced on pointing at a dead port — a system-wide network outage with no message.

**Fix:** one code path that (a) snapshots the previous `-getsocksfirewallproxy` values before enabling, (b) restores exactly those on disable, (c) reports failures to the UI instead of ignoring them.

### C6. Windows: `Cleanup()` kills every `winws.exe` on the machine
`backend.go:190-194` runs `taskkill /F /IM winws.exe`. zapret is commonly installed as a **Windows service** on Russian-language machines; starting goob kills that user's existing zapret installation permanently (until they re-run its installer). Same class of problem on macOS: `pkill -x ciadpi` (`backend.go:330`).

**Fix:** track the PIDs goob itself started (job object on Windows, pidfile on macOS) and kill only those; keep the broad kill as a last-resort “levelled” recovery with user consent.

### C7. `Stop()` can hang the UI for minutes (quit path included)
`Engine.Stop()` (`engine.go:119-133`) blocks on `<-done`. The run goroutine can be inside `probe`/`speed` (up to ~8 s × 9 targets), or — much worse — inside `runNet()` (`backend.go:274-297`) which runs `osascript … with administrator privileges` and **waits for the user to type a password**. While that modal is open, pressing «Выключить» or «Выйти» (`gui.go:105-122`) leaves the button stuck on «Выключаю…» and the quit path never reaches `a.Quit()`. The same modal can appear *during quit*, because the deferred cleanup calls `Disable()` → `runNet`.

**Fix:** make stop cancellable with a bounded wait (`select` on `done` + `time.After`), pass a `context` into backend enable/disable, and never prompt for credentials from the cleanup path.

---

## 2. High — incorrect results, i.e. the strategy oracle lies

### H1. `probe()` counts any HTTP response as success
`engine.go:343-347`: `ok := err == nil`. A captive portal, an ISP block page, a 403/451, or an empty 302 all count as «✓». Since `good()` requires `countOK == len(checks)` (`engine.go:150-155`), the oracle is simultaneously too permissive (blocks look healthy) and too strict (one flaky host rejects an otherwise working strategy).

**Fix:** require `200 ≤ status < 400`; add a per-target content assertion where cheap (e.g. `youtube.com` should not contain «Роскомнадзор»); separate *must-pass* targets from *informational* ones.

### H2. `gvCheck` reports success when it proved nothing
`engine.go:362-380`: if the redirector answers but no `*.googlevideo.com` token is found, it returns `nil` — «YouTube (видео)» is marked ✓ without any googlevideo host being contacted. This is the single most important check for the tool's actual purpose (video playback), and it silently passes.

**Fix:** return an explicit error (`список серверов не получен`) or mark the check as skipped (`Check{OK:false, Err:"не проверено"}`) and exclude it from the pass/fail arithmetic.

### H3. Pass thresholds are inconsistent between search and watchdog
* search requires **9/9** (`good()`),
* the watchdog declares failure at **< 4.5/9** (`engine.go:228`),
* the fallback accepts any strategy with **`countOK > baseOK`** (`engine.go:329`).

So a strategy that opens 5/9 is accepted as “on” with no warning in the headline, then survives the ticker forever. A strategy that opens 8/9 (only Instagram blocked) is *rejected* during search and only accepted via the fallback path. Documented or not, this is not a threshold, it is an accident.

**Fix:** define one model — e.g. `critical = {YouTube, YouTube video, Discord gateway}`, `optional = rest`; pass = all critical + ≥70 % optional; watchdog uses the same predicate.

### H4. “Nothing is blocked” is reported as “strategy not found”
If the network blocks nothing, `baseOK == 9` and no strategy can ever satisfy `countOK > baseOK` (`engine.go:329`) nor 9/9 with a working speed URL. The user gets «Рабочая стратегия не найдена. Возможно, блокировка идёт по IP» (`engine.go:183`) — the wrong diagnosis, and engine binaries were launched for nothing.

**Fix:** if `baseOK == len(base)`, set `PhaseOff` with «Блокировок не обнаружено — обход не нужен» and stop before launching anything.

### H5. Probe budget is smaller than the resolver budget
`probe()` uses a 6 s client timeout (`engine.go:336`), while a single unresolved name may consume up to **4 DoH servers × 3 s = 12 s sequentially** (`netutil.go:133-142`) before the system resolver is even tried. On a network where DoH is partially blocked, *every* check times out for reasons unrelated to the strategy — and this repeats for each of 9 targets and each of ~47 strategies. This is the main reason the app can spend many minutes “Подбираю стратегию…” and then conclude nothing works.

**Fix:** race the DoH servers in parallel (first successful answer wins), cut per-server timeout to ~1.5 s, and make the probe budget larger than the worst-case resolve (or resolve once per host up front and share the cache).

### H6. `speed()` and `MinSpeed` are not reachable by the user
`MinSpeed` is hard-coded to 500 KB/s (`engine.go:66`) and is never exposed, while the speed check is only ever performed when every other check passed (`engine.go:300`). Users on a slow or metered link can therefore never find a strategy (“Рабочая стратегия не найдена”) with no hint why.

**Fix:** expose «минимальная скорость» in Настройки; show measured speed in the strategy log (it already is) and say explicitly when the speed gate is what rejected a strategy.

### H7. Auto-start stays behind the UAC prompt on Windows and the failure is invisible
`elevate_windows.go:32-35`: if `ShellExecute("runas")` fails (user clicks «Нет»), the process just continues unelevated; winws then fails with WinDivert's obscure error and the UI shows «winws завершился сразу: …». There is no “нужны права администратора” message and no retry button.

**Fix:** on `ShellExecute` failure show a blocking dialog («Без прав администратора обход не работает») and exit, or offer a “перезапустить с правами” button later.

---

## 3. Medium — robustness, correctness of details

| # | Where | Problem | Fix |
|---|---|---|---|
| M1 | `autostart_darwin.go:37-48` | `ProgramArguments` path is interpolated into XML with `%s` and no escaping. A user path containing `&` or `<` (e.g. `/Users/R&D/goob.app`) produces an **invalid plist** → autostart silently never works. | build the plist with `encoding/xml` or escape `&<>"'`. |
| M2 | `backend.go:34-39` | `newBackend()` returns `macBackend{}` for *everything that isn't Windows*, i.e. also Linux. On Linux the app compiles, has no `ciadpi`, no `networksetup`, and drives `networksetup` garbage in `Disable/Cleanup`. | split backends by build tag (`backend_darwin.go`, `backend_windows.go`, `backend_linux.go`) and make the unsupported case an explicit, well-messaged refusal. |
| M3 | `backend.go:58-78` | `startChecked` waits only 400 ms; WinDivert driver load / port bind failures often surface later. The `bytes.Buffer` used for stdout/stderr is **never read again** — a long-running child writing output (e.g. `--debug`) grows memory without bound. | wait for readiness (probe the port / `ProcessState`) and drain output with a bounded ring buffer. |
| M4 | `netutil.go:37-41` | `dnsCache` has no size limit and no eviction; every hostname seen in a long session stays for the process lifetime. | LRU with a cap (a few thousand entries). |
| M5 | `netutil.go:119-122` | DoH results are cached under the *hostname* only, not per path (`via`). A name resolved via the poisoned system path is reused for the proxied path and vice versa. | key the cache by `host+via` or store the provenance. |
| M6 | `gui.go:124-146` | Tray icon ordering: `SetSystemTrayIcon` is called before any `SetSystemTrayMenu`; Fyne's own doc comment says the menu must be set first to initialise the icon (macOS in particular). Also `SetSystemTrayWindow(w)` (Fyne ≥ 2.7, available in 2.8) is never used, so clicking the tray icon does not restore the window. | call `refreshTray()` before `SetSystemTrayIcon`, and call `desk.SetSystemTrayWindow(w)`. |
| M7 | `gui.go:105-115, 222-228` | Tray toggle does not call `applyPrefs()`, unlike the main button; edits to «свои параметры» are ignored when starting from the tray. | single `start()` helper used by both. |
| M8 | `gui.go:222-228` | The «Подобрать стратегию заново» goroutine calls `eng.Stop()` then `eng.Start(true)`; `Stop()` is blocking and may take minutes (C7) while the button stays enabled → two concurrent starts, second silently ignored by `Start`'s `running` guard, UI ends up inconsistent. | disable the control for the whole stop+start sequence, or make it asynchronous with an explicit state. |
| M9 | `gui.go:91, 102` | The log is a **disabled** `MultiLineEntry` in a hard-coded `NewGridWrap(420,200)` inside a 460 px window with padding; text renders in the disabled colour (grey on grey) and the box does not fit the padded content area. | use a read-only look (theme-coloured `widget.Label` in `NewVScroll`, or a `RichText`) and size from the parent instead of magic numbers. |
| M10 | `gui.go` | No log persistence: everything is in memory and lost on quit. User reports (“не работает”) cannot be diagnosed. | rotate logs to `os.UserConfigDir()/goob/logs/`, add «Открыть журнал». |
| M11 | `gui.go` | No single-instance guard. Autostart + a manual launch (or two quick tray clicks) gives two engines fighting over WinDivert/1080, and the second one's `Cleanup` kills the first one's process (C6). | named mutex on Windows, `flock` on the config lock file elsewhere. |
| M12 | `gui.go:270-287` | Hand-written `itoa` duplicates `strconv.Itoa`. Dead weight in a security-sensitive codebase. | delete, use `strconv`. |
| M13 | `netutil.go:331` | `frontServer.stop()` closes the listener but leaves established connections copying; after `Disable()` a stale tunnel can keep working while the UI says «Выключено». Also no connection cap. | track live connections, close them on stop, cap concurrency. |
| M14 | `netutil.go:313-329` | The front listener binds `127.0.0.1:1079` with no authentication — any local process (or a browser extension) can use it as an open SOCKS proxy. Acceptable, but must be documented. | document; optionally bind only for the session. |
| M15 | `.github/workflows/build-macos.yml:12,26` vs `go.mod` | Three different Go versions in one repo: `go 1.22` (go.mod), `'1.22'` (`build.yml`), `'stable'` (`build-*.yml`). `stable` + `go mod tidy` can silently move Fyne/x-sys minor versions between builds — non-reproducible binaries. | pin one toolchain (`go-version-file: go.mod`) everywhere; commit `go.sum`. |
| M16 | all workflows | No `gofmt`/`go vet`/`go test`/`govulncheck` gate. `autostart_other.go` is already unformatted, so adding the gate immediately fails — proof the gate is missing. | add a `lint` job and fix formatting. |
| M17 | `icon.ico` | Single 256×256 image. Windows scales it down for 16/32/48 px contexts (taskbar, Explorer, Alt-Tab) → visibly blurry icon. `icon.png` is 512 px, so the `.icns` also upscales 512→1024. | ship a multi-size `.ico` (16/24/32/48/64/128/256) and a 1024 px source PNG. |
| M18 | `build-windows.yml:35-37` | `rsrc` only embeds the icon; no `VERSIONINFO`, so the exe has no product name/version/file description (Properties shows blanks), which also feeds antivirus heuristics on an unsigned binary that loads a kernel driver. | add a `.rc` with `VERSIONINFO` + `-ldflags "-X main.version=…"`. |
| M19 | `elevate_windows.go:22-31` | Args are quoted only if they contain spaces/tabs, and embedded `"` is not escaped. | use `syscall.EscapeArg` semantics (or `%q`-style quoting). |
| M20 | `proc_windows.go:12` | Sets both `HideWindow` and `CreationFlags: CREATE_NO_WINDOW` — redundant/conflicting; `CREATE_NO_WINDOW` alone is the documented way. | keep `CREATE_NO_WINDOW`. |
| M21 | `netutil.go:163` + `engine.go:166` | `dnsReport()` runs before every search with an 8 s budget and prints to the log only — pure startup latency on the critical path. | run it concurrently with the first `probe`, or drop it on the happy path. |
| M22 | `backend.go:231-238` | ~47 generated ciadpi strategies with `Parallel()==4` → up to ~12 batches × (1.5 s settle + probe). Worst case is many minutes with no ETA and no «Отмена» other than «Остановить». | show strategy *i/N* + elapsed + a cancel that is not the global stop. |

---

## 4. Low / polish

* `netutil.go:246` — SOCKS5 `ATYP=3` reply parsing reads the length byte after `hdr[3]`, correct, but `hdr[0]` (version) is never validated on the reply. One-line fix.
* `netutil.go:252` — unknown `ATYP` returns an error *after* the connection was already established; fine, but the error text is user-visible («SOCKS: неизвестный тип адреса»).
* `netutil.go:157` — `fmt.Errorf("DNS: %v", lastErr)` can print `<nil>` when all DoH paths were skipped by the 2-minute back-off and the system resolver also failed.
* `engine.go:402-407` — `classify()` truncates to the last 50 chars, cutting the beginning of the real reason; prefer the first `: ` separator or a known-error table.
* `engine.go:284,307` — `e.sleep(1500ms)` / `e.sleep(500ms)` return values are ignored; the batch proceeds after a stop request (only the next iteration notices). Harmless, but should break.
* `engine.go:190` — `saveCache()` is called *before* the strategy is proven to work in the final start.
* `backend.go:107-110` — if `os.UserConfigDir()` fails, the cache is written relative to the CWD (inside the app folder). Return early instead.
* `go.mod:1` — module path is the bare `goob`; use a real path (`github.com/ibthe/goob`) for tooling and any future `go install`.
* `backend.go:94-97` / `elevate_windows.go:18` — `os.Executable()` error is discarded; `filepath.Dir("")` yields `"."`, so binaries are looked up relative to the CWD.
* `README.md` — no system requirements, no troubleshooting, no uninstall instructions, no note that macOS asks for the admin password on enable/disable, no statement about what leaves the machine (DoH queries go to 1.1.1.1/8.8.8.8), and no “это не VPN: блокировки по IP им не обходятся” caveat (the app itself prints exactly that string when it fails).

---

## 5. What must be **removed**

1. **`build.yml` (repository root).** It is a third CI definition that duplicates `.github/workflows/build-*.yml` but is *not* in `.github/workflows`, and it carries its own `release` job triggered on `v*` tags. Pushing a tag therefore runs **two** release pipelines that create the same release with different assets (`goob-windows.zip` twice, once from a link-less, icon-less exe). Its macOS job also ships `dist-arm64/{goob,ciadpi}` as a bare zip — no `.app`, no `Info.plist`, no icon — which contradicts README’s «распакуйте `goob.app`». Delete the file; keep `release.yml` + the two `build-*` workflows.
2. **`.DS_Store`** (8 KB, tracked at the repo root) — macOS Finder metadata with no business in git.
3. **`itoa()`** in `gui.go:270-287` — replaced by `strconv.Itoa`.
4. **The `macBackend` fallback for non-Apple Unix** (`backend.go:34-39`) — replaced by build-tagged backends / an explicit refusal.
5. **The unconditional `networksetup …proxystate off` loop in `Disable()`** — replaced by the snapshot/restore logic already half-implemented in `Cleanup()`.
6. **The `find … -iname` blob copy in both Windows workflows** — replaced by copying `zapret-winws/` deterministically (this removes the ARM64-driver hazard by construction).
7. **The 256 px-only `icon.ico`** — replaced by a multi-resolution icon (and the same for the 512 px `icon.png` source).
8. **`--filter-udp=50000-50100` / `--wf-udp=443,50000-50100`** — replaced by the correct Discord range (C3).
9. **The blind `taskkill /F /IM winws.exe` and `pkill -x ciadpi`** — replaced by PID/job tracking.
10. **`go mod tidy` as a build step** — replaced by a committed `go.sum` + `-mod=readonly` (tidy belongs in a maintenance workflow, not in every build).

---

## 6. What must be **added**

**Correctness / safety**
1. Re-probe after the final start and refuse `PhaseOn` with zero working targets (C2).
2. HTTP-response sanity in `probe()` (status code, optional content marker) and a real failure signal for `gvCheck` (H1, H2).
3. One documented pass/fail model with critical vs optional targets, shared by search and watchdog (H3); plus the “nothing is blocked” early exit (H4).
4. Parallel DoH racing with a budget smaller than the probe timeout (H5).
5. A user-visible «минимальная скорость» setting (H6).
6. An explicit “нужны права администратора” path on Windows (H7).
7. Snapshot/restore of macOS proxy settings, with errors surfaced (C5, C7).
8. Cancellable, bounded `Engine.Stop()` and a `context` threaded through backend enable/disable (C7).
9. Single-instance lock (M11) and PID-scoped process ownership (C6).

**Distribution / legal**
10. **`LICENSE`** for goob itself **plus `THIRD_PARTY_NOTICES`** — the repo ships MIT code from `bol-van/zapret` and `hufrea/byedpi` and BSD-3 code from Fyne; the zip contains their binaries, so their copyright/permission notices must be shipped inside each archive. **WinDivert** (`WinDivert.dll`/`WinDivert64.sys`) is LGPL-3.0 (dual-licensed commercially) — redistributing the driver without its licence text and the LGPL notice is a real compliance gap, and it is the component most likely to attract attention.
11. A committed **`go.sum`** (and `-mod=readonly`) so local `go build` works and builds are reproducible; pin the toolchain via `go-version-file: go.mod` (M15).
12. A **`.gitignore`** that actually covers this project: `.DS_Store`, `rsrc_*.syso`, `*.icns`, `icon.iconset/`, `byedpi/`, `zapret-win-bundle/`, `*.tgz`.
13. **Tests** — there are currently zero `*_test.go`. The pure logic is cheap to cover and is exactly where the bugs above live: `classify`, `countOK`, `good`/thresholds, SOCKS5 framing in `socksConnect` against a `net.Pipe`, `resolveHost` cache behaviour, `shQuote`, plist escaping, `expand`/`{bin}` substitution.
14. A **`lint` CI job**: `gofmt -l`, `go vet`, `go test -race ./...`, `govulncheck ./...` (M16).

**Packaging**
15. Deterministic, asserted Windows bundle (`zapret-winws/` copy + `test -f` guards for `winws.exe`, `WinDivert.dll`, `WinDivert64.sys`, `cygwin1.dll`, the two `.bin` payloads). Same for macOS: assert `ciadpi` is inside `Contents/MacOS` and is executable.
16. Multi-resolution icon + `VERSIONINFO` (M17, M18) + a `version` string surfaced in the UI and the log header.
17. macOS codesign/notarize (or an explicit, documented statement that the build is ad-hoc signed and needs `xattr -cr`) and a note that `macos-latest` targets a newer SDK than the declared `LSMinimumSystemVersion 11.0`.

**Product completeness**
18. File logging with rotation, «Открыть журнал», and copying diagnostics to the clipboard (M10).
19. A Linux backend (`nfqws`/`tpws`) or the removal of any Linux implication — right now the app *builds* for Linux and is non-functional there.
20. During search: strategy counter `i/N`, elapsed time, and a cancel that isn’t the global stop (M22).
21. `SetSystemTrayWindow` + correct tray-icon ordering (M6).
22. README rewrite: prerequisites (`cygwin1.dll`, `*.bin`, `WinDivert64.sys` next to `goob.exe`), macOS admin-password prompts, what data leaves the machine (DoH to Cloudflare/Google), limitations (not a VPN; IP-level blocks) and troubleshooting (`xattr`, SmartScreen, antivirus), plus release notes that match the actual artifact layout.

---

## 7. Suggested order of work

1. **C1/C2/C3** — stop lying about success (macOS proxy coverage, post-start verification, Discord ports). These are the bugs a user actually feels.
2. **C4/C5/C6** — packaging determinism and not destroying other people's proxy/process state.
3. **H1–H5** — make the strategy oracle trustworthy; this is the core value proposition.
4. **Legal + reproducible builds** (LICENSE/notices, `go.sum`, `.gitignore`, tests+lint job) — cheap, and they unblock distributing anything at all.
5. **C7, M-series, polish** — quality of life.
6. Delete `build.yml` and `.DS_Store` as part of step 4 (they are one-line changes with immediate benefit).

---

## 8. Status: what was actually changed

Fixed on branch `arena/2901a8e8-goob` (all non-GUI code type-checks for
`linux/amd64`, `darwin/arm64`, `windows/amd64`; `go test -race` passes;
`gofmt -l` is empty). The Fyne GUI was type-checked against the real v2.8.0
API; it has **not** been run on Windows or macOS from this environment.

| # | Item | State |
|---|---|---|
| C1 | macOS HTTP/HTTPS proxy + SOCKS hint in UI | fixed: HTTP CONNECT + absolute-form forward proxy share the front listener; final probe uses the system HTTP proxy (`netutil.go`, `engine.go`) |
| C2 | `PhaseOn` only after re-probe of the real start | fixed (`engine.go`) |
| C3 | Discord ports `19294-19344,50000-50099` | fixed (`backend_win.go`) |
| C4 | deterministic `zapret-winws/` copy + file assertions | fixed (`build-windows.yml`) |
| C5 | proxy snapshot/restore, no blind `…state off` | fixed: durable user-private snapshot and restore only settings still pointing to goob after crash/quit; best-effort crash cleanup keeps snapshot if networksetup cannot restore without admin (`backend_mac.go`, `proxy_state.go`) |
| C6 | only own PIDs killed (`taskkill -IM` / `pkill` gone) | fixed (`backend.go`, `backend_*.go`) |
| C7 | bounded `Stop()`, cleanup never prompts for a password | fixed (`engine.go`, `backend_mac.go`) |
| H1 | HTTP status + marker checks | fixed (`engine.go`) |
| H2 | `gvCheck` fails when no googlevideo host was contacted | fixed (`engine.go`) |
| H3 | one pass/fail model (critical + ≥½ optional) | fixed (`pass`, `working`) |
| H4 | “nothing is blocked” early exit | fixed (`engine.go`) |
| H5 | DoH raced in parallel, 2.5 s budget | fixed (`netutil.go`) |
| H6 | `MinSpeed` setting + speed-gate reason in the log | fixed (`gui.go`, `engine.go`) |
| H7 | explicit “needs administrator” message | fixed (`gui.go`, `elevate_windows.go`) |
| M1 | plist built with `encoding/xml` escaping | fixed (`autostart_darwin.go`) |
| M2 | per-OS backends, Linux refuses to start | fixed (`platform_*.go`, `backend_other.go`) |
| M3 | 700 ms readiness + bounded output capture | fixed (`backend.go`) |
| M4/M5 | DNS cache bounded; DoH back-off correctness | fixed (`netutil.go`) |
| M6 | tray menu before icon, `SetSystemTrayWindow` | fixed (`gui.go`) |
| M7/M8 | tray applies prefs; rescan disabling | fixed (`gui.go`) |
| M9/M10 | log as scrollable label, file log + rotate + copy | fixed (`gui.go`, `logfile.go`) |
| M11 | single-instance mutex / flock | fixed (`instance_*.go`) |
| M12 | hand-written `itoa` removed | removed |
| M13 | front server closes live tunnels + tracks conns | fixed (`netutil.go`) |
| M16 | `gofmt`/`vet`/`test -race`/`govulncheck` job | added (`lint.yml`) |
| M17/M18 | multi-size `.ico`, version shown in log | fixed (`icon.ico`, `version.go`) |
| M19/M20 | `EscapeArg`, `CREATE_NO_WINDOW` only | fixed |
| §5.1/5.2 | `build.yml`, `.DS_Store` | removed |
| §6.10 | `LICENSE`, `THIRD_PARTY_NOTICES.md`, licences in archives | added |
| §6.13 | first tests (`engine_test.go`, 15 cases) | added |

Not done here, intentionally: the GUI has not been launched on a real Windows
or macOS host; `go.sum` is produced once by the new `deps` workflow (the
sandbox has no access to `proxy.golang.org`); notarisation and a Linux backend
(`nfqws`) remain open items from §6.17/§6.19.


## 9. Follow-up: macOS front proxy protocol verification

A second-pass review found that the initial HTTP/HTTPS settings change was incomplete:
`networksetup` pointed HTTP and secure-web proxy settings at `127.0.0.1:1079`,
but the front listener originally accepted only SOCKS5. The listener now detects
SOCKS5 vs HTTP, supports HTTP CONNECT for HTTPS and absolute-form requests for
plain HTTP, bounds the request headers, strips proxy-only credentials/headers,
and resolves the destination through the existing DoH + ciadpi path.

The final post-start health check now uses `http://127.0.0.1:1079`, matching the
protocol configured in macOS Network settings. Candidate strategy evaluation
still probes each ciadpi SOCKS listener directly so the strategy search remains
isolated from system proxy configuration.

The pre-goob macOS proxy snapshot is now written atomically with user-only
permissions under the application config directory. Normal shutdown and next
startup after a crash restore only proxy types that still point at goob; manual
proxy changes made while goob was active are not overwritten. This snapshot
records enable state, server and port; authenticated proxy credentials are not
captured by `networksetup -get*proxy` and cannot be restored by this mechanism.
