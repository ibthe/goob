# goob

Автоподбор стратегии обхода DPI.
- Windows: zapret (`winws` + WinDivert), запуск от администратора.
- macOS: byedpi (`ciadpi`) как локальный SOCKS5 и системный прокси.

## Где взять сборку
Вкладка Actions, последний запуск `build`, раздел Artifacts: `goob-windows` и `goob-macos`.
Для релиза создайте тег: `git tag v0.1.0 && git push --tags`.

## Запуск
Распакуйте архив и запустите `goob` (Windows: `goob.exe` от администратора).
Программа перебирает стратегии, проверяет YouTube, Discord, Telegram, Instagram, Facebook и googlevideo,
оставляет рабочую, кэширует выбор и перепроверяет каждые 5 минут.
macOS при первом запуске: `xattr -dr com.apple.quarantine <папка>`.

## Флаги
- `--speed-url <ссылка>` - ссылка на видеопоток googlevideo (DevTools, Network, запрос `videoplayback`) для замера скорости.
- `--min-speed <КБ/с>` - порог скорости (по умолчанию 500).
- `--sequential` - проверять стратегии по одной (на macOS по умолчанию 4 одновременно).
