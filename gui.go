package main

import (
	_ "embed"
	"image/color"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

//go:embed icon.png
var iconPNG []byte

var (
	colGray   = color.NRGBA{R: 140, G: 140, B: 150, A: 255}
	colOrange = color.NRGBA{R: 240, G: 160, B: 30, A: 255}
	colGreen  = color.NRGBA{R: 40, G: 190, B: 90, A: 255}
	colRed    = color.NRGBA{R: 225, G: 70, B: 60, A: 255}
)

func main() {
	// goob работает только там, где есть движок: иначе он молча собирается,
	// но при первом запуске дёргает чужие команды (так было на Linux).
	if platformBackend().Name() == "нет" {
		notifyStartupError("goob сейчас работает только на Windows и macOS")
		return
	}
	autostart := false
	for _, a := range os.Args[1:] {
		if a == "--autostart" {
			autostart = true
		}
	}
	// Без прав администратора WinDivert не загрузится: показываем причину,
	// а не «winws завершился сразу» через полминуты подбора.
	if !ensureAdmin() {
		notifyStartupError("goob нужны права администратора: без них обход блокировок не работает.\n" +
			"Запустите программу ещё раз и разрешите запрос контроля учётных записей.")
		return
	}
	if release, err := acquireInstance(); err == errAlreadyRunning {
		notifyStartupError("goob уже запущен. Откройте окно из значка в трее.")
		return
	} else {
		defer release()
	}

	openLog()
	defer closeLog()

	a := app.NewWithID("io.github.goob")
	icon := fyne.NewStaticResource("icon.png", iconPNG)
	a.SetIcon(icon)
	w := a.NewWindow("goob")
	w.Resize(fyne.NewSize(480, 680))

	eng := NewEngine(newBackend())
	prefs := a.Preferences()
	applyPrefs := func() {
		eng.SpeedURL = strings.TrimSpace(prefs.String("speedURL"))
		eng.Custom = strings.TrimSpace(prefs.String("customArgs"))
		if v, err := strconv.ParseFloat(strings.TrimSpace(prefs.String("minSpeed")), 64); err == nil && v > 0 {
			eng.MinSpeed = v
		} else {
			eng.MinSpeed = 500
		}
	}
	applyPrefs()

	// ---- Верхняя часть: статус и главная кнопка ----
	title := canvas.NewText("Выключено", colGray)
	title.TextSize = 30
	title.TextStyle = fyne.TextStyle{Bold: true}
	title.Alignment = fyne.TextAlignCenter

	detail := widget.NewLabelWithStyle("Нажмите «Включить», и goob сам подберёт обход блокировок",
		fyne.TextAlignCenter, fyne.TextStyle{})
	detail.Wrapping = fyne.TextWrapWord

	progress := widget.NewProgressBar()
	progress.Hide()

	btn := widget.NewButtonWithIcon("Включить", theme.MediaPlayIcon(), nil)
	btn.Importance = widget.HighImportance

	// ---- Сервисы ----
	services := container.NewVBox(widget.NewLabel("Пока нет данных"))
	setChecks := func(cs []Check) {
		if len(cs) == 0 {
			return
		}
		objs := make([]fyne.CanvasObject, 0, len(cs))
		for _, c := range cs {
			text := "✓  " + c.Name
			switch {
			case c.OK:
			case c.Skipped:
				text = "·  " + c.Name + " (не проверено)"
			default:
				text = "✗  " + c.Name + " (" + c.Err + ")"
			}
			l := widget.NewLabel(text)
			l.Wrapping = fyne.TextWrapWord
			objs = append(objs, l)
		}
		services.Objects = objs
		services.Refresh()
	}

	// ---- Журнал ----
	var logMu sync.Mutex
	var lines []string
	logView := widget.NewLabel("")
	logView.Wrapping = fyne.TextWrapWord
	logScroll := container.NewVScroll(logView)
	logScroll.SetMinSize(fyne.NewSize(400, 220))
	eng.OnLog = func(s string) {
		line := stamp() + s
		logger.write(line)
		logMu.Lock()
		lines = append(lines, line)
		if len(lines) > logKeepLines {
			lines = lines[len(lines)-logKeepLines:]
		}
		text := strings.Join(lines, "\n")
		logMu.Unlock()
		fyne.Do(func() {
			logView.SetText(text)
			logScroll.ScrollToBottom()
		})
	}

	// ---- Действия ----
	var (
		busyMu sync.Mutex
		busy   bool
	)
	setBusy := func(b bool) {
		busyMu.Lock()
		busy = b
		busyMu.Unlock()
	}
	isBusy := func() bool {
		busyMu.Lock()
		defer busyMu.Unlock()
		return busy
	}

	// start и stop - единственные места, откуда движок запускается и
	// останавливается, поэтому пункт в трее и кнопка ведут себя одинаково.
	start := func(force bool) {
		applyPrefs()
		eng.Start(force)
	}
	stop := func() {
		btn.Disable()
		btn.SetText("Выключаю…")
		go func() {
			err := eng.Stop()
			fyne.Do(func() {
				if err != nil {
					dialog.ShowError(err, w)
					if eng.NeedsCleanup() {
						btn.SetText("Повторить восстановление")
					} else {
						btn.SetText("Попробовать снова")
					}
					btn.SetIcon(theme.ViewRefreshIcon())
					btn.Enable()
					return
				}
				btn.SetText("Включить")
				btn.SetIcon(theme.MediaPlayIcon())
				btn.Enable()
			})
		}()
	}
	toggle := func() {
		if isBusy() {
			return
		}
		if eng.Running() || eng.NeedsCleanup() {
			stop()
			return
		}
		start(false)
	}
	btn.OnTapped = toggle

	quit := func() {
		go func() {
			if err := eng.Stop(); err != nil {
				fyne.Do(func() { dialog.ShowError(err, w) })
				return
			}
			closeLog()
			fyne.Do(a.Quit)
		}()
	}

	// ---- Трей ----
	var desk desktop.App
	hasTray := false
	if d, ok := a.(desktop.App); ok {
		desk = d
		hasTray = true
	}
	refreshTray := func(s State) {
		if !hasTray {
			return
		}
		label := "Включить"
		if eng.NeedsCleanup() {
			label = "Восстановить прокси"
		} else if s.Phase == PhaseOn || s.Phase == PhaseSearching {
			label = "Выключить"
		}
		desk.SetSystemTrayMenu(fyne.NewMenu("goob",
			fyne.NewMenuItem("Открыть окно", func() { w.Show() }),
			fyne.NewMenuItem(label, toggle),
			fyne.NewMenuItemSeparator(),
			fyne.NewMenuItem("Выйти", quit),
		))
	}

	// ---- Отрисовка состояния ----
	render := func(s State) {
		switch s.Phase {
		case PhaseOff:
			title.Text, title.Color = "Выключено", colGray
			btn.SetText("Включить")
			btn.SetIcon(theme.MediaPlayIcon())
			btn.Enable()
			progress.Hide()
			if s.Message != "" {
				detail.SetText(s.Message)
			} else {
				detail.SetText("Нажмите «Включить», и goob сам подберёт обход блокировок")
			}
		case PhaseSearching:
			title.Text, title.Color = "Подбор…", colOrange
			btn.SetText("Остановить")
			btn.SetIcon(theme.MediaStopIcon())
			btn.Enable()
			progress.SetValue(s.Progress)
			progress.Show()
			detail.SetText(s.Message)
		case PhaseOn:
			title.Text, title.Color = "Работает", colGreen
			btn.SetText("Выключить")
			btn.SetIcon(theme.MediaStopIcon())
			btn.Enable()
			progress.Hide()
			msg := s.Message
			if s.Speed > 0 {
				msg += "\nСкорость видео: " + strconv.Itoa(int(s.Speed)) + " КБ/с"
			}
			// Приложения, которые не смотрят настройки системного прокси,
			// работают только когда им укажешь адрес вручную.
			if addr := eng.ProxyAddr(); addr != "" {
				msg += "\nSOCKS5 для отдельных программ: " + addr
			}
			detail.SetText(msg)
		case PhaseError:
			title.Text, title.Color = "Не удалось", colRed
			if eng.NeedsCleanup() {
				btn.SetText("Повторить восстановление")
			} else {
				btn.SetText("Попробовать снова")
			}
			btn.SetIcon(theme.ViewRefreshIcon())
			btn.Enable()
			progress.Hide()
			detail.SetText(s.Message)
		}
		title.Refresh()
		setChecks(s.Checks)
	}
	eng.OnState = func(s State) {
		fyne.Do(func() {
			render(s)
			refreshTray(s)
		})
	}

	// ---- Настройки ----
	auto := widget.NewCheck("Запускать вместе с системой", nil)
	auto.SetChecked(autostartEnabled())
	reverting := false
	auto.OnChanged = func(on bool) {
		if reverting {
			return
		}
		if err := setAutostart(on); err != nil {
			dialog.ShowError(err, w)
			reverting = true
			auto.SetChecked(!on)
			reverting = false
		}
	}

	speedEntry := widget.NewEntry()
	speedEntry.SetPlaceHolder("ссылка videoplayback (необязательно)")
	speedEntry.SetText(prefs.String("speedURL"))
	speedEntry.OnChanged = func(s string) { prefs.SetString("speedURL", s) }
	speedHelp := widget.NewLabel("Для замера скорости YouTube: в браузере откройте видео, DevTools, вкладка Network, " +
		"найдите запрос videoplayback и вставьте его адрес. Ссылка временная.")
	speedHelp.Wrapping = fyne.TextWrapWord

	minEntry := widget.NewEntry()
	minEntry.SetPlaceHolder("500")
	minEntry.SetText(prefs.String("minSpeed"))
	minEntry.OnChanged = func(s string) { prefs.SetString("minSpeed", s) }
	minHelp := widget.NewLabel("Минимальная скорость видео, КБ/с. Стратегия, которая открывает сайты, " +
		"но не тянет видео, рабочей не считается. По умолчанию 500.")
	minHelp.Wrapping = fyne.TextWrapWord

	customEntry := widget.NewEntry()
	customEntry.SetPlaceHolder("например: --oob 1+s --split 3+s")
	customEntry.SetText(prefs.String("customArgs"))
	customEntry.OnChanged = func(s string) { prefs.SetString("customArgs", s) }
	customHelp := widget.NewLabel("Свои параметры движка (ciadpi на macOS, winws на Windows). " +
		"Если знаете рабочие параметры для вашего провайдера, укажите их: они проверяются первыми.")
	customHelp.Wrapping = fyne.TextWrapWord

	var rescan *widget.Button
	rescan = widget.NewButtonWithIcon("Подобрать стратегию заново", theme.ViewRefreshIcon(), func() {
		if isBusy() {
			return
		}
		setBusy(true)
		rescan.Disable()
		go func() {
			err := eng.Stop()
			if err != nil {
				setBusy(false)
				fyne.Do(func() {
					rescan.Enable()
					dialog.ShowError(err, w)
				})
				return
			}
			start(true)
			setBusy(false)
			fyne.Do(rescan.Enable)
		}()
	})

	copyLog := widget.NewButtonWithIcon("Скопировать журнал", theme.ContentCopyIcon(), func() {
		text := tailLog(logKeepLines)
		if strings.TrimSpace(text) == "" {
			logMu.Lock()
			text = strings.Join(lines, "\n")
			logMu.Unlock()
		}
		a.Clipboard().SetContent(text)
		dialog.ShowInformation("Журнал", "Последние строки журнала скопированы в буфер обмена.", w)
	})

	settings := widget.NewAccordion(
		widget.NewAccordionItem("Настройки", container.NewVBox(
			auto, customEntry, customHelp,
			container.NewVBox(widget.NewLabel("Минимальная скорость, КБ/с"), minEntry, minHelp),
			speedEntry, speedHelp, rescan)),
		widget.NewAccordionItem("Журнал", container.NewVBox(copyLog, logScroll)),
	)

	content := container.NewVBox(
		container.NewPadded(title),
		detail,
		container.NewPadded(btn),
		progress,
		widget.NewSeparator(),
		widget.NewLabelWithStyle("Доступность сервисов", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		services,
		widget.NewSeparator(),
		settings,
	)
	w.SetContent(container.NewVScroll(container.NewPadded(content)))

	w.SetCloseIntercept(func() {
		if hasTray {
			w.Hide()
		} else {
			quit()
		}
	})

	// Значок ставится после меню: на macOS иконка создаётся вместе с меню,
	// и обратный порядок оставлял трей без картинки.
	refreshTray(State{})
	if hasTray {
		desk.SetSystemTrayIcon(icon)
		desk.SetSystemTrayWindow(w)
	}
	w.Show()
	if autostart {
		go func() {
			time.Sleep(400 * time.Millisecond)
			fyne.Do(w.Hide)
			start(false)
		}()
	}
	a.Run()
}
