package main

import (
	_ "embed"
	"image/color"
	"os"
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
	autostart := false
	for _, a := range os.Args[1:] {
		if a == "--autostart" {
			autostart = true
		}
	}
	ensureAdmin() // Windows: перезапуск с правами администратора

	a := app.NewWithID("io.github.goob")
	icon := fyne.NewStaticResource("icon.png", iconPNG)
	a.SetIcon(icon)
	w := a.NewWindow("goob")
	w.Resize(fyne.NewSize(460, 660))

	eng := NewEngine(newBackend())
	prefs := a.Preferences()
	applyPrefs := func() {
		eng.SpeedURL = strings.TrimSpace(prefs.String("speedURL"))
		eng.Custom = strings.TrimSpace(prefs.String("customArgs"))
	}

	// ---- Верхняя часть: статус и главная кнопка ----
	title := canvas.NewText("Выключено", colGray)
	title.TextSize = 30
	title.TextStyle = fyne.TextStyle{Bold: true}
	title.Alignment = fyne.TextAlignCenter

	detail := widget.NewLabelWithStyle("Нажмите «Включить», и goob сам подберёт обход блокировок",
		fyne.TextAlignCenter, fyne.TextStyle{})
	detail.Wrapping = fyne.TextWrapWord

	btn := widget.NewButtonWithIcon("Включить", theme.MediaPlayIcon(), nil)
	btn.Importance = widget.HighImportance

	// ---- Сервисы ----
	services := container.NewGridWithColumns(2, widget.NewLabel("Пока нет данных"))
	setChecks := func(cs []Check) {
		if len(cs) == 0 {
			return
		}
		objs := make([]fyne.CanvasObject, 0, len(cs))
		for _, c := range cs {
			text := "✓  " + c.Name
			if !c.OK {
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
	logEntry := widget.NewMultiLineEntry()
	logEntry.Wrapping = fyne.TextWrapWord
	logEntry.Disable()
	eng.OnLog = func(s string) {
		logMu.Lock()
		lines = append(lines, time.Now().Format("15:04:05  ")+s)
		if len(lines) > 200 {
			lines = lines[len(lines)-200:]
		}
		text := strings.Join(lines, "\n")
		logMu.Unlock()
		fyne.Do(func() { logEntry.SetText(text) })
	}
	logBox := container.NewGridWrap(fyne.NewSize(420, 200), logEntry)

	// ---- Действия ----
	toggle := func() {
		if eng.Running() {
			btn.Disable()
			btn.SetText("Выключаю…")
			go eng.Stop()
			return
		}
		applyPrefs()
		eng.Start(false)
	}
	btn.OnTapped = toggle

	quit := func() {
		go func() {
			eng.Stop()
			fyne.Do(a.Quit)
		}()
	}

	// ---- Трей ----
	var desk desktop.App
	hasTray := false
	if d, ok := a.(desktop.App); ok {
		desk = d
		hasTray = true
		desk.SetSystemTrayIcon(icon)
	}
	refreshTray := func(s State) {
		if !hasTray {
			return
		}
		label := "Включить"
		if s.Phase == PhaseOn || s.Phase == PhaseSearching {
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
			detail.SetText("Нажмите «Включить», и goob сам подберёт обход блокировок")
		case PhaseSearching:
			title.Text, title.Color = "Подбор…", colOrange
			btn.SetText("Остановить")
			btn.SetIcon(theme.MediaStopIcon())
			btn.Enable()
			detail.SetText(s.Message)
		case PhaseOn:
			title.Text, title.Color = "Работает", colGreen
			btn.SetText("Выключить")
			btn.SetIcon(theme.MediaStopIcon())
			btn.Enable()
			msg := s.Message
			if s.Speed > 0 {
				msg += "\nСкорость видео: " + itoa(int(s.Speed)) + " КБ/с"
			}
			detail.SetText(msg)
		case PhaseError:
			title.Text, title.Color = "Не удалось", colRed
			btn.SetText("Попробовать снова")
			btn.SetIcon(theme.ViewRefreshIcon())
			btn.Enable()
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

	customEntry := widget.NewEntry()
	customEntry.SetPlaceHolder("например: --oob 1+s --split 3+s")
	customEntry.SetText(prefs.String("customArgs"))
	customEntry.OnChanged = func(s string) { prefs.SetString("customArgs", s) }
	customHelp := widget.NewLabel("Свои параметры движка (ciadpi на macOS, winws на Windows). " +
		"Если знаете рабочие параметры для вашего провайдера, укажите их: они проверяются первыми.")
	customHelp.Wrapping = fyne.TextWrapWord

	rescan := widget.NewButtonWithIcon("Подобрать стратегию заново", theme.ViewRefreshIcon(), func() {
		go func() {
			eng.Stop()
			applyPrefs()
			eng.Start(true)
		}()
	})

	settings := widget.NewAccordion(
		widget.NewAccordionItem("Настройки", container.NewVBox(auto, customEntry, customHelp, speedEntry, speedHelp, rescan)),
		widget.NewAccordionItem("Журнал", logBox),
	)

	content := container.NewVBox(
		container.NewPadded(title),
		detail,
		container.NewPadded(btn),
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

	refreshTray(State{})
	if autostart {
		w.Show()
		go func() {
			time.Sleep(400 * time.Millisecond)
			fyne.Do(w.Hide)
			applyPrefs()
			eng.Start(false)
		}()
	} else {
		w.Show()
	}
	a.Run()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
