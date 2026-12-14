package tui

import (
	"fmt"
	"slices"

	"github.com/Zagorsky17/ServerSecurityGo/internal/view"
)

var sections = [...]struct {
	title  string
	panels []panelID
}{
	{"tui.section.overview", []panelID{pStatus}},
	{"tui.panel.procs", []panelID{pSusp, pProcs}},
	{"tui.panel.net", []panelID{pNet, pPorts, pLoad, pUFW}},
	{"tui.section.security", []panelID{pSys, pAudit, pAuth, pF2B, pLearning}},
	{"tui.section.resources", []panelID{pMetrics}},
	{"web.tab.history", []panelID{pHist, pChanges, pTimeline}},
	{"tui.section.scanner", []panelID{pScanner}},
}

func (a *App) section() int {
	for i, s := range sections {
		if slices.Contains(s.panels, a.focus) {
			return i
		}
	}
	return 0
}

func (a *App) goSection(i int) bool {
	vis := a.visible()
	for _, p := range sections[i].panels {
		if slices.Contains(vis, p) {
			a.focusPanel(p)
			return true
		}
	}
	return false
}

func (a *App) cycleSection(d int) {
	if a.data == nil || !a.data.partial {
		a.cyclePanel(d)
		return
	}
	for i := 1; i <= len(sections); i++ {
		if a.goSection((a.section() + d*i + len(sections)) % len(sections)) {
			return
		}
	}
}

func (a *App) modeText() string {
	return a.tr([]string{"tui.mode.short", "tui.mode.normal", "tui.mode.full"}[a.mode])
}

func (a *App) sectionLayout(w, h int) {
	s := a.data.Status
	a.scr.Text(0, 0, w, s.Host.Hostname+" · "+s.Time.Local().Format("15:04:05")+" · "+a.modeText(), stBold)
	by := s.Stats.ByRisk
	style := stNormal
	if s.Stale || len(s.Warnings) > 0 || s.SystemIncomplete > 0 || s.SystemHigh+by["HIGH"]+by["CRITICAL"] > 0 {
		style = stWarn
	}
	a.scr.Text(0, 1, w, fmt.Sprintf("CRITICAL %d · HIGH+ %d · ⚠ %d", by["CRITICAL"]+s.SystemCritical, by["HIGH"]+by["CRITICAL"]+s.SystemHigh, len(s.Warnings)), style)
	vis := a.visible()
	current := a.section()
	// В низком окне оставляем место для рамки и хотя бы одной строки данных.
	compact := h < 2+len(sections)+len(sections[current].panels)+3
	y := 2
	for i, group := range sections {
		if compact && i != current {
			continue
		}
		style := stDim
		if i == current {
			style = stAccent
		}
		a.sections[i] = rect{0, y, w, 1}
		title := a.tr(group.title)
		if group.panels[0] == pMetrics && !a.hasMetrics() {
			title += " · " + a.tr("web.metrics.disabled")
		}
		a.scr.Text(0, y, w, "  "+title, style)
		y++
		if i != current || len(group.panels) == 1 {
			continue
		}
		for _, p := range group.panels {
			index := slices.Index(vis, p)
			if index < 0 {
				continue
			}
			row := rect{0, y, w, 1}
			prefix, style := "  ", stDim
			if p == a.focus {
				prefix, style = "› ", stActive
				a.focusRow = row
			} else {
				a.rects[p] = row
				a.headers[p] = 0
			}
			label := fmt.Sprintf("%s[%d] %s", prefix, index+1, a.panelTitle(p))
			if f := a.lists[p].filter; f != "" {
				label += " · /" + f
			}
			a.scr.Text(0, y, w, label, style)
			y++
		}
	}
	a.rects[a.focus] = rect{0, y, w, h - y}
	a.drawList(a.focus, a.rects[a.focus])
}

func (a *App) openHome() bool {
	if a.focus != pStatus || a.inMain || a.data == nil || !a.data.partial {
		return false
	}
	i := a.lists[pStatus].cursor
	if i >= len(a.home) {
		return false
	}
	target, ok := map[string]panelID{"suspicious": pSusp, "all": pProcs, "system": pSys, "scanner": pScanner, "ports": pPorts, "history": pHist, "audit": pAudit, "netload": pLoad, "metrics": pMetrics}[a.home[i].Tab]
	if ok && slices.Contains(a.visible(), target) {
		a.focusPanel(target)
		return true
	}
	return false
}

func (a *App) dashboard(b *lb) {
	s := a.data.Status
	if len(s.Dashboard) == 0 {
		a.overview(b)
		return
	}
	if s.Stale {
		b.para(a.tr("web.data_stale"), stWarn, 0)
	}
	for _, r := range a.home {
		style := stNormal
		if r.Alert {
			style = stWarn
		}
		b.para(a.txt(r.Text), style, 0)
	}
	b.para(a.tr("tui.dashboard.help"), stAccent, 0)
	if len(s.Profiles) > 0 {
		p := s.Profiles[a.profile%len(s.Profiles)]
		b.header(a.tr("tui.profile") + " · " + a.txt(p.Name))
		if len(p.Rows) == 0 {
			b.para(a.tr("tui.dashboard.learning"), stDim, 0)
		}
		for _, r := range p.Rows {
			b.para(a.txt(r), stNormal, 0)
		}
		if a.mode == 2 && len(p.Rows) > 0 {
			b.para(a.tr("tui.dashboard.range"), stDim, 0)
		}
	}
	for _, w := range s.Warnings {
		b.para(a.txt(w), stWarn, 0)
	}
	if a.mode == 2 {
		a.overview(b)
	}
}

func (a *App) scannerPanel(b *lb) {
	st := a.data.Status
	if d := st.Diagnostics; d != nil {
		cpu, rss := "—", "—"
		if d.CPU != nil {
			cpu = fmtMetric(*d.CPU)
		}
		if d.RSS > 0 {
			rss = fmtBytes(d.RSS)
		}
		b.para(a.tr("tui.dashboard.self", cpu, rss), stBold, 0)
		if i := a.lists[pScanner].cursor; i < len(d.Tasks) {
			t := d.Tasks[i]
			b.header(a.txt(t.Name) + " · " + fmtTime(t.Started))
			if t.Running {
				b.para(a.tr("tui.dashboard.running"), stAccent, 0)
			}
			if t.Pressure {
				b.para(a.tr("warn.task_pressure", a.txt(t.Name)), stWarn, 0)
			}
			if t.Runs > 0 {
				b.para(a.tr("tui.dashboard.times", fmtMetric(t.Last), fmtMetric(t.Average), fmtMetric(t.Max)), stNormal, 0)
			}
			actual := "—"
			if t.Interval > 0 {
				actual = fmtMetric(t.Interval)
			}
			b.para(a.tr("tui.dashboard.period", actual, fmtMetric(t.Period)), stNormal, 0)
			style := stNormal
			if t.Failed {
				style = stWarn
			}
			b.para(a.tr("tui.dashboard.runs", t.Runs, t.Missed, t.Errors), style, 0)
		}
	}
	if j := st.Journal; j.Enabled {
		b.kv(a.tr("journal.last"), fmtTime(j.LastWrite))
		b.para(a.tr("tui.dashboard.log", j.PendingBytes, j.Invalid, j.Lost), stNormal, 0)
	} else {
		b.para(a.tr("tui.dashboard.memory"), stDim, 0)
	}
	for _, w := range st.Warnings {
		b.para(a.txt(w), stWarn, 0)
	}
	b.header(a.tr("tui.source.checked"))
	for _, x := range st.Sources {
		b.kv(a.txt(x.Name), fmtTime(x.Time))
	}
}

func (a *App) rememberProcess() {
	if a.focus == pProcs || a.focus == pSusp {
		if p, ok := a.selectedProc(); ok {
			a.selected[a.focus] = p.Key
		}
	}
}

func (a *App) restoreProcess() {
	p := a.focus
	if p != pProcs && p != pSusp {
		return
	}
	key := a.selected[p]
	if key == "" {
		return
	}
	rows := a.procs
	if p == pSusp {
		rows = a.susp
	}
	if i := slices.IndexFunc(rows, func(v view.Summary) bool { return v.Key == key }); i >= 0 {
		a.lists[p].cursor = i
	} else if _, ok := a.byKey[key]; !ok {
		a.flash(a.tr("tui.dashboard.exit", key), true)
		a.selected[p] = ""
		a.mainOffset = 0
	}
}
