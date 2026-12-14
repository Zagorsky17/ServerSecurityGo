package tui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/detect"
	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/metrics"
	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
	"github.com/Zagorsky17/ServerSecurityGo/internal/netload"
	"github.com/Zagorsky17/ServerSecurityGo/internal/view"
)

// seg — кусок строки с одним стилем; line — строка из кусков.
type seg struct {
	t  string
	st Style
}
type line []seg

// minHeight оставляет свёрнутым панелям по строке, активной — рамку и строку списка.
func (a *App) minHeight() int { return len(a.visible()) + 2 }

// draw рисует кадр целиком и выводит его.
func (a *App) draw() {
	prev := a.scr
	a.render()
	if prev != nil && prev.W == a.scr.W && prev.H == a.scr.H && slices.Equal(prev.cells, a.scr.cells) {
		return
	}
	_ = a.scr.Flush(a.out)
}

// render раскладывает панели и рисует их в буфер (без вывода — удобно
// для тестов).
func (a *App) render() {
	// В низком окне панели слева не помещаются даже рамками.
	if a.w < 20 || a.h < a.minHeight() {
		a.scr = newScreen(max(a.w, 1), max(a.h, 1))
		a.scr.Text(0, 0, a.w, a.tr("tui.too_small"), stWarn)
		return
	}
	a.scr = newScreen(a.w, a.h)
	contentH := a.h - 1

	// Ширина левой колонки. В узком окне или при увеличении (+) одна из
	// сторон занимает весь экран.
	lw := a.w * 2 / 5
	lw = min(max(lw, 38), a.w-30)
	showLeft, showMain := true, true
	if a.w < 80 || a.zoom {
		if a.inMain {
			showLeft = false
		} else {
			showMain = false
		}
	}
	if !showLeft {
		lw = 0
	} else if !showMain {
		lw = a.w
	}
	for i := range a.rects {
		a.rects[i] = rect{}
	}

	clear(a.sections[:])
	if showLeft {
		if a.data != nil && a.data.partial {
			a.sectionLayout(lw, contentH)
		} else {
			a.layoutLeft(lw, contentH)
		}
	}
	if showMain {
		a.rects[nPanels] = rect{lw, 0, a.w - lw, contentH}
		a.drawMain(a.rects[nPanels])
	}
	a.drawBottom()
	if a.menu != nil {
		a.drawCopyMenu()
	}
	if a.help {
		a.drawHelp()
	}
}

// layoutLeft раскладывает панели слева «гармошкой», как в lazygit:
// развёрнутая панель получает почти всю высоту, остальные — по
// несколько строк.
//
// В низком окне (80×24) свёрнутые панели сжимаются до рамки с заголовком
// (до одной строки), а если и этого мало — прячется «Сводка»: развёрнутой
// панели нужно хотя бы несколько строк списка.
func (a *App) layoutLeft(lw, contentH int) {
	// Свёрнутые панели-списки: все, кроме развёрнутой.
	lists := a.visible()[1:]
	folded := len(lists) - 1
	const bigMin = 10
	statusH := 6
	if contentH-statusH < folded*2+bigMin {
		statusH = max(0, contentH-(folded*2+bigMin))
		if statusH < 3 {
			statusH = 0
		}
	}
	a.rects[pStatus] = rect{0, 0, lw, statusH}
	avail := contentH - statusH
	small := min(max(avail/(folded+3), 3), 7)
	if a.data != nil && a.data.partial {
		small = 1
	}
	big := avail - small*folded
	if big < bigMin {
		small = max(1, min(3, (avail-bigMin)/folded))
		big = avail - small*folded
	}
	y := statusH
	for i, p := range lists {
		h := small
		if p == a.expanded && a.focus != pStatus {
			h = big
		}
		if i == len(lists)-1 && a.focus != pStatus {
			h = contentH - y // остаток — последней панели
		}
		a.rects[p] = rect{0, y, lw, h}
		y += h
	}
	if statusH > 0 {
		a.drawStatus(a.rects[pStatus])
	}
	for _, p := range lists {
		a.drawList(p, a.rects[p])
	}
}

func (a *App) panelActive(p panelID) bool { return !a.inMain && a.focus == p }

// ---------------------------------------------------------------------
// Панель «Сводка»
// ---------------------------------------------------------------------

func (a *App) drawStatus(r rect) {
	s := a.scr
	s.Box(r.x, r.y, r.w, r.h, "[1] "+a.panelTitle(pStatus), a.panelActive(pStatus))
	iw := r.w - 4
	x := r.x + 2
	if a.data == nil {
		msg := a.tr("tui.loading")
		if a.err != nil {
			msg = a.tr("tui.error", a.err.Error())
		}
		s.Text(x, r.y+1, iw, msg, stErr)
		return
	}
	st := a.data.Status
	h := st.Host
	host := sanitize(h.Hostname)
	if st.Demo {
		host += " · " + a.tr("tui.demo")
	}
	s.Text(x, r.y+1, iw, fmt.Sprintf("%s · %s · %s", host, h.OS, h.Kernel), stBold)
	scanLine := a.tr("tui.scan_line", st.Time.Local().Format("15:04:05"), st.DurationMs, secs(st.Interval), a.txt(a.src.Describe()))
	scanStyle := stDim
	if st.Stale {
		scanLine = a.tr("tui.data_stale") + " · " + scanLine
		scanStyle = stErr
	}
	s.Text(x, r.y+2, iw, scanLine, scanStyle)
	cx := x
	for _, rk := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
		n := st.Stats.ByRisk[rk]
		stl := riskStyle(rk)
		if n == 0 {
			stl = stDim
		}
		cx += s.Text(cx, r.y+3, x+iw-cx, fmt.Sprintf("%s %d  ", strings.TrimSpace(riskShort(rk)), n), stl)
	}
	line := a.tr("tui.counts_line", st.Stats.Total, st.Stats.Sockets, st.SystemFindings)
	s.Text(x, r.y+4, iw, line, stNormal)
	if len(st.Warnings) > 0 {
		w := fmt.Sprintf(" · ⚠ %d", len(st.Warnings))
		s.Text(x+strWidth(line), r.y+4, iw-strWidth(line), w, stWarn)
	}
}

func secs(f float64) string {
	return (time.Duration(f * float64(time.Second))).String()
}

// ---------------------------------------------------------------------
// Панели-списки
// ---------------------------------------------------------------------

func (a *App) listTitle(p panelID) string {
	if a.data != nil && a.data.partial && a.data.panel != p {
		label := fmt.Sprintf("[%d] %s", a.panelNum(p), a.panelTitle(p))
		if a.lists[p].filter != "" {
			label += " · /" + a.lists[p].filter
		}
		return label
	}
	t := fmt.Sprintf("[%d] %s (%d)", a.panelNum(p), a.panelTitle(p), a.count(p))
	if p == pProcs {
		if a.treeMode {
			t += " · " + a.tr("tui.tree")
		} else {
			t += " · " + a.sortName(a.sortMode)
		}
	}
	if f := a.lists[p].filter; f != "" {
		t += " · /" + f
	}
	return t
}

func (a *App) drawList(p panelID, r rect) {
	s := a.scr
	active := a.panelActive(p)
	if r.h == 1 {
		st := stDim
		if active {
			st = stNormal
		}
		s.Text(r.x, r.y, r.w, a.listTitle(p), st)
		a.headers[p] = 0
		return
	}
	s.Box(r.x, r.y, r.w, r.h, a.listTitle(p), active)
	if a.data != nil && a.data.partial && a.data.panel != p {
		a.headers[p] = 0
		return
	}
	iw := r.w - 2
	ih := r.h - 2
	if ih <= 0 {
		return
	}
	x, y := r.x+1, r.y+1
	// Заголовок колонок — только если панель достаточно высокая.
	header := a.columnsHeader(p, iw)
	a.headers[p] = 0
	if header != "" && ih >= 4 {
		s.Text(x, y, iw, header, stDim)
		y++
		ih--
		a.headers[p] = 1
	}
	n := a.count(p)
	l := &a.lists[p]
	// Прокрутка так, чтобы курсор был виден.
	if l.cursor < l.offset {
		l.offset = l.cursor
	}
	if l.cursor >= l.offset+ih {
		l.offset = l.cursor - ih + 1
	}
	l.offset = max(0, min(l.offset, max(0, n-ih)))
	if n == 0 {
		msg := a.tr("tui.empty")
		if p == pSusp && l.filter == "" {
			msg = a.tr("tui.no_suspicious")
		}
		s.Text(x+1, y, iw-1, msg, stDim)
		return
	}
	for i := 0; i < ih && l.offset+i < n; i++ {
		idx := l.offset + i
		segs := a.row(p, idx, iw)
		cx := x
		for _, sg := range segs {
			cx += s.Text(cx, y+i, x+iw-cx, sanitize(sg.t), sg.st)
		}
		if idx == l.cursor {
			// Ярко — в активной панели (или если её элемент открыт в
			// подробностях), приглушённо — в остальных.
			st := stSelBlur
			if active || (a.inMain && a.focus == p) {
				st = stSelFocus
			}
			s.Fill(x, y+i, iw, 1, st)
		}
	}
	// Индикатор позиции в длинном списке.
	if n > ih {
		pos := fmt.Sprintf(" %d/%d ", l.cursor+1, n)
		s.Text(r.x+r.w-1-strWidth(pos)-1, r.y+r.h-1, strWidth(pos), pos, stDim)
	}
}

// columnsHeader — подписи колонок списка для текущей ширины.
func (a *App) columnsHeader(p panelID, w int) string {
	switch p {
	case pSusp:
		return fit(a.tr("tui.cols.susp"), w)
	case pProcs:
		h := a.tr("tui.cols.procs")
		if w >= 90 {
			h += strings.Repeat(" ", 12) + a.tr("tui.cols.command")
		}
		return fit(h, w)
	case pNet:
		return fit(a.tr("tui.cols.net"), w)
	case pPorts:
		return fit(a.tr("tui.cols.ports"), w)
	case pAudit:
		return fit(a.tr("tui.cols.audit"), w)
	case pUFW:
		return fit(a.tr("tui.ufw.contents"), w)
	case pF2B:
		return fit(a.tr("tui.cols.f2b"), w)
	case pAuth, pTimeline:
		return fit(a.tr("tui.cols.hist"), w)
	case pHist:
		return fit(a.tr("tui.cols.hist"), w)
	case pSys:
		if a.systemGroup != "" {
			return fit(a.tr("tui.system.members", len(a.systemRows)), w)
		}
		return fit(a.tr("tui.cols.sys"), w)
	case pMetrics:
		return fit(a.tr("tui.cols.metrics"), w)
	case pLoad:
		return fit(a.tr("tui.cols.netload"), w)
	}
	return ""
}

func shortUser(u string) string { return fit(u, 8) }

// row — строка списка в виде кусков с цветами.
func (a *App) row(p panelID, i, w int) []seg {
	switch p {
	case pStatus:
		r := a.home[i]
		style := stNormal
		if r.Alert {
			style = stWarn
		}
		return []seg{{a.txt(r.Text), style}}
	case pScanner:
		t := a.data.Status.Diagnostics.Tasks[i]
		label := a.tr("tui.dashboard.running")
		if !t.Running {
			label = a.tr("tui.ms", fmtMetric(t.Last))
		}
		return []seg{{a.txt(t.Name), stBold}, {" " + label, stDim}}
	case pSusp:
		pr := a.susp[i]
		rest := pr.Exe
		if rest == "" {
			rest = pr.Cmdline
		}
		if pr.ExeDeleted {
			rest += " " + a.tr("tui.deleted")
		}
		return []seg{
			{fit(pr.Risk.String(), 8), riskStyle(pr.Risk.String())},
			{fitLeft(strconv.Itoa(pr.PID), 6) + " ", stNormal},
			{shortUser(pr.User) + " ", stDim},
			{fit(pr.Name, 16) + " ", stBold},
			{rest, stDim},
		}
	case pProcs:
		pr := a.procs[i]
		risk := "    "
		rst := stDim
		if pr.Risk != model.RiskInfo {
			risk, rst = riskShort(pr.Risk.String()), riskStyle(pr.Risk.String())
		}
		prefix := ""
		if a.treeMode && i < len(a.procPrefix) {
			prefix = a.procPrefix[i]
		}
		segs := []seg{
			{fitLeft(strconv.Itoa(pr.PID), 6) + " ", stNormal},
			{shortUser(pr.User) + " ", stDim},
			{fitLeft(fmt.Sprintf("%.1f", pr.CPUPercent), 6) + " ", cpuStyle(pr.CPUPercent)},
			{fitLeft(fmtBytes(pr.RSSBytes), 7) + " ", stDim},
			{risk + " ", rst},
			{prefix, stDim},
		}
		name := pr.Name
		if pr.Kernel {
			name = "[" + name + "]"
		}
		if w >= 90 {
			segs = append(segs, seg{fit(name, max(8, 18-strWidth(prefix))) + " ", stBold}, seg{pr.Cmdline, stDim})
		} else {
			segs = append(segs, seg{name, stBold})
		}
		return segs
	case pNet:
		sk := a.socks[i]
		remote := []seg{{fit("—", 21) + " ", stNormal}}
		if sk.RemotePort != 0 {
			remote = addrSegs(sk.RemoteAddr, sk.RemotePort, 21)
		}
		owner := a.tr("tui.unknown")
		ost := stDim
		if sk.PID != 0 {
			owner, ost = fmt.Sprintf("%s(%d)", sk.ProcName, sk.PID), stNormal
		}
		stState := stNormal
		if sk.State == "LISTEN" {
			stState = stAccent
		}
		segs := []seg{{fit(sk.Proto, 5) + " ", stDim}}
		segs = append(segs, addrSegs(sk.LocalAddr, sk.LocalPort, 21)...)
		segs = append(segs, remote...)
		return append(segs, seg{fit(sk.State, 11) + " ", stState}, seg{owner, ost})
	case pPorts:
		e := a.ports[i]
		risk, rst := "    ", stDim
		if e.Risk != model.RiskInfo {
			risk, rst = riskShort(e.Risk.String()), riskStyle(e.Risk.String())
		}
		if e.Suppressed {
			rst = stDim
		}
		scope, sst := a.scopeName(e.Scope), stDim
		if e.Scope == model.ScopePublic {
			sst = stWarn
		}
		svc := "—"
		if e.Service != nil {
			svc = e.Service.Name
		}
		owner := a.tr("tui.unknown")
		ost := stDim
		switch {
		case e.PID != 0:
			owner, ost = fmt.Sprintf("%s(%d)", e.ProcName, e.PID), stNormal
		case e.Docker != nil:
			owner, ost = "docker "+e.Container, stNormal
		}
		segs := []seg{{risk + " ", rst}, {fit(e.Proto, 5) + " ", stDim}}
		segs = append(segs, addrSegs(e.Addr, e.Port, 23)...)
		return append(segs, seg{fit(scope, 10) + " ", sst}, seg{fit(svc, 14) + " ", stBold}, seg{owner, ost})
	case pAudit:
		c := a.checks[i]
		sst := auditStyle(c.Status)
		// Важность имеет смысл только для проблем: у пройденных проверок и
		// советов она сбивала бы с толку.
		sev, sevSt := "    ", stDim
		if c.Status == model.AuditFail || c.Status == model.AuditWarn {
			sev, sevSt = riskShort(c.Severity.String()), riskStyle(c.Severity.String())
		}
		return []seg{
			{auditShort(c.Status) + " ", sst},
			{sev + " ", sevSt},
			{fit(a.groupName(c.Group), 8) + " ", stDim},
			{a.txt(c.Title), stNormal},
		}
	case pUFW:
		if i == 0 {
			return []seg{{a.tr("tui.ufw.summary"), stBold}}
		}
		f := a.ufwFiles[i-1]
		st := stNormal
		if f.Status != "ok" {
			st = stWarn
		}
		return []seg{{f.Path, st}}

	case pF2B:
		b := a.bans[i]
		until := a.tr("web.f2b.forever")
		if !b.Permanent {
			until = b.Until.Local().Format("02.01 15:04")
		}
		cst := stDim
		if b.Count > 1 {
			cst = stWarn // рецидивист
		}
		return []seg{
			{fit(b.IP, 20) + " ", stAddr},
			{fit(b.Jail, 10) + " ", stNormal},
			{fit(until, 11) + " ", stDim},
			{"×" + strconv.Itoa(b.Count), cst},
		}
	case pAuth:
		g := a.loginGroups[i]
		e := a.logins[g.Indices[0]]
		user := e.User
		if len(g.Indices) > 1 {
			user = ""
		}
		return []seg{{g.Last.Local().Format("01-02 15:04") + " ", stDim}, {user + " " + e.IP + " " + e.Kind + " ×" + strconv.Itoa(len(g.Indices)), riskStyle(g.Risk.String())}}
	case pLearning:
		if i == 0 {
			return []seg{{a.tr("web.tab.learning"), stNormal}}
		}
		c := a.data.Learning.Candidates[i-1]
		return []seg{{c.Exe + " " + c.Rule, stNormal}}
	case pChanges:
		title := a.tr("web.changes.installation")
		if i == 1 {
			title = a.tr("web.changes.week")
		}
		return []seg{{title, stNormal}}
	case pTimeline:
		g := a.timeGroups[i]
		e := a.timeline[g.Indices[0]]
		count := ""
		if len(g.Indices) > 1 {
			count = fmt.Sprintf("×%d ", len(g.Indices))
		}
		return []seg{{e.Time.Local().Format("01-02 15:04") + " ", stDim}, {count + e.Kind + " " + a.txt(e.Detail), riskStyle(g.Risk.String())}}
	case pHist:
		e := a.events[i]
		who := e.Name
		est := stNormal
		if e.Risk >= model.RiskMedium {
			est = riskStyle(e.Risk.String())
		}
		pid := ""
		if e.PID != 0 {
			pid = strconv.Itoa(e.PID)
		}
		return []seg{
			{e.Time.Local().Format("15:04:05") + " ", stDim},
			{fit(eventName(a.lang, e.Type), 10) + " ", est},
			{fitLeft(pid, 6) + " ", stNormal},
			{fit(who, 15) + " ", stBold},
			{a.txt(e.Details), stDim},
		}
	case pSys:
		index := a.systemRows[i]
		f := a.system[index]
		if g, ok := a.systemGroups[index]; ok && a.systemGroup == "" {
			return []seg{{riskShort(f.Risk.String()) + " ", riskStyle(f.Risk.String())}, {a.tr(g.Label(), len(g.Indices)) + " · " + strings.TrimSpace(g.Rule+g.Directory+" "+g.Owner), stBold}}
		}
		mark := ""
		if f.ReviewFirst && !f.Suppressed {
			mark = "[!] "
		}
		return []seg{
			{riskShort(f.Risk.String()) + " ", riskStyle(f.Risk.String())},
			{mark + a.txt(f.Title) + " ", stNormal},
			{f.Path, stDim},
		}
	case pLoad:
		p := a.loadPorts[i]
		// Полуоткрытые подсвечиваются: при SYN-флуде их сотни.
		hst := stDim
		if p.HalfOpen >= 256 {
			hst = stWarn
		}
		owner := "—"
		if p.PID != 0 {
			owner = fmt.Sprintf("%s(%d)", p.ProcName, p.PID)
		}
		queue := fmt.Sprintf("%d/%d", p.AcceptQueue, p.Backlog)
		return []seg{
			{fit(p.Proto, 5) + " ", stDim},
			{fitLeft(strconv.Itoa(p.Port), 6) + " ", stBold},
			{fitLeft(strconv.Itoa(p.HalfOpen), 9) + "  ", hst},
			{fitLeft(strconv.Itoa(p.Established), 7) + "  ", stNormal},
			{fit(queue, 8) + " ", stDim},
			{owner, stNormal},
		}
	case pMetrics:
		m := a.mrows[i]
		// Проценты раскрашиваются как загрузка процессора: у остальных
		// рядов (МБ/с, пакеты) цвет по значению смысла не имеет.
		nowSt := stBold
		if strings.HasSuffix(m.Name, "%") {
			nowSt = cpuStyle(m.Now)
		}
		return []seg{
			{fit(m.Name, 30) + " ", stNormal},
			{fitLeft(a.metricNow(m), 8) + "  ", nowSt},
			{fitLeft(m.aggregate(m.Avg), 8) + "  ", stDim},
			{fitLeft(m.aggregate(m.Max), 8), stDim},
		}
	}
	return nil
}

// fmtMetric — значение ряда для таблицы: без лишних знаков, но так,
// чтобы маленькие значения не выглядели нулём.
func fmtMetric(v float64) string {
	switch {
	case v == 0:
		return "0"
	case v >= 100:
		return strconv.FormatFloat(v, 'f', 0, 64)
	case v >= 1:
		return strconv.FormatFloat(v, 'f', 1, 64)
	}
	return strconv.FormatFloat(v, 'f', 2, 64)
}

func cpuStyle(v float64) Style {
	switch {
	case v >= 80:
		return Style{FG: 203, BG: -1, Bold: true}
	case v >= 20:
		return stWarn
	}
	return stNormal
}

func fmtBytes(n uint64) string {
	switch {
	case n == 0:
		return "0"
	case n >= 1<<30:
		return fmt.Sprintf("%.1fG", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0fM", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%.0fK", float64(n)/(1<<10))
	}
}

// ---------------------------------------------------------------------
// Панель подробностей
// ---------------------------------------------------------------------

func (a *App) drawMain(r rect) {
	s := a.scr
	title, lines := a.mainContent(r.w - 4)
	a.mainLines = lines
	a.mainH = r.h - 2
	maxOff := max(0, len(lines)-a.mainH)
	a.mainOffset = min(max(a.mainOffset, 0), maxOff)
	s.Box(r.x, r.y, r.w, r.h, title, a.inMain)
	for i := 0; i < a.mainH && a.mainOffset+i < len(lines); i++ {
		cx := r.x + 2
		for _, sg := range lines[a.mainOffset+i] {
			cx += s.Text(cx, r.y+1+i, r.x+r.w-2-cx, sg.t, sg.st)
		}
	}
	if len(lines) > a.mainH {
		pct := 100
		if maxOff > 0 {
			pct = a.mainOffset * 100 / maxOff
		}
		ind := fmt.Sprintf(" %d%% ", pct)
		s.Text(r.x+r.w-2-strWidth(ind), r.y+r.h-1, strWidth(ind), ind, stDim)
	}
}

// lb — построитель строк подробностей с переносом по ширине.
type lb struct {
	w     int
	lang  i18n.Lang
	lines []line
}

// tr — строка каталога на языке интерфейса.
func (b *lb) tr(key string, args ...any) string { return i18n.T(key, args...).In(b.lang) }

func (b *lb) add(segs ...seg) { b.lines = append(b.lines, line(segs)) }
func (b *lb) blank()          { b.lines = append(b.lines, nil) }

func (b *lb) header(t string) {
	if len(b.lines) > 0 {
		b.blank()
	}
	b.add(seg{t, Style{FG: 75, BG: -1, Bold: true}})
}

// para — абзац с переносом и отступом.
func (b *lb) para(text string, st Style, indent int) {
	pad := strings.Repeat(" ", indent)
	for _, l := range wrap(sanitize(text), max(10, b.w-indent)) {
		b.add(seg{pad + l, st})
	}
}

// kv — пара «ключ: значение», значение переносится с отступом.
func (b *lb) kv(k, v string) {
	const kw = 20
	parts := wrap(sanitize(v), max(10, b.w-kw-2))
	for i, p := range parts {
		key := ""
		if i == 0 {
			key = k
		}
		b.add(seg{"  " + fit(key, kw), stDim}, seg{p, stNormal})
	}
}

// kvAddr — пара «ключ: адрес:порт» с адресом цвета stAddr.
func (b *lb) kvAddr(k, addr string, port int) {
	b.add(seg{"  " + fit(k, 20), stDim}, seg{sanitize(addr), stAddr}, seg{fmt.Sprintf(":%d", port), stNormal})
}

// addrSegs — колонка «адрес:порт» шириной w плюс пробел-разделитель:
// адрес цвета stAddr, порт обычным цветом. Не помещающийся адрес
// обрезается с «…» и красится целиком.
func addrSegs(addr string, port, w int) []seg {
	p := fmt.Sprintf(":%d", port)
	if strWidth(addr)+strWidth(p) > w {
		return []seg{{fit(addr+p, w) + " ", stAddr}}
	}
	return []seg{{addr, stAddr}, {fit(p, w-strWidth(addr)) + " ", stNormal}}
}

func fmtTime(t time.Time) string {
	if t.IsZero() || t.Year() < 2000 {
		return "—"
	}
	return t.Local().Format("02.01.2006 15:04:05")
}

func (b *lb) ago(t time.Time) string {
	if t.IsZero() || t.Year() < 2000 {
		return "—"
	}
	d := time.Since(t)
	switch {
	case d >= 24*time.Hour:
		return b.tr("tui.ago.days", int(d.Hours())/24, int(d.Hours())%24)
	case d >= time.Hour:
		return b.tr("tui.ago.hours", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return b.tr("tui.ago.minutes", int(d.Minutes()))
	}
	return b.tr("tui.ago.seconds", int(d.Seconds()))
}

// mainContent возвращает заголовок и строки для панели подробностей в
// зависимости от активной панели слева.
func (a *App) mainContent(w int) (string, []line) {
	b := &lb{w: w, lang: a.lang}
	if a.data == nil {
		b.para(a.tr("tui.no_data", errText(a.err)), stErr, 0)
		return a.tr("tui.title.details"), b.lines
	}
	switch a.focus {
	case pScanner:
		a.scannerPanel(b)
		return a.panelTitle(pScanner), b.lines
	case pStatus:
		if a.data.partial {
			a.dashboard(b)
			return a.tr("tui.dashboard"), b.lines
		}
		a.overview(b)
		return a.tr("tui.title.overview"), b.lines
	case pNet:
		sk, ok := a.selSocket()
		if !ok {
			return a.tr("tui.title.socket"), nil
		}
		a.socketDetail(b, sk)
		return a.tr("tui.title.socket_addr", sk.LocalAddr, sk.LocalPort), b.lines
	case pPorts:
		e, ok := a.selPort()
		if !ok {
			b.para(a.tr("web.ports.empty"), stDim, 0)
			return a.tr("tui.panel.ports"), b.lines
		}
		a.portDetail(b, e)
		return a.tr("tui.title.port", exposureEndpoint(e)), b.lines
	case pAudit:
		a.auditHeader(b)
		c, ok := a.selCheck()
		if !ok {
			return a.tr("tui.panel.audit"), b.lines
		}
		a.auditDetail(b, c)
		return a.tr("tui.panel.audit") + " · " + auditShort(c.Status), b.lines
	case pUFW:
		a.ufwDetail(b)
		return a.tr("tui.panel.ufw"), b.lines

	case pF2B:
		// Сверху — выбранный бан, ниже — состояние и статистика fail2ban.
		title := a.tr("tui.panel.f2b")
		if bn, ok := a.selBan(); ok {
			a.banDetail(b, bn)
			title += " · " + bn.IP
		}
		a.f2bOverview(b)
		return title, b.lines
	case pSys:
		overview := view.OverviewSystem(a.data.System)
		b.para(a.tr("web.overview.system", overview.Attention, overview.Incomplete, len(overview.Details)), stBold, 0)
		b.para(a.tr("web.overview.toggle", a.yesNo(a.showSystemInfo)), stDim, 0)
		if g, ok := a.selSystemGroup(); ok {
			a.systemGroupDetail(b, g)
			return a.tr(g.Label(), len(g.Indices)), b.lines
		}
		f, ok := a.selSystem()
		if !ok {
			b.para(a.tr("web.overview.empty"), stDim, 0)
			return a.tr("tui.title.check"), b.lines
		}
		a.systemDetail(b, f)
		return a.tr("tui.title.check") + " · " + f.Path, b.lines
	case pLoad:
		a.netHeader(b)
		if p, ok := a.selNetPort(); ok {
			a.netPortDetail(b, p)
		}
		a.netOverview(b)
		return a.tr("tui.panel.netload"), b.lines
	case pMetrics:
		a.metricsHeader(b)
		m, ok := a.selMetric()
		if !ok {
			b.para(a.tr("web.metrics.empty"), stDim, 0)
			return a.tr("tui.panel.metrics"), b.lines
		}
		a.metricDetail(b, m)
		return a.tr("tui.panel.metrics") + " · " + m.Name, b.lines
	case pAuth:
		if a.data.Auth != nil {
			for _, w := range a.data.Auth.Warnings {
				b.para(a.txt(w), stDim, 0)
			}
		}
		if r := a.data.Auth; r != nil {
			b.para(a.tr("web.overview.logins", len(r.Events), fmtTime(r.Since), fmtTime(r.Time)), stBold, 0)
			b.para(a.tr("web.overview.login_groups"), stDim, 0)
			if r.Incomplete {
				b.para(a.tr("web.overview.incomplete"), stWarn, 0)
			}
		}
		i := a.lists[pAuth].cursor
		if i >= 0 && i < len(a.loginGroups) {
			g := a.loginGroups[i]
			b.para(a.tr("web.overview.group", len(g.Indices), fmtTime(g.First), fmtTime(g.Last)), stBold, 0)
			for _, j := range g.Indices {
				e := a.logins[j]
				b.para(fmtTime(e.Time)+" "+e.Kind+" "+e.Risk.String(), stBold, 0)
				b.kv(a.tr("tui.k.user"), e.User)
				b.kv("IP", e.IP)
				b.kv(a.tr("web.auth.method"), e.Method)
				b.kv(a.tr("web.auth.key"), e.Fingerprint+" "+e.KeyComment)
				b.kv("TTY", e.TTY)
				b.kv("PID", strconv.Itoa(e.PID))
				b.para(e.Source+" "+e.Detail, stNormal, 0)
				if e.End != nil {
					b.para(e.End.Sub(e.Time).String(), stNormal, 0)
				}
				for _, id := range e.Findings {
					b.para(id, stNormal, 0)
				}
			}
		}
		if a.data.Auth != nil {
			b.header(a.tr("web.auth.summary"))
			for _, rows := range [][]model.AuthCount{a.data.Auth.FailedIPs, a.data.Auth.FailedUsers, a.data.Auth.FailedHours} {
				for _, row := range rows[:min(len(rows), 10)] {
					b.kv(row.Name, strconv.Itoa(row.Count))
				}
			}
			b.header(a.tr("web.auth.key"))
			for _, key := range a.data.Auth.Keys[:min(len(a.data.Auth.Keys), 20)] {
				used := a.tr("web.auth.no")
				if key.Used {
					used = a.tr("web.auth.yes")
				}
				b.para(key.User+" "+key.Fingerprint+" "+key.Comment+" · "+used, stNormal, 0)
			}
		}
		return a.tr("web.tab.logins"), b.lines
	case pLearning:
		if r := a.data.Learning; r != nil {
			b.para(a.tr("web.allow.review"), stDim, 0)
			if r.Enabled {
				b.para(a.tr("web.learning.until", fmtTime(r.Until)), stNormal, 0)
			} else {
				b.para(a.tr("web.learning.disabled"), stDim, 0)
			}
			if r.BaselineCommand != "" {
				b.para(a.tr("web.learning.baseline"), stDim, 0)
				b.para(r.BaselineCommand, stNormal, 0)
			}
			for _, w := range r.Warnings {
				b.para(a.txt(w), stWarn, 0)
			}
			i := a.lists[pLearning].cursor - 1
			if i >= 0 && i < len(r.Candidates) {
				c := r.Candidates[i]
				b.para(c.Exe+" "+c.User+" "+c.Rule, stBold, 0)
				b.para(a.tr("web.learning.count", c.Count, fmtTime(c.First), fmtTime(c.Last)), stDim, 0)
				b.para(c.Proposal, stNormal, 0)
			}
		}
		return a.tr("web.tab.learning"), b.lines
	case pChanges:
		if a.data.Changes == nil {
			b.para(a.tr("warn.baseline_missing"), stDim, 0)
		} else {
			r := a.data.Changes
			for _, w := range r.Warnings {
				b.para(a.txt(w), stWarn, 0)
			}
			d := r.Installation
			if a.lists[pChanges].cursor == 1 {
				d = r.Week
			}
			if d != nil {
				b.para(a.tr("web.changes.period", fmtTime(d.From), fmtTime(d.To)), stDim, 0)
				for _, w := range d.Warnings {
					b.para(a.txt(w), stWarn, 0)
				}
				for _, c := range d.Changes {
					if c.ReviewFirst {
						b.para(a.tr("card.review_first"), stWarn, 0)
					}
					b.para(c.Section+" "+c.Kind+" "+c.Key, stBold, 0)
					b.para(c.Before+" → "+c.After, stNormal, 2)
				}
			}
		}
		return a.tr("web.tab.changes"), b.lines
	case pTimeline:
		i := a.lists[pTimeline].cursor
		if i >= 0 && i < len(a.timeGroups) {
			g := a.timeGroups[i]
			if len(g.Indices) > 1 {
				if g.Confirmed {
					b.para(a.tr("tui.dashboard.same")+" · "+a.timeline[g.Indices[0]].ProcessKey, stBold, 0)
				} else {
					b.para(a.tr("tui.dashboard.near"), stWarn, 0)
				}
			}
			for _, j := range g.Indices {
				e := a.timeline[j]
				b.para(fmtTime(e.Time)+" "+e.Kind+" "+e.Risk.String(), stBold, 0)
				b.para(e.Source, stDim, 0)
				b.para(a.txt(e.Detail), stNormal, 0)
				for _, cmd := range e.VerifyCommands {
					b.para(cmd, stNormal, 0)
				}
			}
		}
		return a.tr("web.tab.timeline"), b.lines
	case pHist:
		e, ok := a.selEvent()
		if !ok {
			return a.tr("tui.title.event"), nil
		}
		b.add(seg{fmtTime(e.Time) + "  ", stDim}, seg{eventName(a.lang, e.Type), riskStyle(e.Risk.String())}, seg{"  " + e.Risk.String(), riskStyle(e.Risk.String())})
		b.para(a.txt(e.Details), stNormal, 0)
		if e.Key == "" {
			return a.tr("tui.title.event"), b.lines
		}
	}
	p, ok := a.selectedProc()
	if !ok {
		b.para(a.tr("tui.select_process"), stDim, 0)
		return a.tr("tui.title.process"), b.lines
	}
	a.processDetail(b, p.Key)
	return fmt.Sprintf("PID %d · %s", p.PID, sanitize(p.Name)), b.lines
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ensureDetail загружает карточку процесса, если выбран другой процесс
// или пришло новое сканирование.
func (a *App) ensureDetail(key string) {
	seq := uint64(0)
	if a.data != nil {
		seq = a.data.Status.Seq
	}
	if key == a.detailKey && seq == a.detailSeq && (a.detail != nil || a.detailErr != nil) {
		return
	}
	a.detailKey, a.detailSeq = key, seq
	a.detail, a.detailErr = a.src.Detail(key)
}

func (a *App) processDetail(b *lb, key string) {
	a.ensureDetail(key)
	if a.detailErr != nil {
		b.para(a.tr("tui.detail_error", a.detailErr.Error()), stErr, 0)
		return
	}
	d := a.detail
	if d.Exited && d.Track != nil {
		t := d.Track
		b.add(seg{a.tr("tui.exited"), stWarn})
		b.kv(a.tr("tui.k.name"), t.Name)
		b.kv(a.tr("tui.k.user"), t.User)
		b.kv(a.tr("tui.k.path"), t.Exe)
		b.kv(a.tr("tui.k.command"), t.Cmdline)
		b.kv(a.tr("tui.k.first"), fmtTime(t.FirstSeen))
		b.kv(a.tr("tui.k.last"), fmtTime(t.LastSeen))
		b.kv(a.tr("tui.k.last_risk"), t.Risk.String())
		eventsBlock(b, d.Events)
		return
	}
	p := d.Process
	rs := p.Risk.String()
	b.add(seg{" " + rs + " ", Style{FG: 16, BG: riskStyle(rs).FG, Bold: true}}, seg{"  " + a.tr("tui.points", p.Score, sanitize(p.User), sanitize(p.Name)), stBold})

	active, info := []model.Finding{}, []model.Finding{}
	for _, f := range p.Findings {
		if f.Category == model.CatInfo {
			info = append(info, f)
		} else {
			active = append(active, f)
		}
	}
	b.header(a.tr("tui.h.assessment"))
	b.para(a.txt(p.Explanation), stNormal, 2)
	if len(active) > 0 {
		b.header(a.tr("tui.h.findings"))
		for _, f := range active {
			findingBlock(b, f)
			for _, cmd := range f.VerifyCommands {
				b.para(cmd, stNormal, 2)
			}
		}
	}
	if len(p.Recommendations) > 0 {
		b.header(a.tr("tui.h.recommendations"))
		for _, r := range p.Recommendations {
			b.para("• "+a.txt(r), stNormal, 2)
		}
	}
	b.header(a.tr("tui.h.cmdline"))
	cmd := p.Cmdline
	if cmd == "" {
		cmd = a.tr("tui.empty_paren")
	}
	b.para(cmd, Style{FG: 223, BG: -1}, 2)

	b.header(a.tr("tui.h.main"))
	b.kv("PID / PPID", fmt.Sprintf("%d / %d", p.PID, p.PPID))
	b.kv(a.tr("tui.k.user"), fmt.Sprintf("%s (UID %d, EUID %d, GID %d)", p.User, p.UID, p.EUID, p.GID))
	exe := p.Exe
	switch {
	case exe == "" && p.Kernel:
		exe = a.tr("tui.kernel_thread")
	case exe == "":
		exe = a.tr("tui.unavailable")
	case p.ExeDeleted:
		exe += " " + a.tr("tui.deleted")
	}
	b.kv(a.tr("tui.k.exe"), exe)
	if p.ExeInfo != nil {
		b.kv(a.tr("tui.k.file_mode"), a.tr("tui.file_mode", p.ExeInfo.Mode, p.ExeInfo.UID, fmtBytes(uint64(p.ExeInfo.Size))))
	}
	b.kv(a.tr("tui.k.cwd"), orDash(p.Cwd))
	b.kv(a.tr("tui.k.started"), fmtTime(p.StartTime)+" ("+b.ago(p.StartTime)+")")
	b.kv(a.tr("tui.k.first_seen"), fmtTime(p.FirstSeen))
	cpu := fmt.Sprintf("%.1f%%", p.CPUPercent)
	if p.CPUAverage {
		cpu += " " + a.tr("tui.cpu_average")
	}
	b.kv("CPU", cpu)
	b.kv(a.tr("tui.k.memory"), a.tr("tui.memory", fmtBytes(p.RSSBytes), fmt.Sprintf("%.1f", p.MemPercent), p.Threads, p.FDCount))
	if len(p.BPF) > 0 {
		b.header(a.tr("tui.h.bpf"))
		for _, f := range p.BPF {
			b.para(fmt.Sprintf("fd=%d %s type=%d id=%d tag=%s", f.FD, f.Kind, f.Type, f.ID, f.Tag), stNormal, 2)
		}
	}
	if x := p.Executable; x != nil {
		b.header(a.tr("tui.h.elf"))
		b.para(fmtTime(x.Time)+" "+x.Packing+fmt.Sprintf(" entropy=%.3f static=%t incomplete=%t", x.Entropy, x.Static, x.Incomplete), stNormal, 2)
	}
	if s := p.Security; s != nil {
		b.kv("TracerPid", strconv.Itoa(s.TracerPID))
		for _, v := range []struct {
			k string
			v []string
		}{{"CapEff", s.CapEff}, {"CapPrm", s.CapPrm}, {"CapBnd", s.CapBnd}, {"CapAmb", s.CapAmb}} {
			if v.v != nil {
				b.kv(v.k, orDash(strings.Join(v.v, ", ")))
			}
		}
		if s.NoNewPrivs != nil {
			b.kv("NoNewPrivs", strconv.Itoa(*s.NoNewPrivs))
		}
		if s.Seccomp != nil {
			b.kv("Seccomp", strconv.Itoa(*s.Seccomp))
		}
	}
	if p.ContainerName != "" {
		b.kv("Docker", p.ContainerName+" ("+p.ContainerImage+")")
	}
	if len(p.EnvFlags) > 0 {
		b.kv(a.tr("tui.k.env"), strings.Join(p.EnvFlags, ", ")+" "+a.tr("tui.env_values"))
	}
	if p.ContainerRuntime != "" {
		b.kv(a.tr("tui.k.container"), strings.TrimSpace(p.ContainerRuntime+" "+p.Container))
	}
	if len(p.ForeignNS) > 0 {
		b.kv(a.tr("tui.k.foreign_ns"), strings.Join(p.ForeignNS, ", "))
	}
	if len(p.Access) > 0 {
		b.kv(a.tr("tui.k.no_access"), strings.Join(p.Access, ", "))
	}

	b.header(a.tr("tui.h.chain"))
	var chain []string
	for i := len(d.Ancestors) - 1; i >= 0; i-- {
		chain = append(chain, fmt.Sprintf("%s(%d)", d.Ancestors[i].Name, d.Ancestors[i].PID))
	}
	chain = append(chain, fmt.Sprintf("%s(%d)", p.Name, p.PID))
	b.para(strings.Join(chain, " → "), stNormal, 2)
	if len(d.Children) > 0 {
		var kids []string
		for _, c := range d.Children {
			kids = append(kids, fmt.Sprintf("%s(%d)", c.Name, c.PID))
		}
		b.para(a.tr("tui.children", strings.Join(kids, ", ")), stDim, 2)
	}

	var inet []model.Socket
	unix := 0
	for _, sk := range p.Sockets {
		if sk.Proto == "unix" {
			unix++
		} else {
			inet = append(inet, sk)
		}
	}
	b.header(a.tr("tui.h.network", len(inet), unix))
	for _, sk := range inet {
		segs := []seg{{fmt.Sprintf("  %-5s ", sk.Proto), stNormal}, {sk.LocalAddr, stAddr}, {fmt.Sprintf(":%d", sk.LocalPort), stNormal}}
		if sk.RemotePort != 0 {
			segs = append(segs, seg{" → ", stNormal}, seg{sk.RemoteAddr, stAddr}, seg{fmt.Sprintf(":%d", sk.RemotePort), stNormal})
		}
		b.add(append(segs, seg{" ", stNormal}, seg{sk.State, stAccent})...)
	}
	if len(p.Files) > 0 {
		b.header(a.tr("tui.h.files", len(p.Files), p.FDCount))
		for i, f := range p.Files {
			if i >= 40 {
				b.add(seg{"  " + a.tr("tui.more_files", len(p.Files)-40), stDim})
				break
			}
			b.add(seg{fmt.Sprintf("  %4d %-7s ", f.FD, f.Kind), stDim}, seg{sanitize(f.Target), stNormal})
		}
	}
	if len(info) > 0 {
		b.header(a.tr("tui.h.info"))
		for _, f := range info {
			b.para("• "+a.txt(f.Title)+": "+i18n.Join("; ", f.Evidence...).In(a.lang), stDim, 2)
		}
	}
	eventsBlock(b, d.Events)
}

func findingBlock(b *lb, f model.Finding) {
	st := stBold
	mark := "●"
	if f.Strong {
		st = Style{FG: 208, BG: -1, Bold: true}
	}
	if f.Suppressed {
		st = stDim
		mark = "○"
	}
	tags := fmt.Sprintf("  [%s, +%d", detect.CategoryTitle(f.Category).In(b.lang), f.Weight)
	if f.Strong {
		tags += ", " + b.tr("tui.strong")
	}
	if f.Suppressed {
		tags += ", " + b.tr("tui.suppressed")
	}
	tags += "]"
	b.add(seg{"  " + mark + " ", st}, seg{sanitize(f.Title.In(b.lang)), st}, seg{tags, stDim})
	if f.AllowlistProposal != "" {
		b.header(b.tr("web.allow.legitimate"))
		b.para(b.tr("web.allow.review"), stDim, 2)
		b.para(f.AllowlistProposal, stNormal, 2)
	}
	b.header(b.tr("tui.h.facts"))
	for _, e := range f.Evidence {
		b.para("· "+e.In(b.lang), Style{FG: 250, BG: -1}, 6)
	}
	b.findingContext(f.FindingContext)
	b.verification(f.VerifyCommands)
	if !f.Recommendation.IsZero() {
		b.para("→ "+f.Recommendation.In(b.lang), stDim, 6)
	}
}

func eventsBlock(b *lb, evs []model.Event) {
	if len(evs) == 0 {
		return
	}
	b.header(b.tr("tui.h.history"))
	for i := len(evs) - 1; i >= 0; i-- {
		e := evs[i]
		b.add(seg{"  " + e.Time.Local().Format("02.01 15:04:05") + " ", stDim}, seg{fit(eventName(b.lang, e.Type), 11), riskStyle(e.Risk.String())}, seg{sanitize(e.Details.In(b.lang)), stNormal})
	}
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func (a *App) socketDetail(b *lb, sk model.Socket) {
	b.kv(a.tr("tui.k.proto"), sk.Proto)
	b.kvAddr(a.tr("tui.k.local"), sk.LocalAddr, sk.LocalPort)
	if sk.RemotePort != 0 {
		b.kvAddr(a.tr("tui.k.remote"), sk.RemoteAddr, sk.RemotePort)
	}
	b.kv(a.tr("tui.k.state"), sk.State)
	b.kv("inode", strconv.FormatUint(sk.Inode, 10))
	b.kv("Netns", orDash(sk.NetNS))
	if sk.ProcKey == "" {
		b.blank()
		b.para(a.tr("tui.no_owner"), stDim, 2)
		return
	}
	b.blank()
	a.processDetail(b, sk.ProcKey)
}

// auditShort — короткая метка статуса проверки (4 символа, как у риска).
func auditShort(s string) string {
	switch s {
	case model.AuditFail:
		return "FAIL"
	case model.AuditWarn:
		return "WARN"
	case model.AuditPass:
		return "OK  "
	case model.AuditInfo:
		return "INFO"
	case model.AuditNA:
		return "N/A "
	}
	return "??  "
}

func auditStyle(s string) Style {
	switch s {
	case model.AuditFail:
		return riskStyle("CRITICAL")
	case model.AuditWarn:
		return riskStyle("MEDIUM")
	case model.AuditPass:
		return stOK
	}
	return stDim
}

// statusName — подпись статуса проверки.
func (a *App) statusName(s string) string { return a.txt(view.AuditStatusText(s)) }

// groupName — подпись группы проверок.
func (a *App) groupName(g string) string { return a.txt(view.AuditGroupText(g)) }

// auditHeader — когда была проверка и сколько пройдено.
func (a *App) auditHeader(b *lb) {
	b.para(a.tr("web.overview.toggle", a.yesNo(a.showAuditDetails)), stDim, 0)
	av := a.data.Audit
	switch {
	case av == nil || !av.Enabled:
		b.para(a.tr("web.audit.disabled"), stWarn, 0)
	case !av.Ready || av.Running:
		b.para(a.tr("web.audit.running"), stDim, 0)
	default:
		b.para(a.tr("tui.audit.when", fmtTime(av.Time), av.DurationMs), stDim, 0)
		st := stOK
		if av.Summary.Fail > 0 {
			st = riskStyle("CRITICAL")
		} else if av.Summary.Warn > 0 || av.Summary.Unknown > 0 || av.Summary.Pass == 0 {
			st = stWarn
		}
		b.para(a.tr("web.audit.score", av.Passed, av.Total, av.Summary.Fail, av.Summary.Warn, av.Summary.Info, av.Summary.NA, av.Summary.Unknown), st, 0)
	}
	if av != nil && av.Enabled && av.Ready && av.InventorySource != nil {
		src := av.InventorySource
		switch {
		case !src.Ready:
			b.para(a.tr("web.audit.inventory_pending"), stWarn, 0)
		case src.Incomplete:
			b.para(a.tr("web.audit.inventory_incomplete", fmtTime(src.Time)), stWarn, 0)
		default:
			b.para(a.tr("web.audit.inventory_complete", fmtTime(src.Time)), stDim, 0)
		}
	}
	b.blank()
}

// auditDetail — подробности проверки: факты, рекомендация, команда.
func (a *App) auditDetail(b *lb, c model.AuditCheck) {
	b.add(seg{" " + auditShort(c.Status) + " ", Style{FG: 16, BG: auditStyle(c.Status).FG, Bold: true}}, seg{"  " + sanitize(a.txt(c.Title)), stBold})
	b.kv(a.tr("web.col.status"), a.statusName(c.Status))
	b.kv(a.tr("web.col.severity"), c.Severity.String())
	b.kv(a.tr("web.col.group"), a.groupName(c.Group))
	b.kv(a.tr("tui.k.rule"), c.ID)
	if len(c.References) > 0 {
		b.kv("ATT&CK", strings.Join(c.References, ", "))
	}
	if len(c.Evidence) > 0 {
		b.header(a.tr("tui.h.facts"))
		for _, m := range c.Evidence {
			b.para("· "+a.txt(m), stNormal, 2)
		}
	}
	b.findingContext(c.FindingContext)
	b.verification(c.VerifyCommands)
	if !c.Recommendation.IsZero() {
		b.header(a.tr("tui.h.recommendation"))
		b.para(a.txt(c.Recommendation), stNormal, 2)
	}
	if c.FixCommand != "" {
		b.header(a.tr("tui.h.fix"))
		b.para(c.FixCommand, Style{FG: 223, BG: -1}, 2)
	}
}

// scopeName — подпись области видимости порта.
func (a *App) scopeName(s string) string {
	switch s {
	case model.ScopePublic:
		return a.tr("tui.scope.public")
	case model.ScopePrivate:
		return a.tr("tui.scope.private")
	case model.ScopeLoopback:
		return a.tr("tui.scope.loopback")
	case model.ScopeNetNS:
		return a.tr("tui.scope.netns")
	}
	return s
}

// matchName — как узнан сервис (те же тексты, что в фактах).
func (a *App) matchName(m string) string {
	switch m {
	case "port+process":
		return a.tr("ev.exp_match_port_process")
	case "port+image":
		return a.tr("ev.exp_match_port_image")
	case "process":
		return a.tr("ev.exp_match_process")
	case "image":
		return a.tr("ev.exp_match_image")
	}
	return a.tr("ev.exp_match_port")
}

// fwName — подпись состояния межсетевого экрана для порта.
func (a *App) fwName(s string) string {
	switch s {
	case model.FwOpen:
		return a.tr("tui.fw.open")
	case model.FwFiltered:
		return a.tr("tui.fw.filtered")
	case model.FwBypassed:
		return a.tr("tui.fw.bypassed")
	}
	return "—"
}

// ufwName — подпись состояния ufw на сервере.
func (a *App) ufwName(fw model.FirewallInfo) string {
	switch fw.UFW {
	case "active":
		return a.tr("tui.ufw.active") + " · " + a.tr("tui.ufw.policy", fw.DefaultInput, fw.Rules)
	case "inactive":
		return a.tr("tui.ufw.inactive")
	}
	return a.tr("tui.ufw.absent")
}

func exposureEndpoint(e model.Exposure) string {
	if strings.Contains(e.Addr, ":") {
		return fmt.Sprintf("[%s]:%d", e.Addr, e.Port)
	}
	return fmt.Sprintf("%s:%d", e.Addr, e.Port)
}

// portDetail — подробности открытого порта; ниже — карточка процесса,
// который его держит.
func (a *App) portDetail(b *lb, e model.Exposure) {
	rs := e.Risk.String()
	title := exposureEndpoint(e)
	if e.Service != nil {
		title = e.Service.Name + " · " + title
	}
	b.add(seg{" " + rs + " ", Style{FG: 16, BG: riskStyle(rs).FG, Bold: true}}, seg{"  " + sanitize(title), stBold})
	if e.Suppressed {
		b.add(seg{"  " + a.tr("tui.suppressed"), stDim})
	}
	b.kv(a.tr("tui.k.proto"), e.Proto)
	b.kvAddr(a.tr("tui.k.address"), e.Addr, e.Port)
	reach := a.scopeName(e.Scope)
	if e.AllInterfaces {
		reach += " · " + a.tr("tui.all_ifaces")
	}
	b.kv(a.tr("tui.k.reach"), reach)
	if e.Firewall != "" {
		b.kv(a.tr("tui.k.firewall"), a.fwName(e.Firewall))
	}
	if e.Service != nil {
		b.kv(a.tr("tui.k.service"), e.Service.Name+" ("+a.matchName(e.Service.Match)+")")
	}
	if e.Container != "" {
		b.kv(a.tr("tui.k.container"), e.Container)
	}
	if d := e.Docker; d != nil {
		b.kv("Docker", fmt.Sprintf("%s → %d (%s)", exposureEndpoint(model.Exposure{Addr: d.HostIP, Port: d.HostPort}), d.ContainerPort, orDash(d.Image)))
	}
	if len(e.Evidence) > 0 {
		b.header(a.tr("tui.h.facts"))
		for _, m := range e.Evidence {
			b.para("· "+a.txt(m), stNormal, 2)
		}
	}
	if !e.Recommendation.IsZero() {
		b.header(a.tr("tui.h.recommendation"))
		b.para(a.txt(e.Recommendation), stNormal, 2)
	}
	if e.ProcKey == "" {
		return
	}
	b.blank()
	a.processDetail(b, e.ProcKey)
}

// sparkBlocks — восемь уровней мини-графика.
var sparkBlocks = []rune("▁▂▃▄▅▆▇█")

// spark — мини-график из блочных символов: не больше w последних
// значений, ноль — пробел (чтобы пустые часы не выглядели как попытки).
func spark(vals []int, w int) string {
	if w <= 0 {
		return ""
	}
	if len(vals) > w {
		out := make([]int, w)
		for i, v := range vals {
			j := i * w / len(vals)
			out[j] = max(out[j], v)
		}
		vals = out
	}
	mx := 0
	for _, v := range vals {
		mx = max(mx, v)
	}
	out := make([]rune, len(vals))
	for i, v := range vals {
		switch {
		case v < 0:
			out[i] = '·'
		case v == 0:
			out[i] = ' '
		default:
			out[i] = sparkBlocks[min(len(sparkBlocks)-1, (v*len(sparkBlocks)-1)/max(mx, 1))]
		}
	}
	return string(out)
}

// banDetail — подробности текущего бана и команда разбана.
func (a *App) banDetail(b *lb, bn model.Fail2banBan) {
	b.add(seg{" BAN ", Style{FG: 16, BG: riskStyle("HIGH").FG, Bold: true}}, seg{"  " + sanitize(bn.IP), stAddr}, seg{" · " + sanitize(bn.Jail), stBold})
	b.kv(a.tr("web.f2b.col.since"), fmtTime(bn.Since))
	until := a.tr("web.f2b.forever")
	if !bn.Permanent {
		until = fmtTime(bn.Until)
	}
	b.kv(a.tr("web.f2b.col.until"), until)
	b.kv(a.tr("web.f2b.col.count"), strconv.Itoa(bn.Count))
	if bn.Restored {
		b.para(a.tr("web.f2b.restored_title"), stDim, 2)
	}
	if bn.UnbanCommand != "" {
		b.header(a.tr("web.f2b.col.unban"))
		b.para(bn.UnbanCommand, Style{FG: 223, BG: -1}, 2)
		b.para(a.tr("tui.f2b.copy_hint"), stDim, 2)
	}
	b.blank()
}

// f2bOverview — состояние fail2ban, мини-графики, jail и самые активные
// адреса.
func (a *App) f2bOverview(b *lb) {
	f := a.data.Fail2ban
	if f == nil {
		return
	}
	state, sst := a.tr("web.f2b.running"), stOK
	if !f.Running {
		state, sst = a.tr("web.f2b.stopped"), riskStyle("CRITICAL")
	}
	line := []seg{{"fail2ban ", stBold}, {state, sst}}
	if f.Version != "" {
		line = append(line, seg{" · " + sanitize(f.Version), stDim})
	}
	b.add(line...)
	if f.LogAvailable {
		b.para(a.tr("web.f2b.log", strings.Join(f.LogFiles, ", "), f.Days), stDim, 0)
	} else {
		b.para(a.tr("web.f2b.no_log", orDash(f.LogTarget)), stWarn, 0)
	}
	for _, w := range f.Warnings {
		b.para("⚠ "+a.txt(w), stWarn, 0)
	}
	if !f.Running {
		b.para(a.tr("web.f2b.no_bans_stopped"), stWarn, 0)
	} else if len(f.Bans) == 0 {
		b.para(a.tr("web.f2b.no_bans"), stDim, 0)
	}

	// Мини-графики: у попыток и банов своя шкала (как и в веб-панели).
	sw := max(10, b.w-4)
	hourly := f.Hourly
	if len(hourly) > 48 {
		hourly = hourly[len(hourly)-48:]
	}
	if len(hourly) > 0 {
		found, bans := make([]int, len(hourly)), make([]int, len(hourly))
		for i, h := range hourly {
			found[i], bans[i] = h.Found, h.Bans
		}
		b.header(a.tr("tui.f2b.hourly"))
		b.add(seg{"  " + spark(found, sw), stAccent})
		b.header(a.tr("tui.f2b.bans_hourly"))
		b.add(seg{"  " + spark(bans, sw), stWarn})
		first := hourly[max(0, len(hourly)-sw)].Time
		b.add(seg{"  " + first.Local().Format("02.01 15:04") + " … " + hourly[len(hourly)-1].Time.Local().Format("02.01 15:04"), stDim})
	}
	if len(f.Daily) > 0 {
		vals := make([]int, len(f.Daily))
		for i, d := range f.Daily {
			vals[i] = d.Found
		}
		b.header(a.tr("tui.f2b.daily", f.Days))
		b.add(seg{"  " + spark(vals, sw), stAccent})
	}
	b.header(a.tr("tui.h.f2b_totals"))
	b.kv(a.tr("web.f2b.k.found24"), strconv.Itoa(f.Found24h))
	b.kv(a.tr("web.f2b.k.bans24"), strconv.Itoa(f.Bans24h))
	b.kv(a.tr("web.f2b.k.found", f.Days), strconv.Itoa(f.Found))
	b.kv(a.tr("web.f2b.k.bans", f.Days), strconv.Itoa(f.BanCount))
	if f.Peak.Found > 0 {
		b.kv(a.tr("web.f2b.k.peak"), a.tr("web.f2b.peak", f.Peak.Found, fmtTime(f.Peak.Time)))
	}
	b.kv(a.tr("web.f2b.k.banned"), strconv.Itoa(len(f.Bans)))

	b.header(a.tr("web.f2b.jails"))
	if len(f.Jails) == 0 {
		b.para(a.tr("web.f2b.no_jails"), stWarn, 2)
	}
	for _, j := range f.Jails {
		name := sanitize(j.Name)
		if j.Source == "" {
			name += " (" + a.tr("web.f2b.not_enabled") + ")"
		}
		params := ""
		if j.Source != "" {
			params = a.tr("tui.f2b.jail_params", j.MaxRetry, fmtDur(a, j.FindTime), fmtDur(a, j.BanTime))
		}
		b.add(seg{"  " + fit(name, 22) + " ", stBold}, seg{params, stDim})
		b.add(seg{"    " + a.tr("tui.f2b.jail_counts", j.Found, j.Bans, j.Banned), stNormal})
	}
	if len(f.Top) > 0 {
		b.header(a.tr("web.f2b.top"))
		for i, s := range f.Top {
			if i >= 10 {
				break
			}
			mark := ""
			if s.Ignored {
				mark = " ignoreip"
			}
			b.add(seg{"  " + fit(sanitize(s.Addr), 22) + " ", stAddr}, seg{a.tr("tui.f2b.src_counts", s.Found, s.Bans), stNormal}, seg{mark, stWarn})
		}
	}
	if len(f.TopNets) > 0 {
		b.header(a.tr("web.f2b.nets"))
		for _, s := range f.TopNets {
			b.add(seg{"  " + fit(sanitize(s.Addr), 22) + " ", stAddr}, seg{a.tr("tui.f2b.net_counts", s.IPs, s.Found, s.Bans), stNormal})
		}
	}
}

// fmtDur — время fail2ban (секунды) коротко: 10m, 1h, 1w; < 0 — навсегда.
func fmtDur(a *App, sec int64) string {
	if sec < 0 {
		return a.tr("web.f2b.forever")
	}
	for _, u := range []struct {
		n int64
		s string
	}{{604800, "w"}, {86400, "d"}, {3600, "h"}, {60, "m"}} {
		if sec >= u.n && sec%u.n == 0 {
			return strconv.FormatInt(sec/u.n, 10) + u.s
		}
	}
	return strconv.FormatInt(sec, 10) + "s"
}

func (a *App) systemDetail(b *lb, f model.SystemFinding) {
	rs := f.Risk.String()
	b.add(seg{" " + rs + " ", Style{FG: 16, BG: riskStyle(rs).FG, Bold: true}}, seg{"  " + sanitize(a.txt(f.Title)), stBold})
	if f.ReviewFirst && !f.Suppressed {
		b.para(a.tr("card.review_first"), stWarn, 0)
	}
	b.kv(a.tr("tui.k.file"), f.Path)
	b.kv(a.tr("tui.k.modified"), fmtTime(f.ModTime))
	b.kv(a.tr("tui.k.rule"), f.ID)
	b.header(a.tr("tui.h.facts"))
	for _, e := range f.Evidence {
		b.para("· "+a.txt(e), stNormal, 2)
	}
	b.findingContext(f.FindingContext)
	b.verification(f.VerifyCommands)
	if !f.Recommendation.IsZero() {
		b.header(a.tr("tui.h.recommendation"))
		b.para(a.txt(f.Recommendation), stNormal, 2)
	}
}

// overview — содержимое подробностей для панели «Сводка».
func (a *App) overview(b *lb) {
	st := a.data.Status
	h := st.Host
	b.add(seg{"ServerSecurityGo " + st.Version, stBold})
	b.para(a.tr("tui.observe_only"), stDim, 0)
	b.header(a.tr("tui.h.server"))
	b.kv(a.tr("tui.k.host"), h.Hostname)
	b.kv(a.tr("tui.k.os"), h.OS+" / "+h.Kernel)
	b.kv(a.tr("tui.k.boot"), fmtTime(h.BootTime)+" ("+a.tr("tui.ago", b.ago(h.BootTime))+")")
	b.kv(a.tr("tui.k.memory"), fmtBytes(h.MemTotal))
	b.kv(a.tr("tui.k.root"), a.yesNo(h.IsRoot))
	b.kv(a.tr("tui.k.in_container"), a.yesNo(h.InContainer))
	b.header(a.tr("tui.h.source"))
	b.kv(a.tr("tui.k.source"), a.txt(a.src.Describe()))
	b.kv(a.tr("tui.k.last_scan"), fmtTime(st.Time)+" "+a.tr("tui.ms", st.DurationMs))
	if st.Journal.Enabled {
		b.kv(a.tr("journal.last"), fmtTime(st.Journal.LastWrite))
	}
	b.kv(a.tr("tui.k.refresh"), a.tr("tui.every", a.refresh.String())+a.pausedText())
	b.kv(a.tr("tui.k.lang"), a.tr("tui.lang_name"))
	b.header(a.tr("tui.h.risks"))
	for _, rk := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		b.add(seg{"  " + fit(rk, 10), riskStyle(rk)}, seg{strconv.Itoa(st.Stats.ByRisk[rk]), stNormal})
	}
	b.header(a.tr("tui.panel.audit"))
	if av := st.Audit; !av.Enabled {
		b.para(a.tr("web.audit.disabled"), stDim, 2)
	} else if !av.Ready || av.Running {
		b.para(a.tr("web.audit.running"), stWarn, 2)
	} else {
		st := stOK
		if av.Fail > 0 {
			st = riskStyle("CRITICAL")
		} else if av.Warn > 0 || av.Unknown > 0 || av.Pass == 0 {
			st = stWarn
		}
		b.para(a.tr("web.audit.score", av.Pass, av.Pass+av.Fail+av.Warn, av.Fail, av.Warn, av.Info, av.NA, av.Unknown), st, 2)
	}
	if x := st.Ports; x != nil {
		b.header(a.tr("tui.h.exposure"))
		pst := stNormal
		if st.Stats.DangerousPorts > 0 {
			pst = stWarn
		}
		b.para(a.tr("tui.ports.summary", st.Stats.PublicPorts, st.Stats.DangerousPorts), pst, 2)
		b.kv(a.tr("tui.k.ufw"), a.ufwName(x.Firewall))
		var addrs []string
		for _, ad := range x.Addrs {
			if ad.Scope != model.ScopeLoopback {
				addrs = append(addrs, ad.Addr+" ("+a.scopeName(ad.Scope)+")")
			}
		}
		if len(addrs) > 0 {
			b.kv(a.tr("tui.k.addrs"), strings.Join(addrs, ", "))
		}
	}
	if br := st.Metrics; br != nil && br.Ready {
		value := func(k string, v float64) string {
			if br.Stale || slices.Contains(br.Missing, k) {
				return "—"
			}
			return fmtMetric(v)
		}
		// Две строки вместо графиков: подробности — на панели «Метрики».
		b.header(a.tr("tui.h.resources"))
		cpu, cst := a.tr("tui.resources.cpu", value(metrics.KeyCPU, br.CPU), value(metrics.KeyLoad1, br.Load1), br.NumCPU), stNormal
		if br.VM {
			cpu += " · " + a.tr("tui.resources.steal", value(metrics.KeySteal, br.Steal))
			if br.StealOver {
				cst = stWarn
			}
		}
		b.add(seg{"  " + cpu, cst})
		mem, mst := a.tr("tui.resources.mem", value(metrics.KeyMem, br.Mem), value(metrics.KeySwap, br.Swap)), stNormal
		if br.DiskPoint != "" {
			mem += " · " + a.tr("tui.resources.disk", br.DiskPoint, value(metrics.KeyDiskFull, br.DiskPct))
			if br.DiskOver {
				mst = stWarn
			}
		}
		b.add(seg{"  " + mem, mst})
		// Сеть одной строкой: подробности — на панели «Сетевая нагрузка».
		if r := st.Net; r != nil {
			line, nst := a.tr("tui.net.summary", r.Conns, r.HalfOpen), stNormal
			if n := r.Alerts; n > 0 {
				line += " · " + a.tr("tui.net.alerts", n)
				nst = stWarn
				if r.Suspected {
					nst = riskStyle("HIGH")
				}
			}
			b.add(seg{"  " + line, nst})
		}
	}
	if f := st.Fail2ban; f != nil && f.Installed {
		b.header("fail2ban")
		if f.Running {
			b.para(a.tr("tui.f2b.summary", f.Banned, f.Found24h, f.Bans24h), stNormal, 2)
		} else {
			b.para(a.tr("web.f2b.stopped"), riskStyle("CRITICAL"), 2)
		}
	}
	if len(st.Warnings) > 0 {
		b.header(a.tr("tui.h.limits"))
		for _, w := range st.Warnings {
			b.para("⚠ "+a.txt(w), stWarn, 2)
		}
	}
	if len(st.Sources) > 0 {
		b.header(a.tr("tui.source.checked"))
		for _, x := range st.Sources {
			b.kv(a.txt(x.Name), fmtTime(x.Time))
		}
	}
	b.header(a.tr("tui.h.quickstart"))
	b.para(a.tr("tui.quickstart"), stNormal, 2)
}

func (m metricRow) aggregate(value float64) string {
	if m.Count == 0 {
		return "—"
	}
	return fmtMetric(value)
}

func (a *App) metricNow(m metricRow) string {
	mv := a.data.Metrics
	if mv == nil || mv.Now == nil || mv.Stale || slices.Contains(mv.Now.Missing, m.Key) {
		return "—"
	}
	if _, ok := mv.Current[m.Key]; !ok {
		return "—"
	}
	return fmtMetric(m.Now)
}

func (a *App) metricsHeader(b *lb) {
	mv := a.data.Metrics
	if mv == nil {
		b.para(a.tr("tui.metrics.off"), stDim, 0)
		return
	}
	when := "—"
	if mv.Now != nil {
		when = fmtTime(mv.Now.Time)
		if mv.Stale {
			b.para(a.tr("web.data_stale"), stWarn, 0)
		}
		if len(mv.Now.Missing) > 0 {
			b.para(a.tr("warn.metric_missing", strings.Join(mv.Now.Missing, ", ")), stWarn, 0)
		}
	}
	b.add(seg{a.tr("tui.metrics.when", when, a.rangeName(mv.Range)), stDim})
	switch {
	case mv.Container:
		b.para(a.tr("web.metrics.container"), stWarn, 0)
	case mv.VM:
		b.para(a.tr("web.metrics.vm"), stDim, 0)
	default:
		b.para(a.tr("web.metrics.bare"), stDim, 0)
	}
	if !mv.PSI {
		b.para(a.tr("web.metrics.no_psi"), stDim, 0)
	}
}

func metricSpark(pts []metrics.Point, w int) string {
	if len(pts) == 0 || w <= 0 {
		return ""
	}
	vals := make([]int, w)
	for i := range vals {
		vals[i] = -1
	}
	span := pts[len(pts)-1].T.Sub(pts[0].T)
	for _, p := range pts {
		j := 0
		if span > 0 {
			j = int(float64(p.T.Sub(pts[0].T)) / float64(span) * float64(w-1))
		}
		if j >= 0 && j < w {
			vals[j] = max(vals[j], int(p.Max*100))
		}
	}
	return spark(vals, w)
}

// metricDetail — график выбранного ряда и текущие значения по ядрам,
// разделам, устройствам и интерфейсам.
func (a *App) metricDetail(b *lb, m metricRow) {
	b.header(a.tr("tui.h.chart"))
	b.add(seg{"  " + metricSpark(m.Points, max(b.w-4, 1)), stOK})
	b.kv(a.tr("web.metrics.now"), a.metricNow(m))
	b.kv(a.tr("web.metrics.avg"), m.aggregate(m.Avg))
	b.kv(a.tr("web.metrics.max"), m.aggregate(m.Max))
	mv := a.data.Metrics
	if mv == nil || mv.Now == nil {
		return
	}
	now := mv.Now
	if len(now.Cores) > 1 {
		b.header(a.tr("tui.h.cores"))
		for i, c := range now.Cores {
			b.add(seg{"  " + fit("cpu"+strconv.Itoa(i), 8), stDim}, seg{fitLeft(fmtMetric(c.Busy), 6) + " %  ", cpuStyle(c.Busy)},
				seg{a.tr("tui.m.steal") + " " + fmtMetric(c.Steal), stDim})
		}
	}
	if len(now.Parts) > 0 {
		b.header(a.tr("tui.h.parts"))
		for _, p := range now.Parts {
			st := stNormal
			if mv.DiskFullThreshold > 0 && p.Percent > mv.DiskFullThreshold {
				st = stWarn
			}
			b.add(seg{"  " + fit(p.Point, 24), stNormal}, seg{fitLeft(fmtMetric(p.Percent), 6) + " %  ", st},
				seg{fmtBytes(p.Free) + " " + a.tr("web.col.free"), stDim})
			inode := stNormal
			if mv.DiskFullThreshold > 0 && p.InodePct > mv.DiskFullThreshold {
				inode = stWarn
			}
			b.add(seg{"  " + a.tr("web.col.inodes") + " " + fmtMetric(p.InodePct) + " %", inode})
		}
	}
	if len(now.Disks) > 0 {
		b.header(a.tr("tui.h.disks"))
		for _, d := range now.Disks {
			b.add(seg{"  " + fit(d.Name, 12), stNormal},
				seg{a.tr("web.col.read") + " " + fmtMetric(d.ReadMBs) + "  ", stDim},
				seg{a.tr("web.col.write") + " " + fmtMetric(d.WriteMBs) + "  ", stDim},
				seg{a.tr("web.col.busy") + " " + fmtMetric(d.BusyPct) + " %", stDim})
		}
	}
	if len(now.Nets) > 0 {
		b.header(a.tr("tui.h.nets"))
		for _, n := range now.Nets {
			b.add(seg{"  " + fit(n.Name, 12), stNormal},
				seg{"↓ " + fmtMetric(n.RxMBs) + "  ", stDim}, seg{"↑ " + fmtMetric(n.TxMBs) + "  ", stDim},
				seg{a.tr("web.col.pps") + " " + fmtMetric(n.RxPPS) + " / " + fmtMetric(n.TxPPS), stDim})
		}
	}
}

// netHeader — строка состояния панели «Сетевая нагрузка».
func (a *App) netHeader(b *lb) {
	nv := a.data.Net
	if nv == nil || nv.NetLoadReport == nil || !nv.Ready {
		b.para(a.tr("tui.netload.off"), stDim, 0)
		return
	}
	r := nv.NetLoadReport
	half, conns := 0, 0
	for _, p := range r.Listen {
		half += p.HalfOpen
		conns += p.Established
	}
	b.add(seg{a.tr("tui.netload.when", fmtTime(r.Time), strconv.Itoa(conns), strconv.Itoa(half)), stDim})
	if len(r.Active) > 0 {
		st := stWarn
		if slices.Contains(r.Active, netload.IDSuspected) {
			st = riskStyle("HIGH")
		}
		b.para(a.tr("web.netload.alerts", strings.Join(r.Active, ", ")), st, 0)
	} else if r.Incomplete {
		b.para(a.tr("web.overview.incomplete"), stWarn, 0)
	} else {
		b.para(a.tr("web.netload.ok"), stOK, 0)
	}
	if r.Truncated {
		b.para(a.tr("web.netload.truncated", r.Dropped), stWarn, 0)
	}
	if !r.Baseline {
		b.para(a.tr("web.netload.no_baseline"), stDim, 0)
	}
	if len(r.TrustedNets) > 0 {
		b.para(a.tr("web.netload.trusted", strings.Join(r.TrustedNets, ", ")), stDim, 0)
	}
}

// netPortDetail — подробности выбранного порта.
func (a *App) netPortDetail(b *lb, p model.PortLoad) {
	b.header(a.tr("web.netload.ports"))
	b.kv(a.tr("tui.k.proto"), p.Proto)
	b.kv(a.tr("web.col.port"), strconv.Itoa(p.Port))
	b.kv(a.tr("web.col.halfopen"), strconv.Itoa(p.HalfOpen))
	b.kv(a.tr("web.col.estab"), strconv.Itoa(p.Established))
	b.kv(a.tr("web.col.queue"), strconv.Itoa(p.AcceptQueue)+" / "+strconv.Itoa(p.Backlog))
	b.kv(a.tr("web.col.sources"), strconv.Itoa(p.Sources))
	if p.PID != 0 {
		b.kv(a.tr("tui.title.process"), fmt.Sprintf("%s (PID %d)", sanitize(p.ProcName), p.PID))
	}
}

// netOverview — источники соединений и счётчики ядра.
func (a *App) netOverview(b *lb) {
	nv := a.data.Net
	if nv == nil || nv.NetLoadReport == nil {
		return
	}
	r := nv.NetLoadReport
	if len(r.TopSources) > 0 {
		b.header(a.tr("tui.h.net_sources"))
		for _, s := range r.TopSources {
			mark := ""
			switch {
			case s.Trusted:
				mark = " · " + a.tr("web.netload.trusted_short")
			case s.Private:
				mark = " · " + a.tr("tui.scope.private")
			}
			st := stNormal
			if s.HalfOpen > 0 {
				st = stWarn
			}
			b.add(seg{"  " + fit(sanitize(s.Addr), 40), stAddr},
				seg{fitLeft(strconv.Itoa(s.Conns), 7) + " ", st},
				seg{a.tr("web.col.halfopen") + " " + strconv.Itoa(s.HalfOpen) + mark, stDim})
		}
	}
	b.header(a.tr("tui.h.net_counters"))
	c := r.Counters
	for _, row := range []struct {
		key string
		val float64
	}{
		{"tui.m.net_syn_rate", c.CookiesSent},
		{"tui.m.net_listen_drops", c.ListenOverflows + c.ListenDrops},
		{"tui.m.net_rx_drops", c.RxDrops + c.SoftnetDropped},
		{"tui.m.net_udp_errors", c.UDPRcvbufErrors + c.UDPInErrors},
		{"tui.m.net_retrans", c.RetransSegs},
		{"tui.m.net_estab", float64(c.CurrEstab)},
		{"tui.m.net_orphan", float64(c.TCPOrphan)},
	} {
		v := fmtMetric(row.val)
		if slices.Contains(c.Missing, strings.TrimPrefix(row.key, "tui.m.")) || a.data.Status.Metrics != nil && a.data.Status.Metrics.Stale {
			v = "—"
		}
		b.kv(a.tr(row.key), v)
	}
	if ct := r.Conntrack; ct != nil {
		st := stNormal
		if ct.Percent >= 80 {
			st = stWarn
		}
		b.add(seg{"  " + fit(a.tr("tui.m.net_conntrack"), 34), stNormal},
			seg{fmtMetric(ct.Percent) + fmt.Sprintf("  (%d / %d)", ct.Count, ct.Max), st})
	}
}

func (a *App) yesNo(v bool) string {
	if v {
		return a.tr("tui.yes")
	}
	return a.tr("tui.no")
}

func (a *App) pausedText() string {
	if a.paused {
		return " " + a.tr("tui.paused_paren")
	}
	return ""
}

// ---------------------------------------------------------------------
// Нижняя строка и справка
// ---------------------------------------------------------------------

func (a *App) drawBottom() {
	s := a.scr
	y := a.h - 1
	if a.editing {
		l := a.lists[a.focus]
		cx := s.Text(0, y, a.w, a.tr("tui.filter_prompt", a.panelTitle(a.focus)), stKey)
		cx += s.Text(cx, y, a.w-cx, l.filter, stBold)
		s.Text(cx, y, a.w-cx, "█   "+a.tr("tui.filter_hint"), stDim)
		return
	}
	var hints [][2]string
	switch {
	case a.inMain:
		hints = [][2]string{{"↑↓", a.tr("tui.hint.scroll")}, {"PgUp/PgDn", a.tr("tui.hint.page")}, {"←/Esc", a.tr("tui.hint.to_list")}, {"y/c", a.tr("tui.hint.copy")}, {"v", a.tr("tui.hint.plain")}, {"+", a.tr("tui.hint.fullscreen")}}
	case a.focus == pProcs:
		hints = [][2]string{{"↑↓", a.tr("tui.hint.select")}, {"Enter", a.tr("tui.hint.details")}, {"/", a.tr("tui.hint.filter")}, {"s", a.tr("tui.hint.sort")}, {"t", a.tr("tui.tree")}, {"K", a.tr("tui.hint.kernel")}, {"y/c", a.tr("tui.hint.copy")}}
	default:
		hints = [][2]string{{"↑↓", a.tr("tui.hint.select")}, {fmt.Sprintf("1-%d/Tab", min(len(a.visible()), 9)), a.tr("tui.hint.panels")}, {"Enter", a.tr("tui.hint.details")}, {"/", a.tr("tui.hint.filter")}, {"r", a.tr("tui.hint.scan")}, {"y/c", a.tr("tui.hint.copy")}, {"v", a.tr("tui.hint.plain")}}
	}
	hints = append(hints, [2]string{"m", a.tr("tui.hint.mouse")}, [2]string{"L", a.tr("tui.hint.lang")}, [2]string{"?", a.tr("tui.hint.help")}, [2]string{"q", a.tr("tui.hint.quit")})
	cx := 0
	for _, h := range hints {
		need := strWidth(h[0]) + strWidth(h[1]) + 3
		if cx+need > a.w-24 {
			break
		}
		cx += s.Text(cx, y, a.w-cx, h[0], stKey)
		cx += s.Text(cx, y, a.w-cx, " "+h[1]+"  ", stDim)
	}
	// Справа — состояние обновления или сообщение.
	right, rst := "", stDim
	switch {
	case a.msg != "" && time.Since(a.msgTime) < 4*time.Second:
		right, rst = a.msg, stOK
		if a.msgErr {
			rst = stErr
		}
	case a.err != nil:
		right, rst = a.tr("tui.error_lower", a.err.Error()), stErr
	case a.data != nil && a.data.Status.Stale:
		right, rst = a.tr("tui.data_stale"), stErr
	case a.paused:
		right, rst = "⏸ "+a.tr("tui.paused_key"), stWarn
	case a.mouseOff:
		right, rst = a.tr("tui.mouse_off_status"), stWarn
	default:
		right = "⟳ " + a.refresh.String()
	}
	rw := min(strWidth(right), a.w-cx)
	if rw > 0 {
		s.Text(a.w-rw, y, rw, right, rst)
	}
}

// helpLines — справка по клавишам: клавиша и ключ каталога описания.
// Пустая клавиша — заголовок раздела.
var helpLines = [][2]string{
	{"", "tui.help.nav"},
	{"1 … N", "tui.help.panels"},
	{"Tab / Shift+Tab", "tui.help.next_panel"},
	{"[ ] · D · P", "tui.dashboard.help"},
	{"↑ ↓ / j k", "tui.help.select"},
	{"PgUp PgDn, Ctrl+U Ctrl+D", "tui.help.page"},
	{"Home End / g G", "tui.help.home_end"},
	{"Enter, →, l", "tui.help.enter"},
	{"←, h, Esc", "tui.help.back"},
	{"+ / z", "tui.help.zoom"},
	{"", "tui.help.mouse_key"},
	{"", "tui.help.actions"},
	{"/", "tui.help.filter"},
	{"s", "tui.help.sort"},
	{"t", "tui.help.tree"},
	{"K", "tui.help.kernel"},
	{"w", "tui.help.range"},
	{"r", "tui.help.rescan"},
	{"p", "tui.help.pause"},
	{"y", "tui.help.copy"},
	{"c", "tui.help.copy_menu"},
	{"Y", "tui.help.copy_json"},
	{"v", "tui.help.plain"},
	{"m", "tui.help.mouse_toggle"},
	{"L", "tui.help.lang"},
	{"q, Ctrl+C", "tui.help.quit"},
	{"", "tui.help.observe"},
}

func (a *App) drawHelp() {
	s := a.scr
	w := min(a.w-4, 96)
	h := min(a.h-2, len(helpLines)+4)
	x := (a.w - w) / 2
	y := (a.h - h) / 2
	for j := y; j < y+h; j++ {
		for i := x; i < x+w; i++ {
			s.Set(i, j, ' ', stNormal)
		}
	}
	s.Box(x, y, w, h, a.tr("tui.help.title"), true)
	for i, hl := range helpLines {
		if i >= h-3 {
			break
		}
		row := y + 2 + i
		if hl[1] == "tui.help.mouse_key" {
			// Строка про мышь: «клавиша» тоже переводится.
			s.Text(x+4, row, 26, a.tr("tui.help.mouse"), stKey)
			s.Text(x+31, row, w-33, a.tr("tui.help.mouse_desc"), stNormal)
			continue
		}
		if hl[0] == "" {
			s.Text(x+2, row, w-4, a.tr(hl[1]), Style{FG: 75, BG: -1, Bold: true})
			continue
		}
		k := hl[0]
		if k == "1 … N" {
			k = fmt.Sprintf("1 … %d", len(a.visible())) // число панелей зависит от fail2ban
		}
		s.Text(x+4, row, 26, k, stKey)
		s.Text(x+31, row, w-33, a.tr(hl[1]), stNormal)
	}
}

func (a *App) ufwDetail(b *lb) {
	if a.lists[pUFW].cursor == 0 {
		a.ufwSummary(b)
		return
	}
	b.para(a.tr("web.ufw.hint"), stDim, 0)
	u := a.data.UFW
	if u == nil {
		b.para(a.tr("web.ufw.unavailable"), stWarn, 0)
		return
	}
	if u.State == "absent" {
		b.para(a.tr("web.ufw.absent"), stDim, 0)
		return
	}
	for _, f := range u.Settings {
		b.para(a.txt(f.Label)+": "+a.txt(f.Value), stNormal, 0)
	}
	for _, w := range u.Warnings {
		b.para(a.txt(w), stWarn, 0)
	}
	if f, ok := a.selUFW(); ok {
		b.header(f.Path)
		if f.Status != "ok" {
			b.para(a.txt(f.Error), stWarn, 0)
			return
		}
		for _, line := range strings.Split(f.Content, "\n") {
			b.para(line, stNormal, 0)
		}
	}
}

func (b *lb) findingContext(c model.FindingContext) {
	if !c.Why.IsZero() {
		b.header(b.tr("card.why"))
		b.para(c.Why.In(b.lang), stNormal, 2)
	}
	if !c.Confidence.IsZero() {
		b.header(b.tr("card.confidence"))
		b.para(c.Confidence.In(b.lang), stNormal, 2)
	}
	if !c.Legitimate.IsZero() {
		b.header(b.tr("card.legitimate"))
		b.para(c.Legitimate.In(b.lang), stDim, 2)
	}
	if len(c.Attack) > 0 {
		b.header(b.tr("card.attack"))
		for _, id := range c.Attack {
			b.para(id+" https://attack.mitre.org/techniques/"+strings.ReplaceAll(id, ".", "/")+"/", stDim, 2)
		}
	}
	if len(c.RelatedEvents) > 0 {
		b.header(b.tr("card.related"))
		for _, e := range c.RelatedEvents {
			b.para(fmtTime(e.Time)+" · "+e.Details.In(b.lang), stDim, 2)
		}
	}
}

func (b *lb) verification(commands []string) {
	if len(commands) == 0 {
		return
	}
	b.header(b.tr("card.verify"))
	for _, cmd := range commands {
		b.para(cmd, stNormal, 2)
	}
}
