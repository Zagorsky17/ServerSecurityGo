package view

import (
	"fmt"
	"slices"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/metrics"
)

type Row struct {
	Tab   string   `json:"tab"`
	Text  i18n.Msg `json:"text"`
	Level int      `json:"level"`
	Alert bool     `json:"alert"`
}

type Profile struct {
	Name i18n.Msg   `json:"name"`
	Rows []i18n.Msg `json:"rows"`
}

// Профили меняют только приоритет метрик. Сигналы и ограничения общие для всех.
func (st *Status) dashboard() {
	var rows []Row
	add := func(tab string, level int, alert bool, text i18n.Msg) {
		rows = append(rows, Row{tab, text, level, alert})
	}
	by := st.Stats.ByRisk
	high := by["HIGH"] + by["CRITICAL"]
	add("suspicious", 0, high > 0, i18n.T("tui.dashboard.procs", high, by["CRITICAL"]))
	add("system", 0, st.SystemHigh+st.SystemIncomplete > 0, i18n.T("tui.dashboard.system", st.SystemHigh, st.SystemIncomplete, st.SystemCritical))
	good := 0
	for _, s := range st.Sources {
		if !s.Time.IsZero() && !s.Stale && !s.Incomplete {
			good++
		}
	}
	add("scanner", 0, good < len(st.Sources) || len(st.Warnings) > 0, i18n.T("tui.dashboard.coverage", good, len(st.Sources), len(st.Warnings)))
	a := st.Audit
	switch {
	case !a.Enabled:
		add("audit", 0, false, i18n.T("web.audit.disabled"))
	case a.Running || !a.Ready:
		add("audit", 0, true, i18n.T("web.audit.running"))
	default:
		add("audit", 0, a.Fail+a.Warn+a.Unknown > 0, i18n.T("tui.dashboard.audit", a.Fail+a.Warn, a.Unknown, a.NA))
	}
	m := st.Metrics
	if m == nil {
		add("scanner", 0, false, i18n.T("web.metrics.disabled"))
	} else if !m.Ready {
		add("metrics", 0, true, i18n.T("web.metrics.empty"))
	} else if m.Stale {
		add("metrics", 0, true, i18n.T("web.data_stale"))
	} else {
		value := func(k string, v float64) string {
			if slices.Contains(m.Missing, k) {
				return "—"
			}
			return fmt.Sprintf("%.1f", v)
		}
		disk := "—"
		if m.DiskPoint != "" {
			disk = value(metrics.KeyDiskFull, m.DiskPct)
		}
		add("metrics", 0, m.DiskOver || m.StealOver || m.Alerts > 0, i18n.T("tui.dashboard.load", value(metrics.KeyCPU, m.CPU), value(metrics.KeyMem, m.Mem), disk))
		if m.VM {
			add("metrics", 0, m.StealOver, i18n.T("tui.resources.steal", value(metrics.KeySteal, m.Steal)))
		}
		profile := func(name string, keys ...string) {
			p := Profile{Name: i18n.T(name)}
			for _, k := range keys {
				if r, ok := m.Typical[k]; ok {
					f := func(v float64) string { return fmt.Sprintf("%.2f", v) }
					p.Rows = append(p.Rows, i18n.T("tui.dashboard.usual", i18n.T("tui.m."+k), f(r.Current), f(r.Median), f(r.Low), f(r.High)))
				}
			}
			st.Profiles = append(st.Profiles, p)
		}
		profile("tui.profile.default", "cpu", "mem", "disk_busy")
		profile("tui.profile.vpn", "net_rx", "net_tx", "cpu")
		profile("tui.profile.web", "net_estab", "cpu", "net_tx")
		profile("tui.profile.db", "disk_read", "disk_write", "mem")
		profile("tui.profile.docker", "mem", "load1", "cpu")
	}
	if n := st.Net; n != nil {
		add("netload", 0, n.Alerts > 0, i18n.T("tui.net.summary", n.Conns, n.HalfOpen))
	}
	add("ports", 0, st.Stats.DangerousPorts > 0, i18n.T("tui.ports.summary", st.Stats.PublicPorts, st.Stats.DangerousPorts))
	add("all", 1, false, i18n.T("tui.dashboard.risk", by["MEDIUM"], by["LOW"], by["INFO"]))
	for i := len(st.Latest) - 1; i >= 0; i-- {
		e := st.Latest[i]
		add("history", min(2, len(st.Latest)-1-i), false, i18n.Join(" · ", i18n.L(e.Time.Format(time.TimeOnly)), e.Details))
	}
	st.Dashboard = rows
}
