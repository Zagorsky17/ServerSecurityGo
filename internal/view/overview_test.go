package view

import (
	"reflect"
	"testing"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/history"
	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/metrics"
	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
	"github.com/Zagorsky17/ServerSecurityGo/internal/telemetry"
)

func TestOverviewKeepsIncompleteAndChanges(t *testing.T) {
	fs := []model.SystemFinding{
		{Finding: model.Finding{ID: "routine"}},
		{Finding: model.Finding{ID: "integrity_unavailable"}},
		{Finding: model.Finding{ID: "changed", FindingContext: model.FindingContext{RelatedEvents: []model.Event{{Type: model.EvSystem}}}}},
		{Risk: model.RiskLow},
	}
	got := OverviewSystem(fs)
	if got.Attention != 3 || got.Incomplete != 1 || !reflect.DeepEqual(got.Details, []int{0}) {
		t.Fatal(got)
	}
	for _, status := range []string{model.AuditPass, model.AuditInfo, model.AuditNA} {
		if AuditAttention(model.AuditCheck{Status: status}) {
			t.Fatal(status)
		}
		if !AuditAttention(model.AuditCheck{Status: status, Change: true}) {
			t.Fatal("hidden change", status)
		}
	}
	for _, status := range []string{model.AuditFail, model.AuditWarn, model.AuditUnknown, "future-status"} {
		if !AuditAttention(model.AuditCheck{Status: status}) {
			t.Fatal("hidden uncertainty", status)
		}
	}
}

func TestLoginGroupsPreserveEveryRecord(t *testing.T) {
	at := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	base := model.LoginEvent{Time: at, Kind: "failed", IP: "192.0.2.1", Source: "auth.log", Method: "password"}
	events := []model.LoginEvent{base, base, base, base, base, base, base, base, base, base}
	events[0].Time = at.Add(14 * time.Minute)
	events[0].Risk = model.RiskHigh
	events[1].Time = at.In(time.FixedZone("offset", 10800))
	events[1].User = "other-user"
	events[2].Time = at.Add(15 * time.Minute)
	events[3].Source = "btmp"
	events[4].Kind = "login"
	events[5].IP = ""
	events[6].Source = ""
	events[7].Time = time.Time{}
	events[8].Method = "publickey"
	events[9].IP = "192.0.2.2"
	before := append([]model.LoginEvent(nil), events...)
	groups := GroupLogins(events)
	if len(groups) != 9 {
		t.Fatal(groups)
	}
	seen := make([]int, len(events))
	merged := false
	for i, g := range groups {
		if i > 0 && g.Last.After(groups[i-1].Last) {
			t.Fatal("unordered")
		}
		for _, j := range g.Indices {
			seen[j]++
		}
		if len(g.Indices) > 1 {
			merged = true
			if !reflect.DeepEqual(g.Indices, []int{0, 1}) || g.Risk != model.RiskHigh || !g.First.Equal(at) || !g.Last.Equal(events[0].Time) {
				t.Fatal(g)
			}
		}
	}
	for i, n := range seen {
		if n != 1 {
			t.Fatal(i, n)
		}
	}
	if !merged || !reflect.DeepEqual(before, events) {
		t.Fatal("lost group or mutated input")
	}
}

func TestIndependentSourceAge(t *testing.T) {
	now := time.Now()
	snap := &model.Snapshot{Time: now, Auth: &model.AuthReport{Time: now.Add(-30 * time.Second)}, Inventory: &model.FileInventory{Time: now.Add(-2 * time.Hour)}}
	st := BuildStatus(Status{Interval: 1, Metrics: &metrics.Brief{Time: now.Add(-time.Hour), Stale: true}, Audit: AuditBrief{Enabled: true, Time: now.Add(-time.Hour)}}, snap)
	st.CheckSources(snap, time.Minute, 6*time.Hour)
	stale := 0
	for _, src := range st.Sources {
		if src.Stale {
			stale++
		}
	}
	if stale != 2 || len(st.Warnings) != 2 || len(snap.Warnings) != 0 {
		t.Fatal(st.Sources, st.Warnings)
	}
}

func TestDashboardProfilesAndGrouping(t *testing.T) {
	now := time.Now()
	st := Status{Stats: model.Stats{ByRisk: map[string]int{"HIGH": 2, "CRITICAL": 1}}, Metrics: &metrics.Brief{Ready: true, Time: now, Typical: map[string]metrics.Typical{}}, Audit: AuditBrief{Enabled: true, Ready: true, AuditCounts: AuditCounts{Unknown: 2}}}
	for _, k := range []string{"cpu", "mem", "net_rx", "net_tx", "net_estab", "disk_busy", "disk_read", "disk_write", "load1"} {
		st.Metrics.Typical[k] = metrics.Typical{Current: 87, Median: 12, Low: 10, High: 14}
	}
	st.dashboard()
	if len(st.Profiles) != 5 || !st.Dashboard[0].Alert || !st.Dashboard[3].Alert {
		t.Fatal(st)
	}
	for _, p := range st.Profiles {
		if len(p.Rows) != 3 {
			t.Fatal(p)
		}
	}
	f := model.SystemFinding{Finding: model.Finding{ID: "repeated"}, Risk: model.RiskMedium}
	high := f
	high.Risk = model.RiskHigh
	if g := GroupSystem([]model.SystemFinding{f, high, f, high}); len(g) != 1 || !reflect.DeepEqual(g[0].Indices, []int{0, 2}) {
		t.Fatal(g)
	}
	events := []model.TimelineEvent{{Time: now, ProcessKey: "1:5"}, {Time: now, ProcessKey: "1:7"}, {Time: now}, {Time: now, Risk: model.RiskHigh}, {Time: now.Add(time.Hour), ProcessKey: "1:5"}}
	g := GroupTimeline(events)
	if len(g) != 3 || !g[0].Confirmed || !reflect.DeepEqual(g[0].Indices, []int{0, 4}) || g[2].Confirmed || g[2].Risk != model.RiskHigh {
		t.Fatal(g)
	}
}

func TestDashboardFailureAndRecovery(t *testing.T) {
	now := time.Now()
	snap := &model.Snapshot{Time: now}
	m := &metrics.Brief{Time: now, Ready: true, CPU: 32}
	for _, fail := range []bool{true, false} {
		st := BuildStatus(Status{Metrics: m, Diagnostics: &telemetry.Report{Tasks: []telemetry.Task{
			{Name: i18n.T("tui.panel.procs"), Failed: fail},
			{Name: i18n.T("tui.panel.metrics"), Failed: fail},
		}}}, snap)
		st.CheckSources(snap, 0, 0)
		if st.Stale != fail || st.Metrics.Stale != fail || m.Stale || len(st.Sources) != 2 || st.Dashboard[2].Alert != fail || (len(st.Warnings) > 0) != fail {
			t.Fatal(st)
		}
		for _, source := range st.Sources {
			if source.Stale != fail || source.Incomplete != fail {
				t.Fatal(source)
			}
		}
	}
	m.Missing = []string{metrics.KeyCPU}
	st := BuildStatus(Status{Metrics: m}, snap)
	st.CheckSources(snap, 0, 0)
	if !st.Sources[1].Incomplete || len(st.Warnings) != 1 || !st.Dashboard[2].Alert || st.Dashboard[4].Text.Args[0].In(i18n.EN) != "—" {
		t.Fatal(st)
	}
}

func TestJournalWarnings(t *testing.T) {
	for _, j := range []history.Journal{{PendingBytes: 1}, {ReadError: "read"}, {WriteError: "write"}, {Invalid: 1}, {Lost: 1}} {
		j.Enabled = true
		st := Status{}
		st.CheckJournal(j)
		if len(st.Warnings) != 1 || st.Journal != j {
			t.Fatal(j, st.Warnings)
		}
	}
}
