package scanner

import (
	"context"
	"testing"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
	"github.com/Zagorsky17/ServerSecurityGo/internal/metrics"
	"github.com/Zagorsky17/ServerSecurityGo/internal/model"
	"github.com/Zagorsky17/ServerSecurityGo/internal/pace"
)

type testPressure struct{ v metrics.Sample }

func (m *testPressure) Sample() *metrics.Sample         { return &m.v }
func (m *testPressure) Interval() time.Duration         { return time.Second }
func (m *testPressure) Findings() []model.SystemFinding { return nil }

func TestPressureSchedulingAndCancellation(t *testing.T) {
	m := &testPressure{}
	s := &Scanner{opt: Options{Metrics: m}, snap: &model.Snapshot{Seq: 1, Stats: model.Stats{ByRisk: map[string]int{"HIGH": 1}}}}
	for _, v := range []metrics.Sample{{CPU: metrics.CPU{Busy: 91}}, {Mem: metrics.MemUsage{Percent: 97}}, {Disks: []metrics.DiskRate{{BusyPct: 99}}}, {PSI: &metrics.PSI{IO: 15}}} {
		m.v = v
		if s.busy() {
			t.Fatal("obsolete pressure")
		}
		m.v.Time = time.Now()
		if !s.busy() {
			t.Fatal("pressure ignored")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var ran string
	s.runTasks(ctx, []task{
		{name: i18n.L("slow"), period: time.Minute, run: func(context.Context) bool { ran += "B"; cancel(); return false }},
		{name: i18n.L("urgent"), period: time.Minute, urgent: true, run: func(ctx context.Context) bool {
			ran += "A"
			snap := s.Snapshot()
			if snap != s.Snapshot() || len(snap.Warnings) != 1 || len(s.snap.Warnings) != 0 {
				t.Fatal("queue status or cache")
			}
			child, stop := context.WithCancel(ctx)
			stop()
			if pace.Pause(child, time.Hour) != context.Canceled {
				t.Fatal("pause did not stop")
			}
			return true
		}},
	})
	if tasks := s.Diagnostics(nil).Tasks; len(tasks) != 2 || tasks[1].Errors != 1 || !tasks[1].Pressure {
		t.Fatal(tasks)
	}
	if ran != "AB" || len(s.Snapshot().Warnings) != 0 {
		t.Fatal(ran)
	}
}

func TestCombinedSnapshotInvalidation(t *testing.T) {
	s := &Scanner{snap: &model.Snapshot{Seq: 1}, recent: &model.RecentReport{Incomplete: true}}
	a := s.Snapshot()
	if a != s.Snapshot() {
		t.Fatal("rebuilt unchanged snapshot")
	}
	s.recent = &model.RecentReport{}
	if s.Snapshot() == a || !a.Recent.Incomplete {
		t.Fatal("recent result")
	}
	s.snap = &model.Snapshot{Seq: 2}
	if s.Snapshot().Seq != 2 {
		t.Fatal("stale snapshot")
	}
}
