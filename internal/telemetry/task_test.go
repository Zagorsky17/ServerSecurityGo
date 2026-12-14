package telemetry

import (
	"testing"
	"time"

	"github.com/Zagorsky17/ServerSecurityGo/internal/i18n"
)

func TestOverrunAndRecovery(t *testing.T) {
	var m Meter
	name := i18n.T("tui.panel.metrics")
	m.Start(name, time.Minute)
	m.task.Started = time.Now().Add(-210 * time.Second)
	m.Slow()
	m.Finish(true)
	first := m.Timing()
	if !first.Failed || !first.Pressure || first.Running {
		t.Fatal(first)
	}
	m.Start(name, time.Minute)
	m.Finish(false)
	task := m.Timing()
	if task.Errors != 1 || task.Missed != 2 || task.Runs != 2 || task.Failed || task.Pressure || task.Max != first.Last || task.Average < 104000 || task.Average > 106000 {
		t.Fatal(task)
	}
}
