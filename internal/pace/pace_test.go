package pace

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestPauseTracksPressureAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		busy := true
		ctx := WithPressure(t.Context(), func() bool { return busy })
		start := time.Now()
		if err := Pause(ctx, time.Second); err != nil || time.Since(start) != time.Second {
			t.Fatal(err, time.Since(start))
		}
		busy = false
		if err := Pause(ctx, time.Hour); err != nil || time.Since(start) != time.Second {
			t.Fatal("paused after recovery", err)
		}
		busy = true
		child, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := Pause(child, time.Hour); err != context.DeadlineExceeded || time.Since(start) != 2*time.Second {
			t.Fatal("ignored cancellation", err)
		}
	})
}
