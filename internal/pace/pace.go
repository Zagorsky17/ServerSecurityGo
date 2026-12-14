// Пакет pace замедляет фоновые обходы, не задерживая сбор метрик и процессов.
package pace

import (
	"context"
	"time"
)

type pressureKey struct{}

func WithPressure(ctx context.Context, busy func() bool) context.Context {
	return context.WithValue(ctx, pressureKey{}, busy)
}

func Pause(ctx context.Context, d time.Duration) error {
	busy, _ := ctx.Value(pressureKey{}).(func() bool)
	if busy == nil || !busy() {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
