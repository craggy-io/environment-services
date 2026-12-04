package androidemu

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Two environments asked for together must not both prepare one variant:
// the emulator refuses a second copy of an AVD.
func TestOneVariantIsPreparedByOneCallerAtATime(t *testing.T) {
	d := &Adapter{}
	var inside, most atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := d.holdVariant(context.Background(), "google-apis-34-x86_64-adb")
			if err != nil {
				t.Error(err)
				return
			}
			n := inside.Add(1)
			for {
				m := most.Load()
				if n <= m || most.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			inside.Add(-1)
			release()
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Fatalf("%d callers held one variant at once", most.Load())
	}
}

func TestAnotherVariantIsNotHeldUpAndAWaiterGivesUpWithItsContext(t *testing.T) {
	d := &Adapter{}
	release, err := d.holdVariant(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.holdVariant(context.Background(), "b")
	if err != nil {
		t.Fatal(err)
	}
	other()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := d.holdVariant(ctx, "a"); err == nil {
		t.Fatal("a waiter held a variant another caller still holds")
	}
	release()
	again, err := d.holdVariant(context.Background(), "a")
	if err != nil {
		t.Fatal(err)
	}
	again()
}
