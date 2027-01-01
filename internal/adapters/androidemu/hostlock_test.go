package androidemu

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A harness opens one adapter for each station it runs. Four stations
// started together each chose console port 5554: a port looks free until
// its emulator is listening, and none had started one yet. No emulator
// came up.
func TestAdaptersChooseDifferentPortsBeforeAnyEmulatorListens(t *testing.T) {
	const adapters = 6
	taken := map[int]int{}
	for range adapters {
		d := &Adapter{Transport: &transportOver{f: &bootFake{}}}
		port, err := d.allocPort(context.Background(), "env")
		if err != nil {
			t.Fatal(err)
		}
		defer d.freePort(port)
		taken[port]++
	}
	if len(taken) != adapters {
		t.Fatalf("%d adapters chose %d ports: %v", adapters, len(taken), taken)
	}
}

// A port is another adapter's to choose once its holder gives it back, and
// not before.
func TestAPortIsChosenAgainOnlyAfterItIsGivenBack(t *testing.T) {
	a, b := &Adapter{Transport: &transportOver{f: &bootFake{}}}, &Adapter{Transport: &transportOver{f: &bootFake{}}}
	first, err := a.allocPort(context.Background(), "env_a")
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.allocPort(context.Background(), "env_b")
	if err != nil {
		t.Fatal(err)
	}
	defer b.freePort(second)
	if second == first {
		t.Fatalf("both adapters chose %d", first)
	}
	// Giving back under another environment's name gives nothing back.
	a.freePortForEnv(first, "env_other")
	if _, ok, err := tryLockFile(portLockPath(first)); err != nil || ok {
		t.Fatalf("port %d was free while its adapter held it (ok=%v err=%v)", first, ok, err)
	}
	a.freePortForEnv(first, "env_a")
	release, ok, err := tryLockFile(portLockPath(first))
	if err != nil || !ok {
		t.Fatalf("port %d stayed held after it was given back (ok=%v err=%v)", first, ok, err)
	}
	release()
}

// Adapters that share an AVD home share each variant's base AVD, which the
// emulator lets one process boot writable at a time.
func TestAdaptersSharingAnAVDHomePrepareAVariantOneAtATime(t *testing.T) {
	home := t.TempDir()
	var inside, most atomic.Int32
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &Adapter{AVDHome: home}
			release, err := d.holdVariant(context.Background(), "google-apis-30-x86_64-adb")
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
		t.Fatalf("%d adapters held one variant at once", most.Load())
	}

	// Another home has its own base AVD, and a waiter gives up with its context.
	a := &Adapter{AVDHome: home}
	release, err := a.holdVariant(context.Background(), "v")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	other, err := (&Adapter{AVDHome: t.TempDir()}).holdVariant(context.Background(), "v")
	if err != nil {
		t.Fatal(err)
	}
	other()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if _, err := (&Adapter{AVDHome: home}).holdVariant(ctx, "v"); err == nil {
		t.Fatal("a second adapter held a variant the first still holds")
	}
}

// Emulators of one AVD start one at a time, whichever adapter starts them,
// and the next goes as soon as the one before is listening.
func TestEmulatorsOfOneAVDStartOneAtATime(t *testing.T) {
	home := t.TempDir()
	var inside, most atomic.Int32
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := &Adapter{AVDHome: home}
			started, err := d.holdLaunch(context.Background(), "craggy-one")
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
			// The emulator takes a moment to listen on its console port.
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Error(err)
				return
			}
			port := ln.Addr().(*net.TCPAddr).Port
			_ = ln.Close()
			go func() {
				time.Sleep(30 * time.Millisecond)
				if again, err := net.Listen("tcp", ln.Addr().String()); err == nil {
					defer again.Close()
					time.Sleep(2 * time.Second)
				}
			}()
			waitListening(context.Background(), port, make(chan struct{}), 5*time.Second)
			inside.Add(-1)
			started()
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Fatalf("%d emulators of one AVD were starting at once", most.Load())
	}
	// Another AVD is not kept waiting.
	a, b := &Adapter{AVDHome: home}, &Adapter{AVDHome: home}
	one, err := a.holdLaunch(context.Background(), "craggy-one")
	if err != nil {
		t.Fatal(err)
	}
	defer one()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	two, err := b.holdLaunch(ctx, "craggy-two")
	if err != nil {
		t.Fatalf("an emulator of another AVD waited for this one: %v", err)
	}
	two()
}

// An emulator that dies, or never listens, does not hold the others up for
// longer than it must.
func TestAStartThatFailsLetsTheNextGo(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	gone := make(chan struct{})
	close(gone)
	at := time.Now()
	waitListening(context.Background(), port, gone, time.Minute)
	if time.Since(at) > 5*time.Second {
		t.Fatalf("waited %v for an emulator that had exited", time.Since(at))
	}
	at = time.Now()
	waitListening(context.Background(), port, make(chan struct{}), 300*time.Millisecond)
	if d := time.Since(at); d < 250*time.Millisecond || d > 5*time.Second {
		t.Fatalf("waited %v for an emulator that never listened, with a limit of 300ms", d)
	}
}
