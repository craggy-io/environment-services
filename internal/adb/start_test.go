package adb

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// A server that isn't listening is started and asked again, as the adb
// command does; one that won't start isn't tried on every call; and
// asking a server to exit never starts one to do it.
func TestAServerThatIsDownIsStartedAndAskedAgain(t *testing.T) {
	// A free port with nothing listening on it.
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()

	var starts atomic.Int32
	var ln net.Listener
	t.Cleanup(func() {
		if ln != nil {
			ln.Close()
		}
	})
	c := &Client{Addr: addr, Timeout: 2 * time.Second}
	c.start = func(context.Context) error {
		starts.Add(1)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		ln = l
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					head := make([]byte, 4+len("host:devices"))
					if _, err := io.ReadFull(conn, head); err != nil {
						return
					}
					body := "emulator-5554\tdevice\n"
					_, _ = conn.Write([]byte("OKAY" + "0015" + body))
				}()
			}
		}()
		return nil
	}

	if err := c.KillServer(context.Background()); err == nil || starts.Load() != 0 {
		t.Fatalf("asking a server that is down to exit: err %v, %d starts", err, starts.Load())
	}
	devs, err := c.Devices(context.Background())
	if err != nil || len(devs) != 1 || devs[0].Serial != "emulator-5554" || starts.Load() != 1 {
		t.Fatalf("devices = %+v, %v after %d starts", devs, err, starts.Load())
	}

	// One that won't come up is tried once, not on every call.
	down := &Client{Timeout: time.Second}
	var tries atomic.Int32
	down.Addr = "127.0.0.1:1"
	down.start = func(context.Context) error { tries.Add(1); return nil }
	for i := 0; i < 3; i++ {
		if _, err := down.Devices(context.Background()); err == nil {
			t.Fatal("a server that never came up answered")
		}
	}
	if tries.Load() != 1 {
		t.Fatalf("a server that won't start was tried %d times", tries.Load())
	}

	// A server elsewhere is not this client's to start.
	if (&Client{Addr: "10.0.0.1:5037"}).startsItsServer() || !(&Client{}).startsItsServer() || !New().startsItsServer() {
		t.Fatal("which servers a client starts")
	}
}
