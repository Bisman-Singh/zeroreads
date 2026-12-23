//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A second Ctrl-C ends a command that has not stopped after the first.
func TestASecondInterruptEndsTheProcess(t *testing.T) {
	const child = "ZEROREADS_TEST_INTERRUPT"
	if os.Getenv(child) != "" {
		ctx, stop := interruptible(context.Background())
		defer stop()
		fmt.Println("ready")
		<-ctx.Done()
		fmt.Println("stopping")
		time.Sleep(time.Minute) // a command that does not stop
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestASecondInterruptEndsTheProcess$")
	cmd.Env = append(os.Environ(), child+"=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	lines := bufio.NewScanner(out)
	for _, want := range []string{"ready", "stopping"} {
		for lines.Scan() && !strings.Contains(lines.Text(), want) {
		}
		if !strings.Contains(lines.Text(), want) {
			t.Fatalf("the child ended before %q", want)
		}
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for tries := 0; ; tries++ {
		select {
		case err := <-done:
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Exited() {
				t.Fatalf("the child was not ended by the interrupt: %v", err)
			}
			return
		case <-time.After(100 * time.Millisecond): // the first interrupt may still be on its way through
			if tries == 300 {
				t.Fatal("still running 30 s after the second interrupt")
			}
			_ = cmd.Process.Signal(os.Interrupt)
		}
	}
}
