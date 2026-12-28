//go:build !tun

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"testing"

	"github.com/mythologyli/zju-connect/internal/hook_func"
)

// The process-global terminal registry can only shut down once.
func TestShutdownReportsCleanupFailureAndWaitsForServices(t *testing.T) {
	if os.Getenv("ZJU_CONNECT_SHUTDOWN_TEST") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestShutdownReportsCleanupFailureAndWaitsForServices$")
		cmd.Env = append(os.Environ(), "ZJU_CONNECT_SHUTDOWN_TEST=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		return
	}
	runErr, cleanupErr := errors.New("startup failed"), errors.New("cleanup failed")
	stop := make(chan struct{})
	exited := make(chan struct{})
	err := runAndShutdown(func(work *sync.WaitGroup) error {
		hook_func.RegisterTerminalFunc("failed cleanup", func(ctx context.Context) error {
			if _, bounded := ctx.Deadline(); !bounded {
				return errors.New("missing shutdown deadline")
			}
			return cleanupErr
		})
		hook_func.RegisterTerminalFunc("release service", func(context.Context) error { close(stop); return nil })
		work.Add(1)
		go func() { defer work.Done(); <-stop; close(exited) }()
		return runErr
	})
	if !errors.Is(err, runErr) || !errors.Is(err, cleanupErr) {
		t.Fatalf("shutdown error: %v", err)
	}
	select {
	case <-exited:
	default:
		t.Fatal("cleanup returned before service exited")
	}
}
