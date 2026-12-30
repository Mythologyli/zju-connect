package hook_func

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mythologyli/zju-connect/log"
)

type TerminalFunc func(ctx context.Context) error
type TerminalItem struct {
	f    TerminalFunc
	name string
}

var terminalFuncList, restoreFuncList []TerminalItem

var terminalBegin = false
var terminalMu sync.Mutex

func RegisterTerminalFunc(execName string, fun TerminalFunc) bool {
	return registerCleanup(&terminalFuncList, execName, fun)
}

// Restore host settings while the local DNS listener and TUN are still alive.
// A slow listener shutdown must not consume the time to undo those changes.
func registerRestoreFunc(execName string, fun TerminalFunc) bool {
	return registerCleanup(&restoreFuncList, execName, fun)
}

func registerCleanup(list *[]TerminalItem, execName string, fun TerminalFunc) bool {
	terminalMu.Lock()
	defer terminalMu.Unlock()

	if terminalBegin {
		log.Println("Terminal already started, skip registering func:", execName)
		return false
	}

	*list = append(*list, TerminalItem{
		f:    fun,
		name: execName,
	})
	log.Println("Register func on terminal:", execName)
	return true
}

// Shutdown shares one deadline across cleanup hooks and any service joins.
// A hook that ignores its context must not prevent the process from exiting.
func Shutdown(services *sync.WaitGroup) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := errors.Join(ExecTerminalFunc(ctx)...)
		if services != nil {
			services.Wait()
		}
		done <- err
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("shutdown: %w", ctx.Err())
	}
}

func ExecTerminalFunc(ctx context.Context) []error {
	terminalMu.Lock()
	if terminalBegin {
		terminalMu.Unlock()
		return nil
	}
	terminalBegin = true
	funcList := append([]TerminalItem(nil), terminalFuncList...)
	funcList = append(funcList, restoreFuncList...)
	terminalMu.Unlock()

	var errList []error
	for i := len(funcList) - 1; i >= 0; i-- {
		item := funcList[i]
		log.Println("Exec func on terminal:", item.name)
		if err := item.f(ctx); err != nil {
			errList = append(errList, err)
			log.Println("Exec func on terminal ", item.name, "failed:", err)
		} else {
			log.Println("Exec func on terminal ", item.name, "success")
		}
	}
	return errList
}

func IsTerminal() bool {
	terminalMu.Lock()
	defer terminalMu.Unlock()

	return terminalBegin
}
