package tun

import (
	"fmt"
	"sync"

	"github.com/mythologyli/zju-connect/log"
)

// addRouteWorkers is how many routes are added at once. Starting the route command takes about 15 ms, so a
// policy with more than a thousand routes would otherwise keep part of the intranet unreachable for about
// half a minute after every connection.
const addRouteWorkers = 8

// addRouteLoggedFailures is how many failing routes are logged one by one before only their count is.
const addRouteLoggedFailures = 5

// AddRoutes adds every prefix through add, addRouteWorkers at a time, and tries all of them even if some
// fail. It returns an error naming how many failed.
func AddRoutes[P interface{ String() string }](prefixes []P, add func(string) error) error {
	targets := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		targets = append(targets, prefix.String())
	}

	jobs := make(chan string)
	failures := make(chan error, len(targets))
	workers := addRouteWorkers
	if workers > len(targets) {
		workers = len(targets)
	}
	var done sync.WaitGroup
	for i := 0; i < workers; i++ {
		done.Add(1)
		go func() {
			defer done.Done()
			for target := range jobs {
				if err := add(target); err != nil {
					failures <- fmt.Errorf("%s: %w", target, err)
				}
			}
		}()
	}
	for _, target := range targets {
		jobs <- target
	}
	close(jobs)
	done.Wait()
	close(failures)

	failed := 0
	for err := range failures {
		failed++
		if failed <= addRouteLoggedFailures {
			log.Printf("Add route failed: %v", err)
		}
	}
	if failed == 0 {
		return nil
	}
	return fmt.Errorf("%d of %d routes could not be added", failed, len(targets))
}
