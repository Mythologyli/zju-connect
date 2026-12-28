package atrust

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net"
	"sort"
	"strconv"
	"time"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ping"
	"github.com/mythologyli/zju-connect/log"
)

const pingNum = 3

type NodeGroup struct {
	WAN []string
	LAN []string
}

type nodeGroupsProbeFunc func(map[string][]string) map[string]string

func getBestNodes(ctx context.Context, nodeGroups map[string]NodeGroup, dialContext client.DialContextFunc, keyLogWriter io.Writer) map[string]string {
	return selectBestNodes(nodeGroups, func(nodeGroups map[string][]string) map[string]string {
		return getBestReachableNodes(ctx, nodeGroups, dialContext, keyLogWriter)
	})
}

func selectBestNodes(nodeGroups map[string]NodeGroup, probe nodeGroupsProbeFunc) map[string]string {
	wanNodeGroups := make(map[string][]string, len(nodeGroups))
	for group, nodes := range nodeGroups {
		wanNodeGroups[group] = nodes.WAN
	}
	bestNodes := probe(wanNodeGroups)

	fallbackNodeGroups := make(map[string][]string)
	for group, nodes := range nodeGroups {
		if bestNodes[group] == "" && len(nodes.LAN) > 0 {
			fallbackNodeGroups[group] = nodes.LAN
		}
	}

	if len(fallbackNodeGroups) == 0 {
		return bestNodes
	}
	for group, node := range probe(fallbackNodeGroups) {
		bestNodes[group] = node
	}
	return bestNodes
}

func getBestReachableNodes(ctx context.Context, nodeGroups map[string][]string, dialContext client.DialContextFunc, keyLogWriter io.Writer) map[string]string {
	bestNodes := make(map[string]string)
	for group, nodes := range nodeGroups {
		if len(nodes) > 0 {
			type probe struct {
				node string
				ping *ping.TCPing
				done <-chan struct{}
			}
			var probes []probe

			for _, node := range nodes {
				host, portString, err := net.SplitHostPort(node)
				if err != nil || host == "" {
					continue
				}
				port, err := strconv.Atoi(portString)
				if err != nil || port < 1 || port > 65535 {
					continue
				}

				tcping := ping.NewTCPing()
				tcping.SetDialContext(dialContext)
				tcping.SetKeyLogWriter(keyLogWriter)
				target := ping.Target{
					Protocol: ping.TCP,
					Host:     host,
					Port:     port,
					Counter:  pingNum,
					Interval: time.Duration(0.5 * float64(time.Second)),
					Timeout:  time.Duration(1 * float64(time.Second)),
				}
				tcping.SetTarget(&target)

				probes = append(probes, probe{node: node, ping: tcping, done: tcping.StartWithContext(ctx)})
			}

			type candidate struct {
				node  string
				score time.Duration
			}
			var candidates []candidate
			for _, probe := range probes {
				<-probe.done
				if score, reachable := nodeProbeScore(probe.ping.Result()); reachable {
					candidates = append(candidates, candidate{probe.node, score})
				}
			}
			sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].score < candidates[j].score })
			for _, c := range candidates {
				if ctx.Err() != nil {
					return bestNodes
				}
				if !nodeServiceHealthy(ctx, c.node, dialContext, keyLogWriter) {
					continue
				}
				bestNodes[group] = c.node
				log.Printf("Best node in group %s: %s with quality score %d ms", group, c.node, c.score.Milliseconds())
				break
			}
		}
	}

	return bestNodes
}

const nodePingResult = "This is the packet return data used by TCP test \n"

func nodeServiceHealthy(parent context.Context, node string, dial client.DialContextFunc, keyLogWriter io.Writer) bool {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dialTLSWith(ctx, dial, "tcp", node, tunnelTLSConfig(keyLogWriter))
	if err != nil {
		return false
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write([]byte{5, 1, 0x85}); err != nil {
		return false
	}
	return readNodePing(conn)
}

// Some appliances (including 2.5.16) return the test payload directly.
// Both variants must return the full, exact probe response.
func readNodePing(r io.Reader) bool {
	var response [len(nodePingResult)]byte
	if _, err := io.ReadFull(r, response[:2]); err != nil {
		return false
	}
	rest := response[2:]
	if response[0] == 5 && response[1] == 0x85 {
		rest = response[:]
	} else if string(response[:2]) != nodePingResult[:2] {
		return false
	}
	_, err := io.ReadFull(r, rest)
	return err == nil && bytes.Equal(response[:], []byte(nodePingResult))
}

func nodeProbeScore(result *ping.Result) (time.Duration, bool) {
	if result == nil || result.SuccessCounter == 0 {
		return 0, false
	}
	penalty := time.Second
	if result.Target != nil && result.Target.Timeout > 0 {
		penalty = result.Target.Timeout
	}
	return result.Avg() + time.Duration(result.Failed())*penalty, true
}

func (c *Client) updateBestNodes(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		c.BestNodesRWMutex.RLock()
		groups, revision := c.NodeGroups, c.nodeRevision
		c.BestNodesRWMutex.RUnlock()
		best := getBestNodes(ctx, groups, c.underlayDialer.DialContext, c.tlsKeyLogWriter)
		if ctx.Err() != nil {
			return
		}
		c.BestNodesRWMutex.Lock()
		if ctx.Err() != nil || c.nodeRevision != revision {
			c.BestNodesRWMutex.Unlock()
			continue
		}
		best = retainReachableNodes(groups, c.BestNodes, best)
		if maps.Equal(c.BestNodes, best) {
			c.BestNodesRWMutex.Unlock()
			continue
		}
		c.BestNodes = best
		c.nodeRevision++

		c.BestNodesRWMutex.Unlock()
		if ctx.Err() != nil {
			return
		}

		c.evictStaleNodes()
	}
}
