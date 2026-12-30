package dial

import (
	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"net"
	"testing"
)

func TestRegressionPriority(t *testing.T) {
	dst := net.ParseIP("192.0.2.39")
	domains := []client.DomainResource{
		{Policy: &client.ApplicationDomainPolicy{Pattern: "one.test", SinglePort: true}, ExactHost: true, PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "exact-L3", EnableTCPPrefL3: true},
		{Policy: &client.ApplicationDomainPolicy{Pattern: "*.test", SinglePort: true}, PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "wide-TCP"}}
	ips := []client.IPResource{
		{IPMin: dst, IPMax: dst, SinglePort: true, ControllerPriority: true, PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "exact-L3", EnableTCPPrefL3: true},
		{IPMin: net.ParseIP("192.0.2.0"), IPMax: net.ParseIP("192.0.2.255"), SinglePort: true, ControllerPriority: true, PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "wide-TCP"}}
	d, _ := matchDomainResourceForTunnel(domains, "tcp", 443)
	idx := ipresource.New(ips)
	i, _ := matchIPResourceForTunnel(idx, dst, "tcp", 443)
	if d.AppID != "exact-L3" || i.AppID != d.AppID {
		t.Fatalf("domain=%q IP=%q", d.AppID, i.AppID)
	}
}
