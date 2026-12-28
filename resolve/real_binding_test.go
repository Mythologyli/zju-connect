package resolve

import (
	"github.com/mythologyli/zju-connect/client"
	"net"
	"testing"
)

func TestReviewRealDNS(t *testing.T) {
	host := "test.example"
	rules := client.DomainResources{host: {{AppID: "app", Protocol: "tcp", MatchFullHost: true, PortMin: 80, PortMax: 80}}}
	r := NewResolver(nil, "", "", 60, rules, nil, false)
	defer r.Close()
	r.setDNSCache("ip4/"+host, net.IPv4(192, 0, 2, 10))
	_, ip, e := r.ResolveFamily(t.Context(), host, "ip4")
	if e != nil {
		t.Fatal(e)
	}
	_, _, before := r.IPPool.GetDomain(ip)
	r.UpdatePolicy(&client.ResourceSnapshot{DomainResources: rules}, "", "", false, false)
	_, _, after := r.IPPool.GetDomain(ip)
	if !before || !after {
		t.Fatal("lost active DNS binding")
	}
	r.UpdateResources(&client.ResourceSnapshot{})
	if _, _, ok := r.IPPool.GetDomain(ip); ok {
		t.Fatal("retained revoked binding")
	}
}
