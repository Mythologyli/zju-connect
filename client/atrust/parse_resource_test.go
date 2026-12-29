package atrust

import (
	"encoding/json"
	"net"
	"testing"

	"github.com/mythologyli/zju-connect/client"
)

func TestParseResourceDistinguishesDomainAddresses(t *testing.T) {
	const body = `{"data":{"appList":{"data":{"appInfo":[{"apps":[{
		"id":"app","accessModel":"L3VPN","addressList":[
			{"host":"one.example","port":"18081","protocol":"tcp","ip":["192.0.2.80","2001:db8::80"]},
			{"host":"192.0.2.80","port":"18080","protocol":"tcp"},
			{"host":"2001:db8::/64","port":"18080","protocol":"udp"}
		]
	}]}]}}}}`
	c := &Client{}
	if err := c.parseResource([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if len(c.ipResources) != 4 {
		t.Fatalf("IP rules = %v", c.ipResources)
	}
	for _, r := range c.ipResources {
		if r.FromDomain != (r.PortMin == 18081) {
			t.Errorf("incorrect IP rule origin: %+v", r)
		}
	}
}

func TestParseResourcePreservesMultipleRulesForDomain(t *testing.T) {
	var policy ClientResource
	appInfo := struct{ Apps []resourceApp }{}
	for _, rule := range []struct{ id, group, port string }{
		{id: "https-app", group: "https-group", port: "443"},
		{id: "http-app", group: "http-group", port: "80"},
	} {
		var app resourceApp
		app.ID, app.NodeGroupID, app.AccessModel = rule.id, rule.group, "L3VPN"
		app.AddressList = append(app.AddressList, resourceAddress{Protocol: "tcp", Port: rule.port, Host: "www.cnki.net"})
		appInfo.Apps = append(appInfo.Apps, app)
	}
	policy.Data.AppList.Data.AppInfo = append(policy.Data.AppList.Data.AppInfo, appInfo)
	resource, err := json.Marshal(policy)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	c := &Client{}
	if err := c.parseResource(resource); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}

	rules := c.domainResources["www.cnki.net"]
	if len(rules) != 2 {
		t.Fatalf("domain rules = %#v, want 2 rules", rules)
	}
	if got, ok := client.MatchDomainResource(rules, "tcp", 443); !ok || got.AppID != "https-app" || got.NodeGroupID != "https-group" {
		t.Fatalf("443 rule = (%#v, %v), want https app metadata", got, ok)
	}
	if got, ok := client.MatchDomainResource(rules, "tcp", 80); !ok || got.AppID != "http-app" || got.NodeGroupID != "http-group" {
		t.Fatalf("80 rule = (%#v, %v), want http app metadata", got, ok)
	}
}

func TestParseResourcePreservesAddrPretendForDomain(t *testing.T) {
	policy := []byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"ID":"tcp-app","NodeGroupID":"tcp-group","AccessModel":"L3VPN","addrPretend":true,"AddressList":[{"Protocol":"tcp","Port":"80","Host":"speedtest.zju.edu.cn"}]}]}]}}}}`)
	c := &Client{}
	if err := c.parseResource(policy); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}

	resource, ok := client.MatchDomainResource(c.domainResources["speedtest.zju.edu.cn"], "tcp", 80)
	if !ok || !resource.AddrPretend {
		t.Fatalf("domain resource = (%#v, %t), want AddrPretend", resource, ok)
	}
}

func TestParseResourceAddrPretendDefaultsTrueAndOnlyAcceptsBool(t *testing.T) {
	for _, test := range []struct {
		name  string
		field string
		want  bool
	}{
		{name: "absent", want: true},
		{name: "null is ignored", field: `,"addrPretend":null`, want: true},
		{name: "explicit true", field: `,"addrPretend":true`, want: true},
		{name: "explicit false", field: `,"addrPretend":false`, want: false},
		{name: "zero number is ignored", field: `,"addrPretend":0`, want: true},
		{name: "nonzero number is ignored", field: `,"addrPretend":1`, want: true},
		{name: "string is ignored", field: `,"addrPretend":"false"`, want: true},
		{name: "object is ignored", field: `,"addrPretend":{}`, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := []byte(`{"data":{"appList":{"data":{"appInfo":[{"apps":[{"ID":"app","AccessModel":"L3VPN"` + test.field + `,"AddressList":[{"Protocol":"tcp","Port":"80","Host":"example.com"}]}]}]}}}}`)
			c := &Client{}
			if err := c.parseResource(policy); err != nil {
				t.Fatalf("parseResource() error = %v", err)
			}
			resource, ok := client.MatchDomainResource(c.domainResources["example.com"], "tcp", 80)
			if !ok || resource.AddrPretend != test.want {
				t.Fatalf("AddrPretend = (%t, %t), want %t", resource.AddrPretend, ok, test.want)
			}
		})
	}
}

func TestParseResourceDoesNotOverrideTCPTunnelZeroRTT(t *testing.T) {
	c := &Client{tcpTunnelZeroRTT: true}
	policy := []byte(`{"data":{"sdpPolicy":{"data":{"clientOption":{"tun0rtt":{"enable":false}}}}}}`)
	if err := c.parseResource(policy); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}
	if !c.tcpTunnelZeroRTT {
		t.Fatal("SDP tunnel pool policy overrode the manifest zero-RTT capability")
	}
}

func TestParseResourcePreservesTCPPrefL3ForDomainAndResolvedIP(t *testing.T) {
	var policy ClientResource
	policy.Data.AppList.Data.AppInfo = append(policy.Data.AppList.Data.AppInfo, struct{ Apps []resourceApp }{
		Apps: []resourceApp{{
			ID: "l3-app", NodeGroupID: "l3-group", AccessModel: "L3VPN", EnableTCPPrefL3: true,
			AddressList: []resourceAddress{{Protocol: "tcp", Port: "443", Host: "internal.example", IP: []string{"10.0.0.42"}}},
		}},
	})
	resource, err := json.Marshal(policy)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	c := &Client{}
	if err := c.parseResource(resource); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}
	domainResource, ok := client.MatchDomainResource(c.domainResources["internal.example"], "tcp", 443)
	if !ok || !domainResource.EnableTCPPrefL3 {
		t.Fatalf("domain resource = (%#v, %t), want TCP-prefers-L3", domainResource, ok)
	}
	ipResource, ok := c.resourceIndex.Match(net.ParseIP("10.0.0.42"), "tcp", 443)
	if !ok || !ipResource.EnableTCPPrefL3 || ipResource.AppID != "l3-app" {
		t.Fatalf("resolved IP resource = (%#v, %t), want l3-app TCP-prefers-L3", ipResource, ok)
	}
}

func TestDomainTCPSelectionPrefersTCPTunnelResource(t *testing.T) {
	resources := []client.DomainResource{
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "l3-app", EnableTCPPrefL3: true},
		{PortMin: 443, PortMax: 443, Protocol: "tcp", AppID: "tcp-app"},
	}
	resource, ok := client.MatchDomainResourceWhere(resources, "tcp", 443, func(resource client.DomainResource) bool {
		return !resource.EnableTCPPrefL3
	})
	if !ok || resource.AppID != "tcp-app" {
		t.Fatalf("TCP tunnel domain match = (%#v, %t), want tcp-app", resource, ok)
	}
}

func TestParseResourceIgnoresUnsupportedAccessModel(t *testing.T) {
	var policy ClientResource
	policy.Data.AppList.Data.AppInfo = append(policy.Data.AppList.Data.AppInfo, struct{ Apps []resourceApp }{
		Apps: []resourceApp{{
			ID: "web-app", AccessModel: "WEB", AddressList: []resourceAddress{{Protocol: "tcp", Port: "443", Host: "10.0.0.42"}},
		}},
	})
	resource, err := json.Marshal(policy)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	c := &Client{}
	if err := c.parseResource(resource); err != nil {
		t.Fatalf("parseResource() error = %v", err)
	}
	if _, ok := c.resourceIndex.Match(net.ParseIP("10.0.0.42"), "tcp", 443); ok {
		t.Fatal("unsupported access model unexpectedly became an L3VPN resource")
	}
}

func TestParseResourcePortList(t *testing.T) {
	var policy ClientResource
	app := resourceApp{
		ID: "multi", NodeGroupID: "group", AccessModel: "L3VPN", EnableTCPPrefL3: true,
	}
	for _, address := range []resourceAddress{
		{Host: "internal.example", IP: []string{"10.0.0.1"}},
		{Host: "10.0.0.2"},
		{Host: "10.1.0.0/24"},
		{Host: "10.2.0.1-10.2.0.9"},
		{Host: "2001:db8:1::/124"},
		{Host: "2001:db8:2::1-2001:db8:2::9"},
		{Host: "six.example", IP: []string{"2001:db8::1"}},
	} {
		address.Protocol = "tcp"
		address.Port = "1,80,443,8000-8002,65535"
		app.AddressList = append(app.AddressList, address)
	}
	policy.Data.AppList.Data.AppInfo = append(policy.Data.AppList.Data.AppInfo, struct{ Apps []resourceApp }{[]resourceApp{app}})
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{}
	if err := c.parseResource(data); err != nil {
		t.Fatal(err)
	}
	if got := c.dnsResource["internal.example"]; len(got) != 1 || !got[0].Equal(net.ParseIP("10.0.0.1")) {
		t.Fatalf("static DNS addresses = %v, want one binding", got)
	}
	for _, port := range []int{1, 80, 443, 444, 7999, 8000, 8001, 8002, 8003, 65535} {
		want := port != 444 && port != 7999 && port != 8003
		domain, ok := client.MatchDomainResource(c.domainResources["internal.example"], "tcp", port)
		if ok != want || ok && (domain.AppID != "multi" || domain.NodeGroupID != "group" || !domain.EnableTCPPrefL3) {
			t.Errorf("domain port %d = (%+v, %t), want match %t", port, domain, ok, want)
		}
		for _, host := range []string{"10.0.0.1", "10.0.0.2", "10.1.0.42", "10.2.0.5", "2001:db8::1", "2001:db8:1::f", "2001:db8:2::7"} {
			rule, ok := c.resourceIndex.Match(net.ParseIP(host), "tcp", port)
			if ok != want || ok && (rule.AppID != "multi" || rule.NodeGroupID != "group" || !rule.EnableTCPPrefL3) {
				t.Errorf("%s port %d = (%+v, %t), want match %t", host, port, rule, ok, want)
			}
		}
	}
}

func TestParseResourcePortsRejectsInvalidListAsAUnit(t *testing.T) {
	for _, ports := range []string{"", "80,", ",443", "80,broken", "80, 443", "80,0", "80,1-65536", "80,1-2-3", "80,-1"} {
		if got := parseResourcePorts(ports); got != nil {
			t.Errorf("parseResourcePorts(%q) = %v, want nil", ports, got)
		}
	}
	if got := parseResourcePorts("443-80"); len(got) != 1 || got[0].min != 443 || got[0].max != 80 {
		t.Errorf("reversed range was reordered or dropped: %v", got)
	}
}

func TestRegressionDNSConfig(t *testing.T) {
	var c Client
	e := c.parseResource([]byte(`{"code":0,"data":{"appList":{"data":{"appInfo":[]}},"sdpPolicy":{"data":{"clientOption":{"dnsOption":{"enableV6":1,"firstDNSV6":"2001:db8::53","secondDNSV6":"2001:db8::54"}}}}}}`))
	if e != nil {
		t.Fatal(e)
	}
	if len(c.dnsServers) != 2 || c.dnsServers[0] != "2001:db8::53" || c.dnsServers[1] != "2001:db8::54" {
		t.Fatal(c.dnsServers)
	}
}
