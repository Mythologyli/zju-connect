package atrust

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"github.com/mythologyli/zju-connect/log"
	"inet.af/netaddr"
)

type dnsOptions struct {
	FirstDNS, SecondDNS, FirstDNSV6, SecondDNSV6 string
	EnableV6                                     json.RawMessage
}

func (d dnsOptions) servers() []string {
	var out []string
	for _, v := range []string{d.FirstDNS, d.SecondDNS} {
		if v != "" {
			out = append(out, v)
		}
	}
	if string(d.EnableV6) == "1" || string(d.EnableV6) == "true" {
		for _, v := range []string{d.FirstDNSV6, d.SecondDNSV6} {
			if ip := net.ParseIP(v); ip != nil && ip.To4() == nil {
				out = append(out, v)
			}
		}
	}
	return out
}

type ClientResource struct {
	Code int
	Data struct {
		AppList struct {
			Code int
			Data struct {
				AppInfo []struct {
					Apps []resourceApp
				}

				Config struct {
					NodeGroupConf struct {
						MajorNodeGroup struct {
							ID string
						}
						NodeGroupList []struct {
							AddressInfo []struct {
								Address string
								Type    string
							}
							ID string
						}
					}
				}
			}
		}

		SDPPolicy struct {
			Code int
			Data struct {
				ClientOption struct {
					DNSOption, DNSOptionV2 dnsOptions
				}
			}
		}
	}
}

type resourceApp struct {
	SubModel           string
	ID                 string
	NodeGroupID        string
	AccessModel        string
	EnableTCPPrefL3    bool
	AddrPretend        any `json:"addrPretend"`
	AddressList        []resourceAddress
	IPv6AddressList    []resourceAddress
	ExcludeAddressList []resourceAddress
}

type resourceAddress struct {
	Protocol string
	Port     string
	Host     string
	IP       []string
}

func resourceAddrPretend(value any) bool {
	if value, ok := value.(bool); ok {
		return value
	}
	return true
}

type resourcePortRange struct {
	min, max int
}

func parseResourcePorts(value string) []resourcePortRange {
	var ports []resourcePortRange
	for part := range strings.SplitSeq(value, ",") {
		first, last, hasRange := strings.Cut(part, "-")
		min, err := strconv.Atoi(first)
		if err != nil || min < 1 || min > 65535 {
			return nil
		}
		max := min
		if hasRange {
			max, err = strconv.Atoi(last)
			if err != nil || max < 1 || max > 65535 {
				return nil
			}
		}
		ports = append(ports, resourcePortRange{min: min, max: max})
	}
	return ports
}

func (c *Client) decodeResource(resource []byte, refresh bool) error {
	log.Println("Parsing resource...")

	var clientResource ClientResource
	err := json.Unmarshal(resource, &clientResource)
	if err != nil {
		return err
	}

	if clientResource.Code != 0 {
		return fmt.Errorf("clientResource returned code %d", clientResource.Code)
	}
	if clientResource.Data.AppList.Code != 0 {
		return fmt.Errorf("appList returned code %d", clientResource.Data.AppList.Code)
	}
	if clientResource.Data.SDPPolicy.Code != 0 {
		return fmt.Errorf("sdpPolicy returned code %d", clientResource.Data.SDPPolicy.Code)
	}

	// An explicitly empty appInfo array revokes applications. A missing/null
	// list is not evidence of revocation and must not replace a live policy.
	if refresh && clientResource.Data.AppList.Data.AppInfo == nil {
		return fmt.Errorf("appList response missing appInfo")
	}

	ipSetBuilder := netaddr.IPSetBuilder{}
	c.ipResources = make([]client.IPResource, 0)
	c.domainResources = make(client.DomainResources)
	c.dnsResource = make(map[string][]net.IP)

	order := 0
	for _, app := range clientResource.Data.AppList.Data.AppInfo {
		for _, appItem := range app.Apps {
			if appItem.AccessModel != "L3VPN" {
				log.DebugPrintf("Ignore unsupported aTrust access model %q for app %s", appItem.AccessModel, appItem.ID)
				continue
			}
			excludes := make([]string, 0, len(appItem.ExcludeAddressList))
			for _, entry := range appItem.ExcludeAddressList {
				if pattern := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(entry.Host)), "."); pattern != "" {
					excludes = append(excludes, pattern)
				}
			}
			var authDomain string
			pretend := resourceAddrPretend(appItem.AddrPretend)
			for pos, address := range append(appItem.AddressList, appItem.IPv6AddressList...) {
				order++
				if address.Protocol == "tcp" || address.Protocol == "udp" || address.Protocol == "all" {
					ports := parseResourcePorts(address.Port)
					if len(ports) == 0 {
						log.DebugPrintf("invalid port list: %s", address.Port)
						continue
					}
					isDomain := false
					addIPRules := func(ipMin, ipMax net.IP) {
						for _, port := range ports {
							c.ipResources = append(c.ipResources, client.IPResource{
								IPMin: ipMin, IPMax: ipMax, PortMin: port.min, PortMax: port.max,
								ControllerPriority: true, FromDomain: isDomain, TUN2WEB: appItem.SubModel == "TUN2WEB", SinglePort: len(ports) == 1,
								Protocol: address.Protocol, AppID: appItem.ID, NodeGroupID: appItem.NodeGroupID,
								EnableTCPPrefL3: appItem.EnableTCPPrefL3,
							})
						}
					}

					// Handle host
					hostStr := strings.TrimSpace(address.Host)
					// First, try to parse the host as an IP address
					ip := net.ParseIP(hostStr)
					if ip == nil {
						// Try to parse as CIDR notation (e.g. 10.13.0.0/16)
						if _, ipNet, cidrErr := net.ParseCIDR(hostStr); cidrErr == nil {
							start := ipNet.IP
							end := make(net.IP, len(start))
							for j := range start {
								end[j] = start[j] | ^ipNet.Mask[j]
							}
							ipSetBuilder.AddPrefix(netaddr.MustParseIPPrefix(ipNet.String()))
							addIPRules(start.To16(), end.To16())
						} else if ipParts := strings.Split(hostStr, "-"); len(ipParts) == 2 {
							ipMin := net.ParseIP(ipParts[0])
							ipMax := net.ParseIP(ipParts[1])
							if ipMin != nil && ipMax != nil {
								// It's a range of IP addresses
								if (ipMin.To4() == nil) == (ipMax.To4() == nil) && bytes.Compare(ipMin.To16(), ipMax.To16()) <= 0 {
									ipSetBuilder.AddRange(netaddr.IPRangeFrom(netaddr.MustParseIP(ipMin.String()), netaddr.MustParseIP(ipMax.String())))

									addIPRules(ipMin, ipMax)

									log.DebugPrintf("Add IP range: %s ~ %s, Ports: %s, [%s]", ipMin, ipMax, address.Port, address.Protocol)
								} else {
									log.DebugPrintf("Unsupported address range: %s ~ %s, skipping", ipMin, ipMax)
								}
							} else {
								isDomain = true
							}
						} else {
							isDomain = true
						}
					} else {
						// It's an IP address
						ipSetBuilder.Add(netaddr.MustParseIP(ip.String()))
						addIPRules(ip, ip)
					}

					if isDomain {
						domain := normalizePolicyDomain(hostStr)
						if domain == "" {
							log.DebugPrintf("Ignore unsupported domain pattern: %s", hostStr)
							continue
						}
						// 2.5.16 sends only host, port and protocol. The tunnel client
						// classifies the first application address before building auth.
						if pos == 0 && !pretend {
							authDomain = strings.ToLower(hostStr)
						}
						policy := &client.ApplicationDomainPolicy{
							AuthDomain: authDomain, TUN2WEB: appItem.SubModel == "TUN2WEB",
							Pattern:      strings.TrimSuffix(strings.ToLower(hostStr), "."),
							ExcludeHosts: excludes, SinglePort: len(ports) == 1, Order: order,
						}
						for _, port := range ports {
							c.domainResources[domain] = append(c.domainResources[domain], client.DomainResource{
								PortMin:         port.min,
								PortMax:         port.max,
								Protocol:        address.Protocol,
								AppID:           appItem.ID,
								NodeGroupID:     appItem.NodeGroupID,
								EnableTCPPrefL3: appItem.EnableTCPPrefL3,
								AddrPretend:     pretend,
								MatchFullHost:   true,
								Policy:          policy,
							})
						}

						log.DebugPrintf("Add domain: %s, Ports: %s, [%s]", hostStr, address.Port, address.Protocol)
					}

					// Handle DNS rules
					if address.IP != nil {
						if !isDomain {
							log.DebugPrintln("IP address found, but no domain name, skipping")
							continue
						}

						for _, ipStr := range address.IP {
							ip := net.ParseIP(ipStr)
							if ip != nil {
								ipSetBuilder.Add(netaddr.MustParseIP(ip.String()))
								dnsName := strings.TrimSuffix(strings.ToLower(hostStr), ".")
								c.dnsResource[dnsName] = append(c.dnsResource[dnsName], ip)
								addIPRules(ip, ip)
							} else {
								log.DebugPrintf("Invalid IP: %s", ipStr)
							}
						}
					}
				}
			}
		}
	}

	option := clientResource.Data.SDPPolicy.Data.ClientOption
	c.dnsServers = option.DNSOption.servers()
	if len(c.dnsServers) == 0 {
		c.dnsServers = option.DNSOptionV2.servers()
	}
	if len(c.dnsServers) > 0 {
		c.dnsServer = c.dnsServers[0]
		log.DebugPrintf("Set DNS servers: %v", c.dnsServers)
	} else {
		c.dnsServer = ""
		log.DebugPrintf("No DNS server found")
	}
	c.MajorNodeGroup = clientResource.Data.AppList.Data.Config.NodeGroupConf.MajorNodeGroup.ID
	c.NodeGroups = make(map[string]NodeGroup)
	for _, nodeGroup := range clientResource.Data.AppList.Data.Config.NodeGroupConf.NodeGroupList {
		addresses := NodeGroup{}
		for _, addressInfo := range nodeGroup.AddressInfo {
			address := addressInfo.Address
			if address == "{{sdpcHost}}" {
				address = c.serverAddress
			}
			hostLiteral := strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
			if net.ParseIP(hostLiteral) != nil {
				address = net.JoinHostPort(hostLiteral, "441")
			} else if !strings.Contains(address, ":") {
				address = net.JoinHostPort(address, "441")
			}
			switch strings.ToLower(addressInfo.Type) {
			case "wan":
				addresses.WAN = append(addresses.WAN, address)
			case "lan":
				addresses.LAN = append(addresses.LAN, address)
			default:
				log.DebugPrintf("Ignore node with unsupported type %q: %s", addressInfo.Type, address)
			}

			// Remove ip from ipSetBuilder to prevent circular routing
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				continue
			}
			ip := net.ParseIP(host)
			if ip != nil {
				ipSetBuilder.Remove(netaddr.MustParseIP(ip.String()))
				log.DebugPrintf("Remove IP from IP set to prevent circular routing: %s", ip)
			}
		}
		c.NodeGroups[nodeGroup.ID] = addresses
		log.DebugPrintf(
			"Node Group ID: %s, WAN Addresses: %v, LAN Addresses: %v",
			nodeGroup.ID,
			addresses.WAN,
			addresses.LAN,
		)
	}

	c.ipSet, err = ipSetBuilder.IPSet()
	if err != nil {
		return fmt.Errorf("build resource routes: %w", err)
	}
	c.resourceIndex = ipresource.New(c.ipResources)

	return nil
}

func normalizePolicyDomain(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if strings.HasPrefix(domain, "*.") && !strings.ContainsAny(domain[2:], "*?") {
		return domain[1:]
	}
	return domain
}
