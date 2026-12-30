package resolve

import (
	"sort"
	"strings"

	"github.com/mythologyli/zju-connect/client"
)

type domainResourceEntry struct {
	domain          string
	normalized      string
	resources       []client.DomainResource
	suffixResources []client.DomainResource
	specificity     int
}

type domainResourceNode struct {
	children map[byte]*domainResourceNode
	entry    *domainResourceEntry
}

type domainResourceIndex struct {
	root     *domainResourceNode
	patterns []domainResourceEntry
}

// DomainResourceIndex is an immutable matcher for one policy generation.
type DomainResourceIndex = domainResourceIndex

func NewDomainResourceIndex(resources client.DomainResources) *DomainResourceIndex {
	return newDomainResourceIndex(resources)
}

func newDomainResourceIndex(resources client.DomainResources) *domainResourceIndex {
	index := &domainResourceIndex{root: &domainResourceNode{}}
	for domain, domainResources := range resources {
		normalized := normalizeHostname(domain)
		if strings.HasPrefix(normalized, "*.") && !strings.ContainsAny(normalized[2:], "*?") {
			normalized = normalized[1:]
		}
		if strings.ContainsAny(normalized, "*?") {
			var legacy []client.DomainResource
			pattern := domainResourceEntry{domain: normalized, normalized: normalized, specificity: len(normalized) - strings.Count(normalized, "*")}
			for _, rule := range domainResources {
				if rule.MatchFullHost {
					pattern.resources = append(pattern.resources, rule)
				} else {
					legacy = append(legacy, rule)
				}
			}
			if len(pattern.resources) > 0 {
				index.patterns = append(index.patterns, pattern)
			}
			domainResources = legacy
			if len(domainResources) == 0 {
				continue
			}
		}
		if normalized == "" {
			continue
		}
		node := index.root
		for pos := len(normalized) - 1; pos >= 0; pos-- {
			if node.children == nil {
				node.children = make(map[byte]*domainResourceNode)
			}
			child := node.children[normalized[pos]]
			if child == nil {
				child = &domainResourceNode{}
				node.children[normalized[pos]] = child
			}
			node = child
		}
		if node.entry == nil {
			node.entry = &domainResourceEntry{domain: domain, normalized: normalized, specificity: len(normalized)}
		}
		node.entry.resources = append(node.entry.resources, domainResources...)
		for _, rule := range domainResources {
			if !rule.MatchFullHost || strings.HasPrefix(normalized, ".") {
				node.entry.suffixResources = append(node.entry.suffixResources, rule)
			}
		}
	}
	return index
}

func (i *domainResourceIndex) Match(host string) (string, []client.DomainResource, bool) {
	if i == nil || i.root == nil {
		return "", nil, false
	}
	host = normalizeHostname(host)
	node := i.root
	var matches []domainResourceEntry
	for pos := len(host) - 1; pos >= 0; pos-- {
		node = node.children[host[pos]]
		if node == nil {
			break
		}
		boundary := pos == 0 || host[pos] == '.' || host[pos-1] == '.'
		if node.entry != nil && boundary {
			entry := *node.entry
			if pos > 0 {
				entry.resources = entry.suffixResources
			}
			if len(entry.resources) > 0 {
				matches = append(matches, entry)
			}
		}
	}
	for _, pattern := range i.patterns {
		if matchHostPattern(pattern.domain, host) {
			matches = append(matches, pattern)
		}
	}
	if len(i.patterns) > 0 {
		sort.SliceStable(matches, func(a, b int) bool {
			if matches[a].normalized == host {
				return false
			}
			if matches[b].normalized == host {
				return true
			}
			if matches[a].specificity != matches[b].specificity {
				return matches[a].specificity < matches[b].specificity
			}
			return matches[a].normalized < matches[b].normalized
		})
	}
	if len(matches) == 0 {
		return "", nil, false
	}
	mostSpecific := matches[len(matches)-1]
	resources := make([]client.DomainResource, 0)
	for pos := len(matches) - 1; pos >= 0; pos-- {
		for _, rule := range matches[pos].resources {
			if rule.Policy != nil {
				rule.ExactHost = rule.Policy.Pattern == host
				for _, pattern := range rule.Policy.ExcludeHosts {
					if matchHostPattern(pattern, host) && client.MoreSpecificDomain(pattern, pattern == host, rule.ExcludedBy, rule.ExclusionExact) {
						rule.ExcludedBy, rule.ExclusionExact = pattern, pattern == host
					}
				}
			}
			resources = append(resources, rule)
		}
	}
	return mostSpecific.domain, resources, true
}

// matchHostPattern matches an entire hostname. A question mark consumes one
// byte and a star consumes any sequence, including dots between labels.
func matchHostPattern(pattern, host string) bool {
	p, h := 0, 0
	star, retry := -1, 0
	for h < len(host) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, retry = p, h
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == host[h]):
			p++
			h++
		case star >= 0:
			retry++
			p, h = star+1, retry
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
