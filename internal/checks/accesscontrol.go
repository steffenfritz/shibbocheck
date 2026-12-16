package checks

import (
	"encoding/xml"
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/idp"
)

const (
	refAccessControl = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199501767/AccessControlConfiguration"
	refAdmin         = "https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199510151/AdministrativeConfiguration"
)

// AccessControl checks the policies protecting admin endpoints (LOCAL-ACL-*).
var AccessControl = Check{ID: "LOCAL-ACL", Run: runAccessControl}

// adminFlows mirrors the policyName defaults in IdP 5.3.0 admin-system.xml.
// shortcut: flows added in later IdP versions are unknown; extend when admin-system.xml changes.
var adminFlows = []struct {
	name, defaultPolicy string
	stateChanging       bool
}{
	{"status", "AccessByIPAddress", false},
	{"reload", "AccessByIPAddress", false},
	{"resolvertest", "AccessByIPAddress", false},
	{"dumpconfig", "AccessByIPAddress", false},
	{"mdquery", "AccessByIPAddress", false},
	{"metrics", "AccessByIPAddress", false},
	{"hello", "AccessByAdminUser", false},
	{"lockout", "AccessDenied", true},
	{"revocation", "AccessDenied", true},
	{"storage", "AccessDenied", true},
	{"unlock-keys", "AccessDenied", true},
}

type acPolicy struct {
	kind   string // "ip", "predicate" or "unknown"
	ranges []string
}

// accessPolicies parses shibboleth.AccessControlPolicies from conf/access-control.xml.
// A missing file yields no policies (everything denied).
func accessPolicies(path, idpHome string, props map[string]string) (map[string]*acPolicy, error) {
	policies := map[string]*acPolicy{}
	var inMap, inRangesProp, inValue bool
	var cur *acPolicy
	depth, mapDepth, entryDepth := 0, 0, 0
	addRanges := func(v string) {
		for _, r := range relyingPartyIDs(expandProps(v, idpHome, props)) {
			cur.ranges = append(cur.ranges, r)
		}
	}
	err := scanXML(path, func(t xml.StartElement) {
		depth++
		switch {
		case t.Name.Local == "map" && attrValue(t, "id") == "shibboleth.AccessControlPolicies":
			inMap, mapDepth = true, depth
		case inMap && cur == nil && t.Name.Local == "entry":
			cur, entryDepth = &acPolicy{kind: "unknown"}, depth
			if key := attrValue(t, "key"); key != "" {
				policies[key] = cur
			}
		case cur != nil && t.Name.Local == "bean" && depth == entryDepth+1:
			ref := attrValue(t, "parent") + " " + attrValue(t, "class")
			switch {
			case strings.Contains(ref, "IPRangeAccessControl"):
				cur.kind = "ip"
			case strings.Contains(ref, "PredicateAccessControl"):
				cur.kind = "predicate"
			}
			if v := attrValue(t, "allowedRanges"); v != "" {
				addRanges(v)
			}
		case cur != nil && t.Name.Local == "property" && attrValue(t, "name") == "allowedRanges":
			inRangesProp = true
			if v := attrValue(t, "value"); v != "" {
				addRanges(v)
			}
		case inRangesProp && t.Name.Local == "value":
			inValue = true
		}
	}, func(t xml.EndElement) {
		switch {
		case inValue && t.Name.Local == "value":
			inValue = false
		case inRangesProp && t.Name.Local == "property":
			inRangesProp = false
		case cur != nil && depth == entryDepth:
			cur = nil
		case inMap && depth == mapDepth:
			inMap = false
		}
		depth--
	}, func(c xml.CharData) {
		if inValue && cur != nil {
			if v := strings.TrimSpace(string(c)); v != "" {
				cur.ranges = append(cur.ranges, expandProps(v, idpHome, props))
			}
		}
	})
	return policies, err
}

func runAccessControl(t Target) ([]finding.Finding, error) {
	props, err := idp.LoadProperties(t.IdPHome)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(t.IdPHome, "conf", "access-control.xml")
	policies, err := accessPolicies(path, t.IdPHome, props)
	if err != nil {
		return nil, err
	}

	var out []finding.Finding
	add := func(id string, sev finding.Severity, target, title, detail, ref string) {
		out = append(out, finding.Finding{CheckID: id, Mode: "local", Severity: sev, Target: target, Title: title, Detail: detail, Reference: ref})
	}

	// Which defined policies are used by which flows; undefined names deny access.
	used := map[string][]string{}
	for _, f := range adminFlows {
		name := strings.TrimSpace(props["idp."+f.name+".accessPolicy"])
		if name == "" {
			name = f.defaultPolicy
		}
		if _, defined := policies[name]; !defined {
			continue
		}
		used[name] = append(used[name], f.name)
		if f.stateChanging {
			add("LOCAL-ACL-004", finding.Info, "idp."+f.name+".accessPolicy",
				"State-changing admin function "+f.name+" is enabled",
				"protected by policy "+name+"; it is disabled (AccessDenied) by default, so make sure this is intended", refAdmin)
		}
	}

	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		p, flows := policies[name], used[name]
		sort.Strings(flows)
		target := path + " (policy " + name + ")"
		flowList := "used by: " + strings.Join(flows, ", ")
		switch p.kind {
		case "predicate":
			continue
		case "unknown":
			add("LOCAL-ACL-005", finding.Info, target, "Access policy not evaluated",
				"policy type not recognized; "+flowList, refAccessControl)
			continue
		}
		for _, r := range p.ranges {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(r))
			if err != nil {
				add("LOCAL-ACL-005", finding.Info, target, "Allowed range "+r+" is not a CIDR expression",
					"ranges must be CIDR (add /32 or /128 for single addresses); "+flowList, refAccessControl)
				continue
			}
			addr, bits := prefix.Addr(), prefix.Bits()
			switch {
			case bits == 0:
				add("LOCAL-ACL-001", finding.High, target, "Admin endpoints open to everyone: "+r,
					flowList+"; restrict to the admin hosts", refAccessControl)
			case (addr.Is4() && bits < 16) || (!addr.Is4() && bits < 32):
				add("LOCAL-ACL-002", finding.Medium, target, "Admin endpoints open to a very large network: "+r,
					fmt.Sprintf("/%d is wider than /16 (IPv4) or /32 (IPv6); %s", bits, flowList), refAccessControl)
			case !addr.IsLoopback() && !addr.IsPrivate() && !addr.IsLinkLocalUnicast():
				add("LOCAL-ACL-003", finding.Info, target, "Admin endpoints reachable from public range "+r,
					"check that this range only contains trusted admin hosts; "+flowList, refAccessControl)
			}
		}
	}
	return out, nil
}
