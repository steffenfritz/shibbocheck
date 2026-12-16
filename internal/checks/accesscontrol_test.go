package checks

import (
	"sort"
	"strings"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

// Structure of the shipped IdP 5.3.0 conf/access-control.xml.
const acTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans"
       xmlns:util="http://www.springframework.org/schema/util"
       xmlns:p="http://www.springframework.org/schema/p"
       xmlns:c="http://www.springframework.org/schema/c">
    <util:map id="shibboleth.AccessControlPolicies">
        <entry key="AccessByIPAddress">
            <bean id="AccessByIPAddress" parent="shibboleth.IPRangeAccessControl"
                p:allowedRanges="#{ {%s} }" />
        </entry>
        %s
        <!--
        <entry key="AccessByAdminUser">
            <bean parent="shibboleth.PredicateAccessControl"/>
        </entry>
        -->
    </util:map>
</beans>`

func acXML(ranges string, extra string) string {
	return strings.Replace(strings.Replace(acTemplate, "%s", ranges, 1), "%s", extra, 1)
}

func runACL(t *testing.T, props, xml string) []finding.Finding {
	t.Helper()
	home := testidp.Home(t, props)
	if xml != "" {
		testidp.Write(t, home, "conf/access-control.xml", []byte(xml), 0o644)
	}
	fs, err := AccessControl.Run(Target{IdPHome: home})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func aclIDs(fs []finding.Finding) []string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.CheckID+"/"+f.Severity.String())
	}
	sort.Strings(ids)
	return ids
}

func TestAccessControlRanges(t *testing.T) {
	shipped := `'127.0.0.1/32', '::1/128'`
	for name, tc := range map[string]struct {
		props, xml string
		want       []string
	}{
		"shipped":              {"", acXML(shipped, ""), nil},
		"undefined policy":     {"idp.status.accessPolicy = Nobody\n", acXML(shipped, ""), nil},
		"open IPv4":            {"", acXML(`'0.0.0.0/0'`, ""), []string{"LOCAL-ACL-001/high"}},
		"open IPv6":            {"", acXML(`'::/0'`, ""), []string{"LOCAL-ACL-001/high"}},
		"wide private":         {"", acXML(`'10.0.0.0/8'`, ""), []string{"LOCAL-ACL-002/medium"}},
		"public /24":           {"", acXML(`'192.0.2.0/24'`, ""), []string{"LOCAL-ACL-003/info"}},
		"private admin net":    {"", acXML(`'192.168.10.0/24'`, ""), nil},
		"missing prefix":       {"", acXML(`'192.0.2.10'`, ""), []string{"LOCAL-ACL-005/info"}},
		"no file":              {"", "", nil},
		"unused open policy":   {"", acXML(shipped, `<entry key="Open"><bean parent="shibboleth.IPRangeAccessControl" p:allowedRanges="#{ {'0.0.0.0/0'} }"/></entry>`), nil},
		"predicate policy":     {"idp.status.accessPolicy = Admins\n", acXML(shipped, `<entry key="Admins"><bean parent="shibboleth.PredicateAccessControl"/></entry>`), nil},
		"unknown policy type":  {"idp.status.accessPolicy = Custom\n", acXML(shipped, `<entry key="Custom" value-ref="myBean"/>`), []string{"LOCAL-ACL-005/info"}},
		"lockout enabled":      {"idp.lockout.accessPolicy = AccessByIPAddress\n", acXML(shipped, ""), []string{"LOCAL-ACL-004/info"}},
		"placeholder expanded": {"admin.net = 0.0.0.0/0\n", acXML(`'%{admin.net}'`, ""), []string{"LOCAL-ACL-001/high"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := aclIDs(runACL(t, tc.props, tc.xml))
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAccessControlFlowList(t *testing.T) {
	fs := runACL(t, "", acXML(`'0.0.0.0/0'`, ""))
	if len(fs) != 1 {
		t.Fatalf("want one finding, got %+v", fs)
	}
	for _, flow := range []string{"dumpconfig", "mdquery", "metrics", "reload", "resolvertest", "status"} {
		if !strings.Contains(fs[0].Detail, flow) {
			t.Errorf("detail %q lacks flow %s", fs[0].Detail, flow)
		}
	}
}

func TestAccessControlPropertyForm(t *testing.T) {
	xml := strings.Replace(acTemplate, `p:allowedRanges="#{ {%s} }" />`, `>
                <property name="allowedRanges"><list><value>127.0.0.1/32</value><value>0.0.0.0/0</value></list></property>
            </bean>`, 1)
	xml = strings.Replace(xml, "%s", "", 1)
	if got := aclIDs(runACL(t, "", xml)); strings.Join(got, ",") != "LOCAL-ACL-001/high" {
		t.Errorf("got %v", got)
	}
}
