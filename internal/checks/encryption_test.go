package checks

import (
	"strings"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

const rpHeader = `<beans xmlns="http://www.springframework.org/schema/beans"
       xmlns:c="http://www.springframework.org/schema/c"
       xmlns:p="http://www.springframework.org/schema/p"
       xmlns:util="http://www.springframework.org/schema/util">
    <bean id="shibboleth.DefaultRelyingParty" parent="RelyingParty">
        <property name="profileConfigurations"><list>
            <bean parent="SAML2.SSO" %s/>
        </list></property>
    </bean>
`

// Verbatim structure from https://doku.tid.dfn.de/de:shibidp:config-encryption.
const dfnByName = `<util:list id="shibboleth.RelyingPartyOverrides">
  <bean parent="RelyingPartyByName" c:relyingPartyIds="#{{'https://sp1.example.org', 'https://sp2.example.org'}}">
    <property name="profileConfigurations">
      <list>
        <bean parent="SAML2.SSO" p:securityConfiguration-ref="shibboleth.SecurityConfiguration.CBC" />
        <bean parent="SAML2.ECP" p:securityConfiguration-ref="shibboleth.SecurityConfiguration.CBC" />
        <bean parent="SAML2.Logout" p:securityConfiguration-ref="shibboleth.SecurityConfiguration.CBC" />
      </list>
    </property>
  </bean>
</util:list>`

const dfnByTag = `<util:list id="shibboleth.RelyingPartyOverrides">
  <bean parent="RelyingPartyByTag">
    <constructor-arg name="candidates">
      <list>
        <bean parent="TagCandidate" c:name="http://macedir.org/entity-category"
              p:values="http://aai.dfn.de/category/no-aes-gcm-support"/>
      </list>
    </constructor-arg>
    <property name="profileConfigurations">
      <list>
        <bean parent="SAML2.SSO" p:securityConfiguration-ref="shibboleth.SecurityConfiguration.CBC" />
        <bean parent="SAML2.Logout" p:securityConfiguration-ref="shibboleth.SecurityConfiguration.CBC"/>
      </list>
    </property>
  </bean>
</util:list>`

func rpXML(defaultAttr, overrides string) string {
	return strings.Replace(rpHeader, "%s", defaultAttr, 1) + overrides + "\n</beans>"
}

func runEncOn(t *testing.T, props string, files map[string]string) []finding.Finding {
	t.Helper()
	home := testidp.Home(t, props)
	for rel, content := range files {
		testidp.Write(t, home, rel, []byte(content), 0o644)
	}
	fs, err := Encryption.Run(Target{IdPHome: home})
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

const gcm = "idp.encryption.config = shibboleth.EncryptionConfiguration.GCM\n"

func TestEncryptionConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		props string
		id    string
		sev   finding.Severity
	}{
		"CBC":     {"idp.encryption.config = shibboleth.EncryptionConfiguration.CBC\n", "LOCAL-ENC-001", finding.Medium},
		"missing": {"", "LOCAL-ENC-002", finding.Low},
		"custom":  {"idp.encryption.config = my.EncryptionConfig\n", "LOCAL-ENC-005", finding.Info},
	} {
		t.Run(name, func(t *testing.T) {
			fs := runEncOn(t, tc.props, nil)
			if len(fs) != 1 || fs[0].CheckID != tc.id || fs[0].Severity != tc.sev {
				t.Errorf("want one %s %s, got %+v", tc.id, tc.sev, fs)
			}
		})
	}
	if fs := runEncOn(t, gcm, nil); len(fs) != 0 {
		t.Errorf("GCM: want no findings, got %+v", fs)
	}
}

func TestRelyingPartyOverrides(t *testing.T) {
	for name, tc := range map[string]struct {
		xml     string
		want003 []string
		want001 int
	}{
		"DFN by name":     {rpXML("", dfnByName), []string{"https://sp1.example.org, https://sp2.example.org"}, 0},
		"DFN by tag":      {rpXML("", dfnByTag), []string{"http://aai.dfn.de/category/no-aes-gcm-support"}, 0},
		"default RP CBC":  {rpXML(`p:securityConfiguration-ref="shibboleth.SecurityConfiguration.CBC"`, ""), nil, 1},
		"no CBC anywhere": {rpXML("", ""), nil, 0},
	} {
		t.Run(name, func(t *testing.T) {
			fs := runEncOn(t, gcm, map[string]string{"conf/relying-party.xml": tc.xml})
			var titles []string
			for _, f := range fs {
				if f.CheckID == "LOCAL-ENC-003" {
					titles = append(titles, f.Title)
				}
			}
			if len(titles) != len(tc.want003) {
				t.Fatalf("LOCAL-ENC-003: got %v, want %v", titles, tc.want003)
			}
			for i, want := range tc.want003 {
				if !strings.HasSuffix(titles[i], want) {
					t.Errorf("title %q should end with %q", titles[i], want)
				}
			}
			if got := severities(fs, "LOCAL-ENC-001"); len(got) != tc.want001 {
				t.Errorf("LOCAL-ENC-001: got %v, want %d", got, tc.want001)
			}
		})
	}
}

func TestRelyingPartyIDs(t *testing.T) {
	for in, want := range map[string]string{
		"#{{'a', 'b'}}": "a|b",
		"https://sp":    "https://sp",
		"x, y":          "x|y",
	} {
		if got := strings.Join(relyingPartyIDs(in), "|"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

const mdTemplate = `<MetadataProvider id="ShibbolethMetadata" xsi:type="ChainingMetadataProvider"
    xmlns="urn:mace:shibboleth:2.0:metadata"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
  <MetadataProvider id="DFN_AAI" xsi:type="FileBackedHTTPMetadataProvider"
      backingFile="%{idp.home}/metadata/DFN-AAI-sp-metadata.xml"
      metadataURL="https://www.aai.dfn.de/metadata/dfn-aai-sp-metadata.xml">
    %s
  </MetadataProvider>
</MetadataProvider>`

const sigFilter = `<MetadataFilter xsi:type="SignatureValidation" requireSignedRoot="true" certificateFile="%{idp.home}/credentials/dfn-aai.g2.pem"/>`
const algFilter = `<MetadataFilter xsi:type="Algorithm">
      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc" />
      <Entity>https://sp.example.org</Entity>
    </MetadataFilter>`

func TestAlgorithmFilterOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		filters string
		want    int
	}{
		"wrong order":   {algFilter + sigFilter, 1},
		"correct order": {sigFilter + algFilter, 0},
	} {
		t.Run(name, func(t *testing.T) {
			md := strings.Replace(mdTemplate, "%s", tc.filters, 1)
			fs := runEncOn(t, gcm, map[string]string{"conf/metadata-providers.xml": md})
			got := severities(fs, "LOCAL-ENC-004")
			if len(got) != tc.want || (tc.want == 1 && got[0] != finding.Medium) {
				t.Errorf("got %v, want %d medium", got, tc.want)
			}
		})
	}
}

func TestAlgorithmFilterCBCExceptions(t *testing.T) {
	twoEntities := `<MetadataFilter xsi:type="Algorithm">
      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc" />
      <Entity>https://sp1.example.org</Entity>
              <Entity>
                https://sp2.example.org
              </Entity>
    </MetadataFilter>`
	gcmFilter := `<MetadataFilter xsi:type="Algorithm">
      <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm" />
      <Entity>https://sp3.example.org</Entity>
    </MetadataFilter>`
	chained := `<MetadataFilter xsi:type="Chaining">` + algFilter + `</MetadataFilter>`

	for name, tc := range map[string]struct {
		filters string
		want    []string
	}{
		"DFN filter, two entities": {sigFilter + twoEntities, []string{"https://sp1.example.org, https://sp2.example.org"}},
		"GCM filter":               {sigFilter + gcmFilter, nil},
		"nested in Chaining":       {sigFilter + chained, []string{"https://sp.example.org"}},
	} {
		t.Run(name, func(t *testing.T) {
			md := strings.Replace(mdTemplate, "%s", tc.filters, 1)
			var titles []string
			for _, f := range runEncOn(t, gcm, map[string]string{"conf/metadata-providers.xml": md}) {
				if f.CheckID == "LOCAL-ENC-003" {
					if f.Severity != finding.Info {
						t.Errorf("want info, got %+v", f)
					}
					titles = append(titles, f.Title)
				}
			}
			if len(titles) != len(tc.want) {
				t.Fatalf("got %v, want %v", titles, tc.want)
			}
			for i, w := range tc.want {
				if titles[i] != "AES-CBC exception for: "+w {
					t.Errorf("got %q, want entities %q", titles[i], w)
				}
			}
		})
	}
}
