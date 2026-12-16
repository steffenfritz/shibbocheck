package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/steffenfritz/shibbocheck/internal/finding"
	"github.com/steffenfritz/shibbocheck/internal/testidp"
)

const mdChain = `<MetadataProvider id="ShibbolethMetadata" xsi:type="ChainingMetadataProvider"
    xmlns="urn:mace:shibboleth:2.0:metadata"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">
%s
</MetadataProvider>`

// Verbatim from https://doku.tid.dfn.de/de:shibidp:config-metadata, except certificateFile.
const dfnProvider = `<!-- Metadaten aller SPs der DFN-AAI Produktivföderation -->
<MetadataProvider id="dfn_aai"
        xsi:type="FileBackedHTTPMetadataProvider"
        backingFile="%{idp.home}/metadata/dfn-aai-sp-metadata.xml"
        metadataURL="http://www.aai.dfn.de/metadata/dfn-aai-sp-metadata.xml"
        maxRefreshDelay="PT2H">
    <MetadataFilter xsi:type="SignatureValidation"
        requireSignedRoot="true"
        certificateFile="%{idp.home}/credentials/dfn-aai.pem"/>
</MetadataProvider>`

const dfnProviderNoFilter = `<MetadataProvider id="dfn_aai"
        xsi:type="FileBackedHTTPMetadataProvider"
        backingFile="%{idp.home}/metadata/dfn-aai-sp-metadata.xml"
        metadataURL="http://www.aai.dfn.de/metadata/dfn-aai-sp-metadata.xml"
        maxRefreshDelay="PT2H">
</MetadataProvider>`

const localProvider = `<MetadataProvider id="LocalMetadata" xsi:type="FilesystemMetadataProvider" metadataFile="%{idp.home}/metadata/local.xml"/>`

func mdHome(t *testing.T, providers string, withCert bool) string {
	t.Helper()
	home := testidp.Home(t, "")
	testidp.Write(t, home, "conf/metadata-providers.xml", []byte(strings.Replace(mdChain, "%s", providers, 1)), 0o644)
	if withCert {
		testidp.Write(t, home, "credentials/dfn-aai.pem", testidp.CertPEM(t, testidp.CertOpts{Key: testidp.EC256()}), 0o644)
	}
	return home
}

// trustGeneratedCert makes the certificate in home the "current DFN" one for the test.
func trustGeneratedCert(t *testing.T, home string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "credentials", "dfn-aai.pem"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(data)
	sum := sha256.Sum256(b.Bytes)
	old := dfnMetadataSHA256
	dfnMetadataSHA256 = strings.ToUpper(hex.EncodeToString(sum[:]))
	t.Cleanup(func() { dfnMetadataSHA256 = old })
}

func runMetaOn(t *testing.T, home string) map[string][]finding.Finding {
	t.Helper()
	fs, err := Metadata.Run(Target{IdPHome: home})
	if err != nil {
		t.Fatal(err)
	}
	m := map[string][]finding.Finding{}
	for _, f := range fs {
		m[f.CheckID] = append(m[f.CheckID], f)
	}
	return m
}

func TestMetadataProviders(t *testing.T) {
	chainedSig := strings.Replace(dfnProvider,
		`<MetadataFilter xsi:type="SignatureValidation"`,
		`<MetadataFilter xsi:type="Chaining"><MetadataFilter xsi:type="SignatureValidation"`, 1)
	chainedSig = strings.Replace(chainedSig, `dfn-aai.pem"/>`, `dfn-aai.pem"/></MetadataFilter>`, 1)

	for name, tc := range map[string]struct {
		providers string
		want      map[string]finding.Severity // rule -> severity; absent rules must not fire
	}{
		"DFN without filter":     {dfnProviderNoFilter, map[string]finding.Severity{"LOCAL-META-001": finding.High}},
		"local without filter":   {localProvider, map[string]finding.Severity{"LOCAL-META-002": finding.Info, "LOCAL-META-006": finding.Info}},
		"filter in Chaining":     {chainedSig, map[string]finding.Severity{}},
		"commented-out provider": {"<!--" + dfnProviderNoFilter + "-->", map[string]finding.Severity{"LOCAL-META-006": finding.Info}},
	} {
		t.Run(name, func(t *testing.T) {
			home := mdHome(t, tc.providers, true)
			trustGeneratedCert(t, home)
			got := runMetaOn(t, home)
			for id, sev := range tc.want {
				if len(got[id]) != 1 || got[id][0].Severity != sev {
					t.Errorf("want one %s %s, got %+v", id, sev, got[id])
				}
			}
			for id := range got {
				if _, ok := tc.want[id]; !ok {
					t.Errorf("unexpected %s: %+v", id, got[id])
				}
			}
		})
	}
}

func TestMetadataMissingFile(t *testing.T) {
	if got := runMetaOn(t, testidp.Home(t, "")); len(got) != 0 {
		t.Errorf("want no findings without metadata-providers.xml, got %v", got)
	}
}

func TestMetadataFilterAttributes(t *testing.T) {
	notSigned := strings.Replace(dfnProvider, `requireSignedRoot="true"`, `requireSignedRoot="false"`, 1)
	home := mdHome(t, notSigned, true)
	trustGeneratedCert(t, home)
	if got := runMetaOn(t, home)["LOCAL-META-003"]; len(got) != 1 || got[0].Severity != finding.Medium {
		t.Errorf("requireSignedRoot=false: got %+v", got)
	}

	missing := strings.Replace(dfnProvider, `%{idp.home}/credentials/dfn-aai.pem`, `/nonexistent/aai/dfn-aai.pem`, 1)
	got := runMetaOn(t, mdHome(t, missing, false))["LOCAL-META-004"]
	if len(got) != 1 || got[0].Severity != finding.High || !strings.Contains(got[0].Target, "dfn-aai.pem") {
		t.Errorf("missing certificate: got %+v", got)
	}
}

func TestMetadataFingerprint(t *testing.T) {
	home := mdHome(t, dfnProvider, true)

	// Generated certificate is not the DFN one.
	got := runMetaOn(t, home)["LOCAL-META-005"]
	if len(got) != 1 || got[0].Severity != finding.High || !strings.Contains(got[0].Detail, colonHex(dfnMetadataSHA256)) {
		t.Errorf("wrong certificate: got %+v", got)
	}

	trustGeneratedCert(t, home)
	if got := runMetaOn(t, home)["LOCAL-META-005"]; len(got) != 0 {
		t.Errorf("matching certificate: got %+v", got)
	}

	testidp.Write(t, home, "credentials/dfn-aai.pem", []byte("not a certificate"), 0o644)
	if got := runMetaOn(t, home)["LOCAL-META-005"]; len(got) != 1 || !strings.Contains(got[0].Title, "not a PEM") {
		t.Errorf("non-PEM file: got %+v", got)
	}
}

func TestDFNFingerprintConstant(t *testing.T) {
	// Published on https://doku.tid.dfn.de/de:metadata.
	const published = "6E:FE:08:72:C3:C2:49:77:AF:67:31:F3:AC:30:F7:17:17:03:EF:FA:BB:6C:88:14:97:B3:E1:A5:DD:A5:3A:A1"
	if colonHex(dfnMetadataSHA256) != published {
		t.Errorf("constant %s does not match published %s", colonHex(dfnMetadataSHA256), published)
	}
}
