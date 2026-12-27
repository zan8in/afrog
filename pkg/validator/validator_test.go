package validator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zan8in/afrog/v3/pkg/poc"
	"gopkg.in/yaml.v2"
)

func TestParseYamlStrictErrors_UnknownFieldRequests(t *testing.T) {
	content := strings.TrimSpace(`
id: test
info:
  name: test
  author: test
  severity: low
requests:
  - method: GET
    path: /
expression: true
`) + "\n"

	var p poc.Poc
	err := yaml.UnmarshalStrict([]byte(content), &p)
	if err == nil {
		t.Fatalf("expected strict unmarshal error, got nil")
	}

	errs := parseYamlStrictErrors("test.yaml", content, err)
	if len(errs) == 0 {
		t.Fatalf("expected parsed errors, got 0")
	}

	found := false
	for _, e := range errs {
		if strings.Contains(e.Message, "unsupported field 'requests'") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected unsupported field 'requests' error, got: %#v", errs)
	}
}

func TestValidatePocContent_UndefinedRuleCall(t *testing.T) {
	content := strings.TrimSpace(`
id: test-undef-rule
info:
  name: test undefined rule
  author: tester
  severity: low
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200
expression: r0() && r1()
`) + "\n"

	res := ValidatePocContent("test-undef-rule.yaml", []byte(content))
	if res.Passed {
		t.Fatalf("expected validation failure for undefined rule r1(), got passed")
	}
	found := false
	for _, e := range res.Errors {
		if strings.Contains(e.Message, "undefined rule 'r1'") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected undefined rule 'r1' error, got: %#v", res.Errors)
	}
}

func TestValidatePocContent_CustomRuleNamesAllowed(t *testing.T) {
	content := strings.TrimSpace(`
id: test-custom-rules
info:
  name: test custom rule names
  author: tester
  severity: low
rules:
  loginStep:
    request:
      method: GET
      path: /login
    expression: response.status == 200
  verifyStep:
    request:
      method: GET
      path: /verify
    expression: response.status == 200
expression: loginStep() && verifyStep()
`) + "\n"

	res := ValidatePocContent("test-custom-rules.yaml", []byte(content))
	if !res.Passed {
		t.Fatalf("expected custom rule names to pass, got errors: %#v", res.Errors)
	}
}

func TestValidatePocContent_MissingLogicalOperator(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{
			name: "missing && in rule expression",
			content: `
id: test-missing-and-rule
info:
  name: test missing logical operator
  author: tester
  severity: low
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200 response.body.bcontains(b"ok")
expression: r0()
`,
		},
		{
			name: "missing && in main expression",
			content: `
id: test-missing-and-main
info:
  name: test missing logical operator in main
  author: tester
  severity: low
rules:
  r0:
    request:
      method: GET
      path: /a
    expression: response.status == 200
  r1:
    request:
      method: GET
      path: /b
    expression: response.status == 200
expression: r0() r1()
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := ValidatePocContent(tc.name+".yaml", []byte(strings.TrimSpace(tc.content)+"\n"))
			if res.Passed {
				t.Fatalf("expected CEL syntax error for missing &&, got passed")
			}
			found := false
			for _, e := range res.Errors {
				if strings.Contains(e.Message, "CEL syntax error") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected CEL syntax error, got: %#v", res.Errors)
			}
		})
	}
}

func TestValidatePocContent_UnknownCelFunction(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name: "misspelled bcontains in rule expression",
			content: `
id: test-unknown-fn-rule
info:
  name: test unknown fn
  author: tester
  severity: low
rules:
  r0:
    request:
      method: GET
      path: /
    expression: response.status == 200 && response.body.bcontain(b"ok")
expression: r0()
`,
			want: "unknown function 'bcontain'",
		},
		{
			name: "unknown function in set",
			content: `
id: test-unknown-fn-set
info:
  name: test unknown fn in set
  author: tester
  severity: low
set:
  num: randomint(1, 10)
rules:
  r0:
    request:
      method: GET
      path: /?n={{num}}
    expression: response.status == 200
expression: r0()
`,
			want: "unknown function 'randomint'",
		},
		{
			name: "broken syntax in set CEL call",
			content: `
id: test-broken-set-call
info:
  name: test broken set call
  author: tester
  severity: low
set:
  num: randomInt(1, 10
rules:
  r0:
    request:
      method: GET
      path: /?n={{num}}
    expression: response.status == 200
expression: r0()
`,
			want: "CEL syntax error",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := ValidatePocContent(tc.name+".yaml", []byte(strings.TrimSpace(tc.content)+"\n"))
			if res.Passed {
				t.Fatalf("expected failure containing %q, got passed", tc.want)
			}
			found := false
			for _, e := range res.Errors {
				if strings.Contains(e.Message, tc.want) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected error containing %q, got: %#v", tc.want, res.Errors)
			}
		})
	}
}

func TestValidatePocContent_SyncedCelFunctionsAndSetLiterals(t *testing.T) {
	content := strings.TrimSpace(`
id: test-synced-funcs
info:
  name: test synced cel functions
  author: tester
  severity: info
set:
  rawToken: bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig
  clientId: 00000003-0000-0ff1-ce00-000000000000
  digest: sha256("abc")
  hexVal: hex(toBytes("abc"))
  padded: hex(pkcs7Pad("abc", 16))
  zeroPadded: hex(zeroPad("abc", 16))
  enc: hex(aesECB("abc", "0123456789abcdef"))
  encNoPad: hex(aesECBNoPad("0123456789abcdef", "0123456789abcdef"))
  ts: timestamp_milli()
  clean: trim(" ok ")
rules:
  r0:
    request:
      method: GET
      path: /?d={{digest}}&h={{hexVal}}&t={{ts}}
      headers:
        Authorization: "{{rawToken}}"
    expression: >-
      response.status == 200 &&
      "ok".rmatches(toUtf8(response.body)) &&
      "ok".bcount(response.body) >= 1 &&
      "ok".rcount(toUtf8(response.body)) >= 1 &&
      oobCheck("dns", 3) &&
      oobCheckToken("dns", 3, clean) &&
      oobEvidence() != ""
expression: r0()
`) + "\n"

	res := ValidatePocContent("test-synced-funcs.yaml", []byte(content))
	if !res.Passed {
		t.Fatalf("expected synced CEL functions and set literals to pass, got errors: %#v", res.Errors)
	}
}

func TestValidatePocContent_PlaceholderValidation(t *testing.T) {
	t.Run("undefined placeholder fails", func(t *testing.T) {
		content := strings.TrimSpace(`
id: test-undef-placeholder
info:
  name: test undef placeholder
  author: tester
  severity: low
set:
  knownVar: randomLowercase(6)
rules:
  r0:
    request:
      method: GET
      path: /api?k={{knownVar}}&u={{missingVar}}
    expression: response.status == 200
expression: r0()
`) + "\n"

		res := ValidatePocContent("test-undef-placeholder.yaml", []byte(content))
		if res.Passed {
			t.Fatalf("expected failure for undefined placeholder {{missingVar}}, got passed")
		}
		found := false
		for _, e := range res.Errors {
			if strings.Contains(e.Message, "undefined placeholder variable '{{missingVar}}'") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected undefined placeholder error, got: %#v", res.Errors)
		}
	})

	t.Run("defined placeholders from set payloads extractors brute and builtins pass", func(t *testing.T) {
		content := strings.TrimSpace(`
id: test-valid-placeholders
info:
  name: test valid placeholders
  author: tester
  severity: info
set:
  s1: randomLowercase(4)
payloads:
  payloads:
    p1: '"val"'
rules:
  r0:
    brute:
      mode: pitchfork
      b1:
        - one
    request:
      method: POST
      path: /step1?s={{s1}}&p={{p1}}&b={{b1}}&id={{template_id}}
      headers:
        X-Host: "{{Host}}:{{Port}}"
        X-OOB: "{{oob.DNS}}"
        X-Boundary: "{{rboundary}}"
      body: "file={{rfilename}}&body={{rbody}}"
    expression: response.status == 200
    extractors:
      - name: extToken
        type: regex
        part: body
        regex: "token=([a-z]+)"
        group: "1"
    output:
      outVal: '"extracted"'
  r1:
    request:
      method: GET
      path: /step2?tok={{extToken}}&out={{outVal}}
    expression: response.status == 200
expression: r0() && r1()
`) + "\n"

		res := ValidatePocContent("test-valid-placeholders.yaml", []byte(content))
		if !res.Passed {
			t.Fatalf("expected valid placeholders to pass, got errors: %#v", res.Errors)
		}
	})
}

func TestValidatePocContent_ExistingAfrogPocs(t *testing.T) {
	pocsDir := filepath.Join("..", "..", "pocs", "afrog-pocs")
	if _, err := os.Stat(pocsDir); os.IsNotExist(err) {
		t.Skip("pocs/afrog-pocs directory not found")
	}

	// Pre-existing template defects caught by the stricter validator (real CEL syntax,
	// misspelled function, or undefined placeholder bugs in those templates).
	knownDefectiveTemplates := map[string]bool{
		"CVE-2023-35813.yaml":                     true,
		"panel-detect.yaml":                       true,
		"dahua-icc-servicename-sql-inject.yaml":   true,
		"ecology-hrmcareerapplyperview-sqli.yaml": true,
		"ecology-uploadoperation-fileupload.yaml": true,
		"node-red-default-login.yaml":             true,
		"officeweb365-savedraw-fileupload.yaml":   true,
		"shikong-wms-savecrash-fileupload.yaml":   true,
		"tamronos-iptv-createuser.yaml":           true,
		"yapi-rce.yaml":                           true,
		"yonyou-ksoa-paybill-sqi.yaml":            true,
	}

	var total, unexpectedFails int
	err := filepath.Walk(pocsDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() || (!strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml")) {
			return nil
		}
		total++
		res := validateSinglePocFile(path)
		if !res.Passed {
			if knownDefectiveTemplates[filepath.Base(path)] {
				return nil
			}
			unexpectedFails++
			t.Errorf("unexpected validation failure in %s: %v", path, res.Errors)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk pocs failed: %v", err)
	}
	if total == 0 {
		t.Fatalf("expected to validate existing PoC templates, found 0")
	}
	t.Logf("Validated %d PoC templates, unexpected failures: %d", total, unexpectedFails)
}
