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

func TestValidateSinglePocFile_ArithmeticExpressionPocs(t *testing.T) {
	files := []string{
		filepath.Join("..", "..", "pocs", "afrog-pocs", "vulnerability", "yonyou-nc-uploadservlet-rce.yaml"),
		filepath.Join("..", "..", "pocs", "afrog-pocs", "vulnerability", "apache-ofbiz-xmlrpc-rce.yaml"),
		filepath.Join("..", "..", "pocs", "afrog-pocs", "CVE", "2023", "CVD-2023-3118.yaml"),
		filepath.Join("..", "..", "pocs", "afrog-pocs", "vulnerability", "hanwang-e-addvisitdeviceappointmentinfotest-fastjson-rce.yaml"),
	}

	for _, f := range files {
		if err := ValidateSinglePocFile(f); err != nil {
			t.Fatalf("ValidateSinglePocFile(%s) failed: %v", f, err)
		}

		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s failed: %v", f, err)
		}
		text := string(raw)
		if !strings.Contains(text, "expr {{rInt1}} + {{rInt2}} || set /a {{rInt1}}+{{rInt2}}") {
			t.Fatalf("%s missing expected cross-platform arithmetic header", f)
		}
		if !strings.Contains(text, "response.body.bcontains(bytes(string(rInt1 + rInt2)))") {
			t.Fatalf("%s missing expected arithmetic sum expression", f)
		}
	}
}
