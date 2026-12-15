package report

import (
	"encoding/json"
	"testing"

	"github.com/zan8in/afrog/v3/pkg/poc"
	"github.com/zan8in/afrog/v3/pkg/proto"
	"github.com/zan8in/afrog/v3/pkg/result"
)

func TestJsonContentWithJsonAllToleratesMissingMessages(t *testing.T) {
	rst := &result.Result{
		PocInfo: &poc.Poc{Id: "missing-messages"},
		AllPocResult: []*result.PocResult{
			nil,
			{},
			{ResultRequest: &proto.Request{Raw: []byte("GET / HTTP/1.1\r\n")}},
			{ResultResponse: &proto.Response{Raw: []byte("HTTP/1.1 200 OK\r\n")}},
			{
				ResultRequest:  &proto.Request{Raw: []byte("request")},
				ResultResponse: &proto.Response{Raw: []byte("response")},
			},
		},
	}

	jr := &JsonReport{Result: rst, JsonAll: true}
	got := jr.JsonContent()
	if got == nil {
		t.Fatal("JsonContent returned nil")
	}
	if len(got.PocResult) != 4 {
		t.Fatalf("PocResult length = %d, want 4 (nil step skipped)", len(got.PocResult))
	}
	if got.PocResult[1].Request != "GET / HTTP/1.1\r\n" {
		t.Fatalf("request-only result = %#v", got.PocResult[1])
	}
	if got.PocResult[2].Response != "HTTP/1.1 200 OK\r\n" {
		t.Fatalf("response-only result = %#v", got.PocResult[2])
	}
	if got.PocResult[3].Request != "request" || got.PocResult[3].Response != "response" {
		t.Fatalf("complete result = %#v", got.PocResult[3])
	}
	if _, err := json.Marshal(got); err != nil {
		t.Fatalf("marshal JSON result: %v", err)
	}
}
