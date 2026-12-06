package capability

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIntegratedMutationOriginalPermitPreflightAndProjection(t *testing.T) {
	for _, mode := range []string{"patch", "create201", "delete", "deny", "forbidden-field", "foreign-parent", "missing", "wrong-response-parent", "wrong-response-id", "native400", "unexpected-status"} {
		t.Run(mode, func(t *testing.T) {
			method := "PATCH"
			if mode == "create201" {
				method = "POST"
			}
			if mode == "delete" {
				method = "DELETE"
			}
			c, fields, binding := pepMutationFixture(method)
			action := "object.mutate"
			c.Version = 1
			c.ActionID = &action
			c.Resource.ID.Format = "asciiToken"
			c.Request.FieldConstraints = fields
			c.Request.ScopeBinding = binding
			if method != "DELETE" {
				c.Request.ForwardHeaders = []string{"content-type"}
			}
			c.Response = responsePolicy{MaxBytes: 65536, ForwardHeaders: []string{"content-type"}, Redirects: "deny", ErrorStatuses: []int{400, 404}}
			c.OrganizationContext = "required"
			if method != "DELETE" {
				root := ""
				c.ResponseProjection = &responseProjectionPolicy{RecordPointer: &root, Fields: []string{"id", "name"}, InternalScopeField: "parent"}
			}
			var lookups, writes atomic.Int32
			body := ` {"name":"native"} `
			if method == "POST" {
				body = ` {"name":"native","parent":"aaaa"} `
			}
			if mode == "forbidden-field" {
				body = `{"parent":"bbbb"}`
			}
			if method == "DELETE" {
				body = ""
			}
			p, _, decisions := projectedReadHarness(t, c, pepMutationScope("aaaa", "bbbb"), mode != "deny", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == "GET" {
					lookups.Add(1)
					if r.URL.Path != "/metadata/zzzz" || r.URL.RawQuery != "fields=id%2Cparent" {
						t.Error("metadata scope substituted")
					}
					if mode == "missing" {
						w.WriteHeader(404)
						_, _ = w.Write([]byte(`{"native":"missing"}`))
						return
					}
					parent := "aaaa"
					if mode == "foreign-parent" {
						parent = "cccc"
					}
					_, _ = fmt.Fprintf(w, `{"id":"zzzz","parent":%q}`, parent)
					return
				}
				writes.Add(1)
				if method != "DELETE" && r.Header.Get("Content-Type") != "application/json" {
					t.Error("catalog-admitted JSON content type not preserved")
				}
				received, _ := io.ReadAll(r.Body)
				if string(received) != body {
					t.Error("original receipt-bound write bytes changed")
				}
				if method == "DELETE" {
					w.WriteHeader(204)
					return
				}
				if mode == "native400" {
					w.WriteHeader(400)
					_, _ = w.Write([]byte(`{"native":"bad write"}`))
					return
				}
				if mode == "unexpected-status" {
					w.WriteHeader(418)
					return
				}
				parent, identity := "aaaa", "zzzz"
				if mode == "wrong-response-parent" {
					parent = "bbbb"
				}
				if mode == "wrong-response-id" {
					identity = "yyyy"
				}
				if method == "POST" {
					w.WriteHeader(201)
				}
				_, _ = fmt.Fprintf(w, `{"id":%q,"parent":%q,"name":"native","private":"never-public"}`, identity, parent)
			})
			target := "/objects/zzzz"
			if method == "POST" {
				target = "/objects"
			}
			req := httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("X-Grant-Gateway-Key", "synthetic-gateway")
			req.Header.Set("X-Operable-Subject", "synthetic-user")
			req.Header.Set("X-Organization-ID", "synthetic-org")
			if method != "DELETE" {
				req.Header.Set("Content-Type", "application/json")
			}
			out := httptest.NewRecorder()
			p.Handler().ServeHTTP(out, req)
			expected := 200
			switch mode {
			case "create201":
				expected = 201
			case "delete":
				expected = 204
			case "deny", "foreign-parent":
				expected = 403
			case "forbidden-field":
				expected = 422
			case "missing":
				expected = 404
			case "native400":
				expected = 400
			case "wrong-response-parent", "wrong-response-id", "unexpected-status":
				expected = 502
			}
			if out.Code != expected || out.Header().Get("Cache-Control") != "no-store" || strings.Contains(out.Body.String(), "never-public") {
				t.Fatal(out.Code, out.Body.String())
			}
			switch mode {
			case "deny", "forbidden-field":
				if lookups.Load() != 0 || writes.Load() != 0 {
					t.Fatal("lookup/write before original permit")
				}
				if mode == "forbidden-field" && decisions.Load() != 0 {
					t.Fatal("invalid fields reached Grant")
				}
			case "foreign-parent", "missing":
				if lookups.Load() != 1 || writes.Load() != 0 {
					t.Fatal("preflight failure dispatched write")
				}
				if mode == "missing" && out.Body.String() != `{"native":"missing"}` {
					t.Fatal("native metadata404 changed")
				}
			default:
				if writes.Load() != 1 {
					t.Fatal("write retried or omitted", writes.Load())
				}
				if mode == "create201" && lookups.Load() != 0 {
					t.Fatal("body-bound create used lookup")
				}
				if mode != "create201" && lookups.Load() != 1 {
					t.Fatal("wrong preflight count")
				}
			}
			if (mode == "wrong-response-parent" || mode == "wrong-response-id" || mode == "unexpected-status") && !strings.Contains(out.Body.String(), "unknown_outcome") {
				t.Fatal("post-dispatch failure falsely known", out.Body.String())
			}
			if mode == "native400" && out.Body.String() != `{"native":"bad write"}` {
				t.Fatal("native final error rewritten")
			}
		})
	}
}
