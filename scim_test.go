package klock

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/klock-id/klock-go/client"
)

func TestClientSCIMAdminSurface(t *testing.T) {
	type call struct {
		method string
		path   string
		sdk    string
		body   map[string]any
	}
	var calls []call
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record := call{method: r.Method, path: r.URL.Path, sdk: r.Header.Get("X-Klock-SDK")}
		if r.Body != nil {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read body: %v", err)
			} else if len(raw) > 0 {
				if err := json.Unmarshal(raw, &record.body); err != nil {
					t.Errorf("decode body %q: %v", raw, err)
				}
			}
		}
		calls = append(calls, record)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`[]`))
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			_, _ = w.Write([]byte(`{"secret":"klk_scim_once","token":{"id":"` + uuid.NewString() + `","name":"Okta","prefix":"klk_scim"}}`))
		}
	}))
	defer server.Close()

	admin, err := client.NewClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	groupID := client.ResourceID(uuid.New())
	tokenID := client.ResourceID(uuid.New())

	if resp, err := admin.ListScimTokens(ctx); err != nil {
		t.Fatalf("list tokens: %v", err)
	} else {
		resp.Body.Close()
	}
	if resp, err := admin.CreateScimToken(ctx, client.ScimTokenInput{Name: "Okta"}); err != nil {
		t.Fatalf("create token: %v", err)
	} else {
		resp.Body.Close()
	}
	if resp, err := admin.ListScimGroups(ctx); err != nil {
		t.Fatalf("list groups: %v", err)
	} else {
		resp.Body.Close()
	}
	if resp, err := admin.UpdateScimGroupMapping(ctx, groupID, client.ScimGroupMappingInput{}); err != nil {
		t.Fatalf("update mapping: %v", err)
	} else {
		resp.Body.Close()
	}
	if resp, err := admin.RevokeScimToken(ctx, tokenID); err != nil {
		t.Fatalf("revoke token: %v", err)
	} else {
		resp.Body.Close()
	}

	want := []call{
		{method: http.MethodGet, path: "/api/v1/admin/scim/tokens", sdk: "klock-go/0.4.2"},
		{method: http.MethodPost, path: "/api/v1/admin/scim/tokens", sdk: "klock-go/0.4.2", body: map[string]any{"name": "Okta"}},
		{method: http.MethodGet, path: "/api/v1/admin/scim/groups", sdk: "klock-go/0.4.2"},
		{method: http.MethodPut, path: "/api/v1/admin/scim/groups/" + groupID.String(), sdk: "klock-go/0.4.2", body: map[string]any{}},
		{method: http.MethodDelete, path: "/api/v1/admin/scim/tokens/" + tokenID.String(), sdk: "klock-go/0.4.2"},
	}
	if len(calls) != len(want) {
		t.Fatalf("calls = %+v", calls)
	}
	for i := range want {
		if calls[i].method != want[i].method || calls[i].path != want[i].path || calls[i].sdk != want[i].sdk {
			t.Errorf("call %d = %+v, want %+v", i, calls[i], want[i])
		}
		if len(want[i].body) > 0 {
			if calls[i].body["name"] != want[i].body["name"] {
				t.Errorf("call %d body = %+v, want %+v", i, calls[i].body, want[i].body)
			}
		}
	}
}
