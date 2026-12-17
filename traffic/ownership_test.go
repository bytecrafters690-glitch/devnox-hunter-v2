package traffic

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

func seedOwnedExchange(t *testing.T, tr *Traffic, owner *int64, rawURL, body string) string {
	t.Helper()
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             rawURL,
		Status:          200,
		ResponseHeaders: map[string]string{"content-type": "text/plain"},
		ResponseBody:    body,
		OwnerUserID:     owner,
	}); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, rawURL).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func ownedToolText(t *testing.T, tr *Traffic, owner *int64, name, input string) string {
	t.Helper()
	for _, tool := range tr.ToolsWithOwner(func(context.Context) *int64 { return owner }) {
		if tool.Name() != name {
			continue
		}
		res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	t.Fatalf("no tool %s", name)
	return ""
}

func TestOwnerScopedTrafficReads(t *testing.T) {
	tr, err := Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	one, two := int64(11), int64(22)
	oneID := seedOwnedExchange(t, tr, &one, "https://one.example/private", strings.Repeat("owner-one-secret-", 20000))
	twoID := seedOwnedExchange(t, tr, &two, "https://two.example/private", "owner-two-secret")
	globalID := seedOwnedExchange(t, tr, nil, "https://global.example/private", "global-secret")

	for _, tc := range []struct {
		owner *int64
		want  int
	}{{&one, 1}, {&two, 1}, {nil, 3}} {
		rows, total, err := tr.Page(PageQuery{OwnerUserID: tc.owner, RespMin: -1, RespMax: -1}, 0, 100)
		if err != nil || len(rows) != tc.want || total != tc.want {
			t.Fatalf("Page owner=%v: rows=%d total=%d err=%v, want %d", tc.owner, len(rows), total, err, tc.want)
		}
		count, err := tr.CountForOwner(tc.owner)
		if err != nil || count != tc.want {
			t.Fatalf("Count owner=%v: %d, %v", tc.owner, count, err)
		}
		hosts, err := tr.HostsForOwner(tc.owner)
		if err != nil || len(hosts) != tc.want {
			t.Fatalf("Hosts owner=%v: %+v, %v", tc.owner, hosts, err)
		}
		doc, meta, err := tr.ExportHAR(PageQuery{OwnerUserID: tc.owner, RespMin: -1, RespMax: -1}, HARExportOptions{})
		if err != nil || doc.Log == nil || len(doc.Log.Entries) != tc.want || meta.TotalMatched != tc.want {
			t.Fatalf("HAR owner=%v: entries=%d matched=%d err=%v", tc.owner, len(doc.Log.Entries), meta.TotalMatched, err)
		}
	}

	if _, _, err := tr.GetForOwner(oneID, &one); err != nil {
		t.Fatalf("owner detail: %v", err)
	}
	for _, id := range []string{twoID, globalID} {
		if _, _, err := tr.GetForOwner(id, &one); !errors.Is(err, ErrTrafficAccessDenied) {
			t.Fatalf("foreign detail %s: %v", id, err)
		}
	}
	if _, _, err := tr.GetForOwner(globalID, nil); err != nil {
		t.Fatalf("administrator detail: %v", err)
	}

	var hash string
	if err := tr.DB().QueryRow(`SELECT resp_blob FROM exchange_bodies WHERE id=?`, oneID).Scan(&hash); err != nil || hash == "" {
		t.Fatalf("large body did not spill: hash=%q err=%v", hash, err)
	}
	if data, _, err := tr.BlobRangeForOwner(hash, 0, 32, &one); err != nil || !strings.HasPrefix(string(data), "owner-one-secret-") {
		t.Fatalf("owner blob: %q, %v", data, err)
	}
	if _, _, err := tr.BlobRangeForOwner(hash, 0, 32, &two); !errors.Is(err, ErrTrafficAccessDenied) {
		t.Fatalf("foreign blob: %v", err)
	}

	if _, err := tr.DB().Exec(`INSERT INTO stream_messages(exchange_id,seq,ts,direction,kind,size,payload) VALUES(?,1,1,'s2c',1,6,'secret')`, twoID); err != nil {
		t.Fatal(err)
	}
	if msgs, total, err := tr.StreamMessagesForOwner(twoID, "", 0, 10, &two); err != nil || total != 1 || len(msgs) != 1 {
		t.Fatalf("owner stream: messages=%d total=%d err=%v", len(msgs), total, err)
	}
	if _, _, err := tr.StreamMessagesForOwner(twoID, "", 0, 10, &one); !errors.Is(err, ErrTrafficAccessDenied) {
		t.Fatalf("foreign stream: %v", err)
	}
	if _, _, err := tr.StreamInfoForOwner(twoID, &one); !errors.Is(err, ErrTrafficAccessDenied) {
		t.Fatalf("foreign stream info: %v", err)
	}

	if out := ownedToolText(t, tr, &one, "traffic_search", `{"host":"one.example"}`); !strings.Contains(out, oneID) || strings.Contains(out, twoID) {
		t.Fatalf("scoped tool search: %s", out)
	}
	if out := ownedToolText(t, tr, &one, "traffic_get", fmt.Sprintf(`{"id":%q}`, twoID)); !strings.Contains(out, ErrTrafficAccessDenied.Error()) {
		t.Fatalf("foreign tool detail: %s", out)
	}
	if out := ownedToolText(t, tr, &one, "traffic_blob", fmt.Sprintf(`{"hash":%q}`, hash)); !strings.Contains(out, "owner-one-secret-") {
		t.Fatalf("owner tool blob: %s", out)
	}
	if out := ownedToolText(t, tr, &one, "traffic_messages", fmt.Sprintf(`{"id":%q}`, twoID)); !strings.Contains(out, ErrTrafficAccessDenied.Error()) {
		t.Fatalf("foreign tool stream: %s", out)
	}
}

func TestScopedProxyCredentialsAttributeHTTPAndConnect(t *testing.T) {
	tr, _, _ := startProxy(t)
	one, two := int64(31), int64(32)
	oneURL := tr.ProxyAddrForOwner(&one)
	twoURL := tr.ProxyAddrForOwner(&two)
	unresolved := int64(-1)
	if got := tr.ProxyAddrForOwner(&unresolved); !strings.HasSuffix(got, "@127.0.0.1:0") {
		t.Fatalf("unresolved owner must fail closed: %q", got)
	}

	u, err := url.Parse(oneURL)
	if err != nil || u.User == nil {
		t.Fatalf("scoped proxy URL: %q, %v", oneURL, err)
	}
	token, _ := u.User.Password()
	for _, user := range []string{egress.ProxyOwnerUser, egress.PaceUser} {
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
		owner := tr.ownerFromProxyAuthorization(auth)
		if owner == nil || *owner != one {
			t.Fatalf("credential user=%s: owner=%v", user, owner)
		}
	}
	bad := "Basic " + base64.StdEncoding.EncodeToString([]byte(egress.ProxyOwnerUser+":wrong"))
	if owner := tr.ownerFromProxyAuthorization(bad); owner != nil {
		t.Fatalf("invalid credential attributed to %d", *owner)
	}

	var mu sync.Mutex
	var leaked []string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth := r.Header.Get("Proxy-Authorization"); auth != "" {
			mu.Lock()
			leaked = append(leaked, auth)
			mu.Unlock()
		}
		_, _ = w.Write([]byte("ok"))
	})
	plain := httptest.NewServer(handler)
	defer plain.Close()
	tlsTarget := httptest.NewTLSServer(handler)
	defer tlsTarget.Close()
	tlsURL := strings.Replace(tlsTarget.URL, "127.0.0.1", "localhost", 1)

	oneClient := proxyClient(t, tr, oneURL)
	twoClient := proxyClient(t, tr, twoURL)
	pacedClient := proxyClient(t, tr, egress.MarkProxyURL(oneURL))
	globalClient := proxyClient(t, tr, tr.ProxyAddr())
	get(t, oneClient, plain.URL+"/one")
	get(t, pacedClient, plain.URL+"/paced")
	get(t, twoClient, plain.URL+"/two")
	get(t, globalClient, plain.URL+"/global")
	get(t, twoClient, tlsURL+"/connect")

	for path, want := range map[string]sql.NullInt64{
		"/one": {Int64: one, Valid: true}, "/paced": {Int64: one, Valid: true},
		"/two": {Int64: two, Valid: true}, "/global": {}, "/connect": {Int64: two, Valid: true},
	} {
		var got sql.NullInt64
		if err := tr.DB().QueryRow(`SELECT owner_user_id FROM exchanges WHERE url LIKE ?`, "%"+path).Scan(&got); err != nil {
			t.Fatalf("recorded %s: %v", path, err)
		}
		if got != want {
			t.Fatalf("owner for %s = %+v, want %+v", path, got, want)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("proxy credentials reached targets: %v", leaked)
	}
}
