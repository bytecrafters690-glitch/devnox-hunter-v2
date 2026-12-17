package traffic

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"

	"github.com/Autumn-27/artex/egress"
	actool "github.com/Autumn-27/norma/tool"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const scopedProxyUser = egress.ProxyOwnerUser

var ErrTrafficAccessDenied = errors.New("traffic not found")

func ownerValue(owner *int64) any {
	if owner == nil {
		return nil
	}
	return *owner
}

// ProxyAddrForOwner returns a per-member proxy URL. The random password is an
// opaque capability registered only in this process; clients cannot choose the
// owner recorded for their traffic.
func (t *Traffic) ProxyAddrForOwner(owner *int64) string {
	if owner == nil {
		if t == nil {
			return "http://artex:unscoped@127.0.0.1:0"
		}
		return t.ProxyAddr()
	}
	if *owner <= 0 {
		return "http://artex:unscoped@127.0.0.1:0"
	}
	base := t.ProxyAddr()
	t.ownerMu.Lock()
	defer t.ownerMu.Unlock()
	if t.ownerTokens == nil {
		t.ownerTokens = map[int64]string{}
		t.tokenOwners = map[string]int64{}
	}
	if token := t.ownerTokens[*owner]; token != "" {
		return scopedProxyURL(base, token)
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "http://artex:unscoped@127.0.0.1:0"
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	t.ownerTokens[*owner] = token
	t.tokenOwners[token] = *owner
	return scopedProxyURL(base, token)
}

func scopedProxyURL(base, token string) string {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "http://artex:unscoped@127.0.0.1:0"
	}
	u.User = url.UserPassword(scopedProxyUser, token)
	return u.String()
}

func (t *Traffic) ownerFromProxyAuthorization(value string) *int64 {
	if t == nil {
		return nil
	}
	scheme, encoded, ok := strings.Cut(strings.TrimSpace(value), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil
	}
	user, token, ok := strings.Cut(string(raw), ":")
	if !ok || (user != egress.ProxyOwnerUser && user != egress.PaceUser) {
		return nil
	}
	t.ownerMu.RLock()
	owner, ok := t.tokenOwners[token]
	t.ownerMu.RUnlock()
	if !ok {
		return nil
	}
	return &owner
}

func (s *sink) flowOwner(f *mproxy.Flow) *int64 {
	if s == nil || f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil {
		return nil
	}
	v, ok := s.owners.Load(f.ConnContext.ClientConn.Id)
	if !ok {
		return nil
	}
	owner, ok := v.(int64)
	if !ok {
		return nil
	}
	return &owner
}

func (t *Traffic) CanAccessExchange(id string, owner *int64) (bool, error) {
	if owner == nil {
		return true, nil
	}
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id=? AND owner_user_id=?`, id, *owner).Scan(&n)
	return n == 1, err
}

func (t *Traffic) GetForOwner(id string, owner *int64) (req, resp string, err error) {
	if ok, err := t.CanAccessExchange(id, owner); err != nil || !ok {
		return "", "", ErrTrafficAccessDenied
	}
	return t.Get(id)
}

func (t *Traffic) StreamMessagesForOwner(exchangeID, direction string, offset, limit int, owner *int64) ([]StreamMessage, int, error) {
	if ok, err := t.CanAccessExchange(exchangeID, owner); err != nil || !ok {
		return nil, 0, ErrTrafficAccessDenied
	}
	return t.StreamMessagesByDirection(exchangeID, direction, offset, limit)
}

func (t *Traffic) StreamInfoForOwner(exchangeID string, owner *int64) (count int, kind string, err error) {
	if ok, err := t.CanAccessExchange(exchangeID, owner); err != nil || !ok {
		return 0, "", ErrTrafficAccessDenied
	}
	return t.StreamInfo(exchangeID)
}

func (t *Traffic) RewriteInfoForOwner(id string, owner *int64) (bool, []int64, error) {
	if ok, err := t.CanAccessExchange(id, owner); err != nil || !ok {
		return false, nil, ErrTrafficAccessDenied
	}
	return t.RewriteInfo(id)
}

func (t *Traffic) canAccessBlob(hash string, owner *int64) (bool, error) {
	if owner == nil {
		return true, nil
	}
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM blob_refs r JOIN exchanges e ON e.id=r.exchange_id WHERE r.hash=? AND e.owner_user_id=?`, hash, *owner).Scan(&n)
	return n > 0, err
}

func (t *Traffic) BlobForOwner(hash string, owner *int64) (*os.File, int64, error) {
	if ok, err := t.canAccessBlob(hash, owner); err != nil || !ok {
		return nil, 0, ErrTrafficAccessDenied
	}
	return t.Blob(hash)
}

func (t *Traffic) BlobRangeForOwner(hash string, offset, length int64, owner *int64) ([]byte, int64, error) {
	f, size, err := t.BlobForOwner(hash, owner)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	offset, length, empty := clampBlobRange(offset, length, size)
	if empty {
		return nil, size, nil
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, size, err
	}
	return buf[:n], size, nil
}

func (t *Traffic) HostsForOwner(owner *int64) ([]HostCount, error) {
	if owner == nil {
		return t.Hosts()
	}
	rows, err := t.db.Query(`SELECT host,COUNT(*) AS n,MAX(ts) AS last FROM exchanges WHERE owner_user_id=? GROUP BY host ORDER BY last DESC`, *owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []HostCount{}
	for rows.Next() {
		var h HostCount
		var last int64
		if err := rows.Scan(&h.Host, &h.Count, &last); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (t *Traffic) CountForOwner(owner *int64) (int, error) {
	if owner == nil {
		return t.Count()
	}
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges WHERE owner_user_id=?`, *owner).Scan(&n)
	return n, err
}

// OwnerResolver is evaluated for every tool call, so a long-lived tool set can
// safely serve both member tasks and administrator conversations.
type OwnerResolver func(context.Context) *int64

func (t *Traffic) ToolsWithOwner(resolve OwnerResolver) []actool.CoreTool {
	return t.tools(resolve)
}

func (t *Traffic) Tools() []actool.CoreTool { return t.tools(nil) }

func (t *Traffic) toolOwner(ctx context.Context, resolve OwnerResolver) *int64 {
	if resolve == nil {
		return nil
	}
	return resolve(ctx)
}

func (t *Traffic) queryForOwner(host, contains, bodyContains string, page, limit int, owner *int64) ([]ExchangeMeta, error) {
	if owner == nil {
		return t.query(host, contains, bodyContains, page, limit)
	}
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE owner_user_id=?`
	args := []any{*owner}
	if host != "" {
		hostName, port, err := normalizeSearchHost(host)
		if err != nil {
			return nil, err
		}
		q += ` AND host=?`
		args = append(args, hostName)
		if port != "" {
			authority := net.JoinHostPort(hostName, port)
			q += ` AND (url LIKE ? OR url LIKE ? OR url LIKE ?)`
			args = append(args, "%://"+authority+"/%", "%://"+authority+"?%", "%://"+authority)
		}
	}
	if contains != "" {
		q += ` AND (url LIKE ? OR url_template LIKE ?)`
		args = append(args, "%"+contains+"%", "%"+contains+"%")
	}
	if b := strings.TrimSpace(bodyContains); b != "" {
		cond, arg, ok := t.ftsFilter(b)
		if !ok {
			if !t.fts {
				return nil, fmt.Errorf("the current instance has no full-text index; body search is unavailable")
			}
			return nil, fmt.Errorf("body search keyword needs at least %d characters", minTrigram)
		}
		q += ` AND ` + cond
		args = append(args, arg)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, limit, page*limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExchangeMeta{}
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
