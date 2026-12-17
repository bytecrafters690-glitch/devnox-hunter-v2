package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// sessionIdentity is the authenticated caller of a request: a local user row, or
// the legacy ARTEX administrator whose password lives in the global settings.
type sessionIdentity struct {
	ID          int64
	Username    string
	DisplayName string
	Role        string
	Legacy      bool // authenticated with the global settings password (uid-less token)
}

func (id sessionIdentity) isAdmin() bool { return id.Role == db.RoleAdmin }

// isMember reports whether the caller is a registered non-admin account.
func (id sessionIdentity) isMember() bool { return !id.Legacy && id.Role != db.RoleAdmin }

type identityCtxKey struct{}

func withIdentity(r *http.Request, id sessionIdentity) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), identityCtxKey{}, id))
}

// identityOf returns the identity requireAuth attached to r.
func identityOf(r *http.Request) (sessionIdentity, bool) {
	id, ok := r.Context().Value(identityCtxKey{}).(sessionIdentity)
	return id, ok
}

// adminOnly rejects any authenticated caller that is not an administrator.
// Registered behind requireAuth, so an unauthenticated request never reaches it.
func (s *Server) adminOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := identityOf(r)
		if !ok {
			writeErr(w, 401, "Unauthorized")
			return
		}
		if !id.isAdmin() {
			writeErr(w, 403, "administrator role required")
			return
		}
		h(w, r)
	}
}

var (
	taskPathRE    = regexp.MustCompile(`^/api/tasks/(\d+)(?:/|$)`)
	convPathRE    = regexp.MustCompile(`^/api/conversations/(\d+)(?:/|$)`)
	findingPathRE = regexp.MustCompile(`^/api/exploration/findings/(\d+)(?:/|$)`)
)

// memberScope blocks a member from reaching a task or conversation owned by
// someone else (legacy admin rows have no owner and stay admin-only). The list
// endpoints are filtered in their handlers; this guard covers every
// /api/tasks/{id}/... and /api/conversations/{id}/... route at once.
func (s *Server) memberScope(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := identityOf(r)
		if !ok || id.isAdmin() {
			h.ServeHTTP(w, r)
			return
		}
		if s.m == nil || s.m.pg == nil {
			writeErr(w, 503, errDataSourceUnavailable)
			return
		}
		p := r.URL.Path
		if m := taskPathRE.FindStringSubmatch(p); m != nil {
			n, err := strconv.ParseInt(m[1], 10, 64)
			if err == nil && n > 0 {
				owner, exists, err := s.m.pg.TaskOwner(n)
				if err != nil {
					writeErr(w, 503, errDataSourceUnavailable)
					return
				}
				if exists && (owner == nil || *owner != id.ID) {
					writeErr(w, 403, "you do not have access to this task")
					return
				}
			}
		}
		if m := convPathRE.FindStringSubmatch(p); m != nil {
			n, err := strconv.ParseInt(m[1], 10, 64)
			if err == nil && n > 0 {
				owner, exists, err := s.m.pg.ConversationOwner(n)
				if err != nil {
					writeErr(w, 503, errDataSourceUnavailable)
					return
				}
				if exists && (owner == nil || *owner != id.ID) {
					writeErr(w, 403, "you do not have access to this conversation")
					return
				}
			}
		}
		if m := findingPathRE.FindStringSubmatch(p); m != nil {
			n, err := strconv.ParseInt(m[1], 10, 64)
			if err == nil && n > 0 {
				f, ferr := s.m.pg.GetFinding(n)
				if ferr != nil {
					writeErr(w, 503, errDataSourceUnavailable)
					return
				}
				if f == nil {
					writeErr(w, 404, "finding not found")
					return
				}
				if f.TaskID == nil {
					writeErr(w, 403, "you do not have access to this finding")
					return
				}
				owner, exists, oerr := s.m.pg.TaskOwner(*f.TaskID)
				if oerr != nil {
					writeErr(w, 503, errDataSourceUnavailable)
					return
				}
				if !exists || owner == nil || *owner != id.ID {
					writeErr(w, 403, "you do not have access to this finding")
					return
				}
			}
		}
		// Query-parameter scope: a member may only ask about their own tasks.
		// Unknown ids pass through so endpoints keep their normal 404/empty
		// behaviour instead of leaking existence through a 403.
		for _, key := range []string{"task", "task_id"} {
			raw := r.URL.Query().Get(key)
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n <= 0 {
				continue
			}
			owner, exists, err := s.m.pg.TaskOwner(n)
			if err != nil {
				writeErr(w, 503, errDataSourceUnavailable)
				return
			}
			if exists && (owner == nil || *owner != id.ID) {
				writeErr(w, 403, "you do not have access to this task")
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// memberOwner returns the caller's user id when the caller is a registered
// member; nil for administrators (and the legacy account), which see everything.
func memberOwner(r *http.Request) *int64 {
	id, ok := identityOf(r)
	if !ok || !id.isMember() {
		return nil
	}
	uid := id.ID
	return &uid
}

// ownerIDOf is memberOwner collapsed to the 0 = "no filter" convention used by
// the db scoped queries.
func ownerIDOf(r *http.Request) int64 {
	if owner := memberOwner(r); owner != nil {
		return *owner
	}
	return 0
}

// profileOwner returns the cached owner of an llm_profiles row (nil = global).
// ok=false when the profile does not exist.
func (s *Server) profileOwner(id int64) (*int64, bool) {
	s.provCacheMu.Lock()
	if o, ok := s.provOwnerByProfile[id]; ok {
		s.provCacheMu.Unlock()
		return o, true
	}
	s.provCacheMu.Unlock()
	if s.m == nil || s.m.pg == nil {
		return nil, false
	}
	o, exists, err := s.m.pg.ProfileOwner(id)
	if err != nil || !exists {
		return nil, false
	}
	s.provCacheMu.Lock()
	if s.provOwnerByProfile == nil {
		s.provOwnerByProfile = map[int64]*int64{}
	}
	s.provOwnerByProfile[id] = o
	s.provCacheMu.Unlock()
	return o, true
}

// profileOwnedBy reports whether the profile belongs to the given member.
func (s *Server) profileOwnedBy(profileID, userID int64) bool {
	o, ok := s.profileOwner(profileID)
	return ok && o != nil && *o == userID
}

// profileUsableBy enforces the owner boundary at runtime: a member-owned task or
// conversation may only use that member's profiles, and a global (admin/legacy)
// one may only use global profiles.
func (s *Server) profileUsableBy(profileID int64, owner *int64) bool {
	po, ok := s.profileOwner(profileID)
	if !ok {
		return false
	}
	if owner == nil {
		return po == nil
	}
	return po != nil && *po == *owner
}

// memberTaskSet is the batch-handler counterpart of memberScope: admins get
// restricted=false (no filter), members get the set of live task ids they own.
func (s *Server) memberTaskSet(r *http.Request) (allowed map[int64]bool, restricted bool, err error) {
	ident, ok := identityOf(r)
	if !ok || ident.isAdmin() {
		return nil, false, nil
	}
	if s.m == nil || s.m.pg == nil {
		return nil, true, errors.New(errDataSourceUnavailable)
	}
	uid := ident.ID
	set, err := s.m.pg.OwnedTaskIDs(&uid)
	if err != nil {
		return nil, true, err
	}
	return set, true, nil
}

// requireOwnedFindings rejects a batch that names any finding outside the
// member's own tasks. Admin/legacy callers always pass.
func (s *Server) requireOwnedFindings(r *http.Request, ids []int64) error {
	owner := memberOwner(r)
	if owner == nil {
		return nil
	}
	if s.m == nil || s.m.pg == nil {
		return errors.New(errDataSourceUnavailable)
	}
	allowed, err := s.m.pg.OwnedFindingIDs(*owner, ids)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if !allowed[id] {
			return errFindingNotOwned
		}
	}
	return nil
}

var errFindingNotOwned = errors.New("you do not have access to these findings")

// memberOwnsArchive reports whether a member may act on the given archive.
// Administrators and the legacy account always may; a member may only act on an
// archive snapshotted from one of their own tasks.
func (s *Server) memberOwnsArchive(r *http.Request, a *db.TaskArchive) bool {
	ident, ok := identityOf(r)
	if !ok || !ident.isMember() {
		return true
	}
	return a != nil && a.OwnerUserID != nil && *a.OwnerUserID == ident.ID
}
