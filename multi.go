package glink

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type mountedBasePathKey struct{}
type mountedProjectKey struct{}

type mountedProject struct {
	username    string
	projectSlug string
}

func withMountedBasePath(ctx context.Context, basePath string) context.Context {
	return context.WithValue(ctx, mountedBasePathKey{}, basePath)
}

func mountedBasePathFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(mountedBasePathKey{}).(string)
	return v
}

func withMountedProject(ctx context.Context, username, slug string) context.Context {
	return context.WithValue(ctx, mountedProjectKey{}, mountedProject{
		username:    username,
		projectSlug: slug,
	})
}

func mountedProjectFromContext(ctx context.Context) (string, string) {
	if ctx == nil {
		return "", ""
	}
	v, _ := ctx.Value(mountedProjectKey{}).(mountedProject)
	return v.username, v.projectSlug
}

var validMultiSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

func isValidMultiSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	return validMultiSegmentRe.MatchString(seg)
}

// MultiResolver resolves a per-project *Service for dynamic multi-app mounts
// serving /{prefix}/{username}/{slug}/*.
//
// Implementations sharing a single Store across multiple apps should configure
// Config.OwnerScope = username + "/" + slug + ":" on each resolved *Service so
// item states, account links, desktop sessions, desktop OAuth states, and
// upload quotas never collide across projects.
//
// Return (nil, nil) or a *GlinkError with Status 404 when no project matches.
type MultiResolver func(ctx context.Context, username, slug string) (*Service, error)

// NewMultiHandler creates a standard net/http.Handler that routes requests of
// the form /{prefix}/{username}/{slug}/{subpath...} to the *Service returned by
// resolver, stripping /{prefix}/{username}/{slug} cleanly and preserving the
// dynamic prefix for OAuth callback URLs and cookie paths.
func NewMultiHandler(prefix string, resolver MultiResolver) http.Handler {
	normPrefix := normalizeRoutePath(prefix, DefaultBasePath)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if resolver == nil {
			writeBFFError(w, NewError(http.StatusInternalServerError, "MULTI_RESOLVER_UNCONFIGURED", "MultiResolver is not configured"))
			return
		}

		tail := extractSubpath(r.URL.Path, normPrefix)
		trimmed := strings.TrimPrefix(tail, "/")
		parts := strings.SplitN(trimmed, "/", 3)
		if len(parts) < 3 || parts[2] == "" {
			writeBFFError(w, NewError(http.StatusNotFound, "NOT_FOUND", "Endpoint not found"))
			return
		}

		username, err := url.PathUnescape(parts[0])
		if err != nil || !isValidMultiSegment(username) {
			writeBFFError(w, NewError(http.StatusNotFound, "PROJECT_NOT_FOUND", "Glink project not found"))
			return
		}
		slug, err := url.PathUnescape(parts[1])
		if err != nil || !isValidMultiSegment(slug) {
			writeBFFError(w, NewError(http.StatusNotFound, "PROJECT_NOT_FOUND", "Glink project not found"))
			return
		}

		normUser := strings.ToLower(username)
		normSlug := strings.ToLower(slug)

		svc, err := resolver(r.Context(), normUser, normSlug)
		if err != nil {
			writeBFFError(w, err)
			return
		}
		if svc == nil {
			writeBFFError(w, NewError(http.StatusNotFound, "PROJECT_NOT_FOUND", "Glink project not found"))
			return
		}

		mountedPrefix := joinRoutePath(normPrefix, "/"+normUser+"/"+normSlug)
		ctx := withMountedBasePath(r.Context(), mountedPrefix)
		ctx = withMountedProject(ctx, normUser, normSlug)
		r2 := r.Clone(ctx)
		r2.URL.Path = joinRoutePath(mountedPrefix, "/"+parts[2])
		svc.ServeHTTP(w, r2)
	})
}

// MountMulti registers all Glink BFF and Desktop endpoints dynamically at
// /{prefix}/{username}/{slug}/* on a Laravel for Go *routing.Router.
func MountMulti(router *routing.Router, prefix string, resolver MultiResolver) {
	if router == nil || resolver == nil {
		return
	}
	normPrefix := normalizeRoutePath(prefix, DefaultBasePath)
	h := web.WrapHandler(NewMultiHandler(normPrefix, resolver))
	g := router.Prefix(joinRoutePath(normPrefix, "/{username}/{slug}"))
	mountBFFRoutes(g, h, "glink.multi.")
}

// BetterAuthSessionFunc extracts an authenticated host user from a
// laravel-go-betterauth session manager (or any compatible session lookup).
// Return ok=false and err=nil when no valid session is present (yields 401).
type BetterAuthSessionFunc func(ctx context.Context, r *http.Request) (userID, email, name string, emailVerified bool, ok bool, err error)

// NewBetterAuthIdentityResolver adapts a BetterAuth session lookup into a
// glink.IdentityResolver. Cookie-based sessions always have IsTokenAuth=false
// so full browser CSRF protection remains strictly enforced.
//
// Example with laravel-go-betterauth:
//
//	cfg.ResolveIdentity = glink.NewBetterAuthIdentityResolver(
//		func(ctx context.Context, r *http.Request) (string, string, string, bool, bool, error) {
//			sess, err := authManager.GetSessionFromRequest(ctx, r)
//			if err != nil || sess == nil {
//				return "", "", "", false, false, err
//			}
//			return sess.User.ID, sess.User.Email, sess.User.Name, sess.User.EmailVerified, true, nil
//		},
//	)
func NewBetterAuthIdentityResolver(lookup BetterAuthSessionFunc) IdentityResolver {
	return func(r *http.Request) (*Caller, error) {
		if lookup == nil {
			return nil, nil
		}
		userID, email, name, verified, ok, err := lookup(r.Context(), r)
		if err != nil || !ok || strings.TrimSpace(userID) == "" {
			return nil, err
		}
		return &Caller{
			UserID:        userID,
			Email:         email,
			Name:          name,
			EmailVerified: verified,
			IsTokenAuth:   false,
		}, nil
	}
}
