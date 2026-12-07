package glink

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const maxBFFRequestBodyBytes int64 = 1 << 20 // 1 MiB

// Mount registers all /api/glink/* endpoints on a Laravel for Go *routing.Router.
func Mount(router *routing.Router, svc *Service) {
	if router == nil || svc == nil {
		return
	}
	h := web.WrapHandler(svc.Handler())
	g := router.Prefix(svc.BasePath())

	g.Get("/status", h).Name("glink.status")
	g.Get("/changelogs", h).Name("glink.changelogs.index")
	g.Post("/changelogs/seen", h).Name("glink.changelogs.seen")
	g.Post("/changelogs/read", h).Name("glink.changelogs.read")
	g.Delete("/changelogs/read", h).Name("glink.changelogs.unread")
	g.Post("/changelogs/unread", h).Name("glink.changelogs.unread.post")
	g.Get("/requests", h).Name("glink.requests.index")
	g.Post("/requests", h).Name("glink.requests.create")
	g.Get("/requests/{id}", h).Name("glink.requests.show")
	g.Post("/requests/{id}/read", h).Name("glink.requests.read")
	g.Delete("/requests/{id}/read", h).Name("glink.requests.unread")
	g.Post("/requests/{id}/unread", h).Name("glink.requests.unread.post")
	g.Post("/requests/{id}/comments", h).Name("glink.requests.comments.create")
	g.Post("/requests/{id}/close", h).Name("glink.requests.close")
	g.Post("/requests/{id}/reopen", h).Name("glink.requests.reopen")
	g.Post("/uploads", h).Name("glink.uploads.create")
	g.Post("/verify/start", h).Name("glink.verify.start")
	g.Post("/verify/confirm", h).Name("glink.verify.confirm")
	g.Get("/account/connect", h).Name("glink.account.connect")
	g.Get("/account/callback", h).Name("glink.account.callback")
	g.Delete("/account", h).Name("glink.account.disconnect")
	g.Post("/account/claim-handoff", h).Name("glink.account.claim_handoff")
	g.Post("/account/claim/preview", h).Name("glink.account.claim_preview")
	g.Post("/account/claim/confirm", h).Name("glink.account.claim_confirm")
	g.Get("/embed-url", h).Name("glink.embed_url")
}

// Handler returns a standard net/http.Handler serving all /api/glink/* endpoints.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(s.ServeHTTP)
}

// ServeHTTP dispatches all /api/glink/* endpoints.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil {
		writeBFFError(w, NewError(http.StatusServiceUnavailable, "GLINK_UNAVAILABLE", "Glink service is not initialized"))
		return
	}

	subpath := extractSubpath(r.URL.Path, s.cfg.BasePath)

	switch {
	case subpath == "/status":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleStatus(w, r)

	case subpath == "/changelogs":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleListChangelogs(w, r)

	case subpath == "/changelogs/seen":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleChangelogsSeen(w, r)

	case subpath == "/changelogs/read":
		switch r.Method {
		case http.MethodPost:
			s.handleChangelogsRead(w, r)
		case http.MethodDelete:
			s.handleChangelogsUnread(w, r)
		default:
			w.Header().Set("Allow", "POST, DELETE")
			writeBFFError(w, NewError(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed"))
		}

	case subpath == "/changelogs/unread":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleChangelogsUnread(w, r)

	case subpath == "/requests":
		switch r.Method {
		case http.MethodGet:
			s.handleListRequests(w, r)
		case http.MethodPost:
			s.handleCreateRequest(w, r)
		default:
			w.Header().Set("Allow", "GET, POST")
			writeBFFError(w, NewError(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed"))
		}

	case strings.HasPrefix(subpath, "/requests/"):
		s.dispatchRequestSubroute(w, r, strings.TrimPrefix(subpath, "/requests/"))

	case subpath == "/uploads":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleCreateUpload(w, r)

	case subpath == "/verify/start":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleVerifyStart(w, r)

	case subpath == "/verify/confirm":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleVerifyConfirm(w, r)

	case subpath == "/account/connect":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleAccountConnect(w, r)

	case subpath == "/account/callback":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleAccountCallback(w, r)

	case subpath == "/account":
		if !requireMethod(w, r, http.MethodDelete) {
			return
		}
		s.handleAccountDisconnect(w, r)

	case subpath == "/account/claim-handoff":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleClaimHandoff(w, r)

	case subpath == "/account/claim/preview":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleClaimPreview(w, r)

	case subpath == "/account/claim/confirm":
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		s.handleClaimConfirm(w, r)

	case subpath == "/embed-url":
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleEmbedURL(w, r)

	default:
		writeBFFError(w, NewError(http.StatusNotFound, "NOT_FOUND", "Endpoint not found"))
	}
}

func (s *Service) dispatchRequestSubroute(w http.ResponseWriter, r *http.Request, tail string) {
	parts := strings.Split(tail, "/")
	if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
		writeBFFError(w, NewError(http.StatusNotFound, "NOT_FOUND", "Endpoint not found"))
		return
	}
	id, err := url.PathUnescape(parts[0])
	if err != nil {
		writeBFFError(w, NewError(http.StatusBadRequest, "INVALID_REQUEST_ID", "Invalid request id"))
		return
	}
	if err := validateRequestID(id); err != nil {
		writeBFFError(w, err)
		return
	}

	if len(parts) == 1 {
		if !requireMethod(w, r, http.MethodGet) {
			return
		}
		s.handleGetThread(w, r, id)
		return
	}

	if len(parts) == 2 {
		switch parts[1] {
		case "read":
			switch r.Method {
			case http.MethodPost:
				s.handleRequestMarkRead(w, r, id)
			case http.MethodDelete:
				s.handleRequestMarkUnread(w, r, id)
			default:
				w.Header().Set("Allow", "POST, DELETE")
				writeBFFError(w, NewError(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed"))
			}
		case "unread":
			if !requireMethod(w, r, http.MethodPost) {
				return
			}
			s.handleRequestMarkUnread(w, r, id)
		case "comments":
			if !requireMethod(w, r, http.MethodPost) {
				return
			}
			s.handleCreateComment(w, r, id)
		case "close":
			if !requireMethod(w, r, http.MethodPost) {
				return
			}
			s.handleCloseRequest(w, r, id)
		case "reopen":
			if !requireMethod(w, r, http.MethodPost) {
				return
			}
			s.handleReopenRequest(w, r, id)
		default:
			writeBFFError(w, NewError(http.StatusNotFound, "NOT_FOUND", "Endpoint not found"))
		}
		return
	}

	writeBFFError(w, NewError(http.StatusNotFound, "NOT_FOUND", "Endpoint not found"))
}

func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (*Caller, bool) {
	if !s.checkCSRF(w, r) {
		return nil, false
	}
	if s.cfg.ResolveIdentity == nil {
		writeBFFError(w, NewError(http.StatusInternalServerError, "IDENTITY_RESOLVER_UNCONFIGURED", "IdentityResolver is not configured"))
		return nil, false
	}
	caller, err := s.cfg.ResolveIdentity(r)
	if err != nil {
		writeBFFError(w, err)
		return nil, false
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		writeBFFError(w, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required"))
		return nil, false
	}
	return caller, true
}

func (s *Service) checkCSRF(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.DisableCSRFCheck {
		return true
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}

	hasXRW := strings.TrimSpace(r.Header.Get("X-Requested-With")) != ""
	hasJSON := isJSONContentType(r.Header.Get("Content-Type"))
	if !hasXRW && !hasJSON {
		writeBFFError(w, NewError(http.StatusForbidden, "CSRF_REJECTED", "Mutating requests must include X-Requested-With or Content-Type: application/json"))
		return false
	}

	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			writeBFFError(w, NewError(http.StatusForbidden, "CSRF_REJECTED", "Cross-site mutating request rejected"))
			return false
		}
	}

	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && s.cfg.PublicBaseURL != "" {
		if !originsEqual(origin, s.cfg.PublicBaseURL) {
			writeBFFError(w, NewError(http.StatusForbidden, "CSRF_REJECTED", "Origin mismatch"))
			return false
		}
	}
	return true
}

func isJSONContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "application/json" {
		return true
	}
	if strings.HasPrefix(ct, "application/json;") {
		return true
	}
	return false
}

func originsEqual(rawOrigin, rawBase string) bool {
	o, err := url.Parse(rawOrigin)
	if err != nil || o.Scheme == "" || o.Host == "" {
		return false
	}
	b, err := url.Parse(rawBase)
	if err != nil || b.Scheme == "" || b.Host == "" {
		return false
	}
	return strings.EqualFold(o.Scheme, b.Scheme) && strings.EqualFold(o.Host, b.Host)
}

func (s *Service) handleStatus(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	resp, err := s.GetStatus(r.Context(), caller)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleListChangelogs(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	limit := defaultChangelogFetchLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			writeBFFError(w, NewError(http.StatusBadRequest, "INVALID_LIMIT", "limit must be an integer"))
			return
		}
		if n < 1 {
			n = 1
		}
		if n > 100 {
			n = 100
		}
		limit = n
	}
	resp, err := s.ListChangelogs(r.Context(), caller, limit)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

type idsBody struct {
	IDs []string `json:"ids"`
}

func (s *Service) handleChangelogsSeen(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body idsBody
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	count, err := s.MarkChangelogsSeen(r.Context(), caller, body.IDs)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, map[string]any{"ok": true, "count": count})
}

func (s *Service) handleChangelogsRead(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body idsBody
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	count, err := s.MarkChangelogsRead(r.Context(), caller, body.IDs)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, map[string]any{"ok": true, "count": count})
}

func (s *Service) handleChangelogsUnread(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body idsBody
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	count, err := s.MarkChangelogsUnread(r.Context(), caller, body.IDs)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, map[string]any{"ok": true, "count": count})
}

func (s *Service) handleListRequests(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	resp, err := s.ListRequests(r.Context(), caller, r.URL.Query().Get("status"))
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleCreateRequest(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body SubmitRequestInput
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	created, err := s.CreateRequest(r.Context(), caller, body)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusCreated, created)
}

func (s *Service) handleGetThread(w http.ResponseWriter, r *http.Request, id string) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	// GET requests never mutate read state; clients must call POST /requests/{id}/read.
	resp, err := s.GetThread(r.Context(), caller, id, false)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleRequestMarkRead(w http.ResponseWriter, r *http.Request, id string) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if err := s.MarkRequestRead(r.Context(), caller, id); err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleRequestMarkUnread(w http.ResponseWriter, r *http.Request, id string) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if err := s.MarkRequestUnread(r.Context(), caller, id); err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleCreateComment(w http.ResponseWriter, r *http.Request, id string) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body PostCommentInput
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	comment, err := s.CreateComment(r.Context(), caller, id, body)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusCreated, comment)
}

func (s *Service) handleCloseRequest(w http.ResponseWriter, r *http.Request, id string) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	resp, err := s.CloseRequest(r.Context(), caller, id)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleReopenRequest(w http.ResponseWriter, r *http.Request, id string) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	resp, err := s.ReopenRequest(r.Context(), caller, id)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleCreateUpload(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body RequestUploadInput
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	resp, err := s.CreateUpload(r.Context(), caller, body)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleVerifyStart(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	resp, err := s.VerifyStart(r.Context(), caller)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleVerifyConfirm(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body struct {
		ChallengeID string `json:"challengeId"`
		Code        string `json:"code"`
	}
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	resp, err := s.VerifyConfirm(r.Context(), caller, body.ChallengeID, body.Code)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleAccountConnect(w http.ResponseWriter, r *http.Request) {
	if err := s.requireEnabled(); err != nil {
		writeBFFError(w, err)
		return
	}
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if s.crypto == nil {
		writeBFFError(w, NewError(http.StatusServiceUnavailable, "ENCRYPTION_UNCONFIGURED", "Glink encryption secret is not configured"))
		return
	}
	if s.cfg.ProjectID == "" {
		writeBFFError(w, NewError(http.StatusServiceUnavailable, "PROJECT_ID_UNCONFIGURED", "Glink ProjectID is required for OAuth"))
		return
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		writeBFFError(w, err)
		return
	}
	state, err := GenerateStateToken()
	if err != nil {
		writeBFFError(w, err)
		return
	}

	popup := parseBoolParam(r.URL.Query().Get("popup"))
	returnTo := SafeReturnTo(r.URL.Query().Get("returnTo"))
	redirectURI := s.callbackURL(r)

	sealed, err := s.crypto.SealOAuthState(OAuthStatePayload{
		State:        state,
		CodeVerifier: verifier,
		OwnerID:      caller.UserID,
		RedirectURI:  redirectURI,
		ReturnTo:     returnTo,
		Popup:        popup,
		Exp:          s.now().UTC().Add(oauthStateTTL).Unix(),
	})
	if err != nil {
		writeBFFError(w, err)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.OAuthCookieName,
		Value:    sealed,
		Path:     s.cfg.BasePath + "/account",
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(oauthStateTTL.Seconds()),
	})

	q := url.Values{}
	q.Set("client_id", s.cfg.ProjectID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("scope", "reporter:write")
	if claimTok := strings.TrimSpace(r.URL.Query().Get("claimToken")); claimTok != "" {
		q.Set("claim_token", claimTok)
	}

	authorizeURL := s.cfg.BaseURL + "/api/external/oauth/authorize?" + q.Encode()
	w.Header().Set("Cache-Control", "private, no-store")
	http.Redirect(w, r, authorizeURL, http.StatusFound)
}

func (s *Service) handleAccountCallback(w http.ResponseWriter, r *http.Request) {
	if err := s.requireEnabled(); err != nil {
		writeBFFError(w, err)
		return
	}
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if s.crypto == nil {
		writeBFFError(w, NewError(http.StatusServiceUnavailable, "ENCRYPTION_UNCONFIGURED", "Glink encryption secret is not configured"))
		return
	}

	// Always clear the OAuth state cookie so state is strictly single-use.
	clearCookie := &http.Cookie{
		Name:     s.cfg.OAuthCookieName,
		Value:    "",
		Path:     s.cfg.BasePath + "/account",
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	}
	http.SetCookie(w, clearCookie)

	queryPopup := parseBoolParam(r.URL.Query().Get("popup"))

	cookie, err := r.Cookie(s.cfg.OAuthCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		writeOAuthCallbackError(w, queryPopup, http.StatusBadRequest, "MISSING_OAUTH_STATE", "Missing OAuth state cookie")
		return
	}

	now := s.now().UTC()
	payload, err := s.crypto.OpenOAuthStateAt(cookie.Value, now)
	if err != nil {
		writeOAuthCallbackError(w, queryPopup, http.StatusBadRequest, "INVALID_OAUTH_STATE", "Invalid or expired OAuth state cookie")
		return
	}
	isPopup := payload.Popup || queryPopup

	// Login-CSRF protection: verify the authenticated host caller finishing OAuth
	// is the exact same user who initiated /account/connect.
	if !ConstantTimeEqual(payload.OwnerID, caller.UserID) {
		writeOAuthCallbackError(w, isPopup, http.StatusForbidden, "LOGIN_CSRF_MISMATCH", "OAuth callback user does not match initiator")
		return
	}

	if oauthErr := strings.TrimSpace(r.URL.Query().Get("error")); oauthErr != "" {
		desc := strings.TrimSpace(r.URL.Query().Get("error_description"))
		if desc == "" {
			desc = oauthErr
		}
		writeOAuthCallbackError(w, isPopup, http.StatusBadRequest, "OAUTH_DENIED", desc)
		return
	}

	queryState := strings.TrimSpace(r.URL.Query().Get("state"))
	if queryState == "" || !ConstantTimeEqual(payload.State, queryState) {
		writeOAuthCallbackError(w, isPopup, http.StatusBadRequest, "OAUTH_STATE_MISMATCH", "OAuth state mismatch")
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		writeOAuthCallbackError(w, isPopup, http.StatusBadRequest, "MISSING_OAUTH_CODE", "Missing authorization code")
		return
	}

	redirectURI := payload.RedirectURI
	if redirectURI == "" {
		redirectURI = s.callbackURL(r)
	}

	tokResp, err := s.client.ExchangeOAuthToken(r.Context(), OAuthTokenRequest{
		GrantType:    "authorization_code",
		Code:         code,
		CodeVerifier: payload.CodeVerifier,
		RedirectURI:  redirectURI,
	})
	if err != nil {
		var ge *GlinkError
		if errors.As(err, &ge) {
			writeOAuthCallbackError(w, isPopup, ge.Status, ge.Code, ge.Message)
			return
		}
		writeOAuthCallbackError(w, isPopup, http.StatusBadGateway, "OAUTH_EXCHANGE_FAILED", "Failed to complete Glink OAuth exchange")
		return
	}

	accessEnc, err := s.crypto.EncryptOAuthToken(caller.UserID, tokResp.AccessToken)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	refreshEnc, err := s.crypto.EncryptOAuthToken(caller.UserID, tokResp.RefreshToken)
	if err != nil {
		writeBFFError(w, err)
		return
	}

	expiresIn := tokResp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}

	avatarURL := ""
	if tokResp.User.AvatarURL != nil {
		avatarURL = *tokResp.User.AvatarURL
	}

	link := AccountLink{
		OwnerID:         caller.UserID,
		GlinkUserID:     tokResp.User.ID,
		GlinkUsername:   tokResp.User.Username,
		GlinkName:       tokResp.User.Name,
		GlinkEmail:      normalizeEmail(tokResp.User.Email),
		GlinkAvatarURL:  avatarURL,
		AccessTokenEnc:  accessEnc,
		RefreshTokenEnc: refreshEnc,
		TokenExpiresAt:  now.Add(time.Duration(expiresIn) * time.Second),
		LinkedAt:        now,
		UpdatedAt:       now,
	}
	if err := s.store.UpsertAccountLink(r.Context(), link); err != nil {
		writeBFFError(w, err)
		return
	}

	if payload.Popup {
		writeOAuthPopupHTML(w, http.StatusOK, true, "")
		return
	}

	dest := SafeReturnTo(payload.ReturnTo)
	if dest == "" {
		dest = "/"
	}
	w.Header().Set("Cache-Control", "private, no-store")
	http.Redirect(w, r, dest, http.StatusFound)
}

func (s *Service) handleAccountDisconnect(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if err := s.UnlinkAccount(r.Context(), caller); err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleClaimHandoff(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	resp, err := s.CreateClaimHandoff(r.Context(), caller)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleClaimPreview(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body struct {
		HandoffToken string `json:"handoffToken"`
	}
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	resp, err := s.PreviewClaim(r.Context(), caller, body.HandoffToken)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleClaimConfirm(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body ClaimConfirmInput
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	resp, err := s.ConfirmClaim(r.Context(), caller, body)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleEmbedURL(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	opts := EmbedOptions{
		Kind:            EmbedKind(strings.TrimSpace(q.Get("kind"))),
		Theme:           q.Get("theme"),
		BackgroundColor: q.Get("backgroundColor"),
		ActivationID:    q.Get("activationId"),
		Slug:            q.Get("slug"),
		Version:         q.Get("version"),
		VersionFrom:     q.Get("versionFrom"),
		VersionTo:       q.Get("versionTo"),
		ContentOnly:     parseBoolParam(q.Get("contentOnly")),
	}
	if opts.BackgroundColor == "" {
		opts.BackgroundColor = q.Get("bg")
	}

	mintSession := true
	if raw := strings.TrimSpace(q.Get("authenticated")); raw != "" {
		mintSession = parseBoolParam(raw)
	} else if raw := strings.TrimSpace(q.Get("mintSession")); raw != "" {
		mintSession = parseBoolParam(raw)
	}

	resp, err := s.GetEmbedURL(r.Context(), caller, opts, mintSession)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) callbackURL(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL + s.cfg.BasePath + "/account/callback"
	}
	scheme := "http"
	if s.isSecureRequest(r) {
		scheme = "https"
	}
	host := r.Host
	if s.cfg.TrustProxyHeaders {
		if fwdHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fwdHost != "" {
			if idx := strings.IndexByte(fwdHost, ','); idx >= 0 {
				fwdHost = strings.TrimSpace(fwdHost[:idx])
			}
			if fwdHost != "" {
				host = fwdHost
			}
		}
	}
	return scheme + "://" + host + s.cfg.BasePath + "/account/callback"
}

func (s *Service) isSecureRequest(r *http.Request) bool {
	if s.cfg.SecureCookies {
		return true
	}
	if s.cfg.PublicBaseURL != "" && strings.HasPrefix(strings.ToLower(s.cfg.PublicBaseURL), "https://") {
		return true
	}
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if s.cfg.TrustProxyHeaders {
		proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
		if idx := strings.IndexByte(proto, ','); idx >= 0 {
			proto = strings.TrimSpace(proto[:idx])
		}
		return strings.EqualFold(proto, "https")
	}
	return false
}

func extractSubpath(reqPath, basePath string) string {
	p := reqPath
	if basePath != "" && basePath != "/" {
		if p == basePath {
			return "/"
		}
		if strings.HasPrefix(p, basePath+"/") {
			p = strings.TrimPrefix(p, basePath)
		}
	}
	if p == "" {
		return "/"
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		w.Header().Set("Allow", method)
		writeBFFError(w, NewError(http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed"))
		return false
	}
	return true
}

func parseBoolParam(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func decodeBFFJSON(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return nil
	}
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBFFRequestBodyBytes))
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return NewError(http.StatusBadRequest, "INVALID_JSON", "Invalid JSON request body")
	}
	return nil
}

func writeBFFJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeBFFError(w http.ResponseWriter, err error) {
	var ge *GlinkError
	if errors.As(err, &ge) {
		status := ge.Status
		if status < 400 || status > 599 {
			status = http.StatusInternalServerError
		}
		writeBFFJSON(w, status, ge)
		return
	}
	writeBFFJSON(w, http.StatusInternalServerError, &GlinkError{
		Status:  http.StatusInternalServerError,
		Code:    "INTERNAL_SERVER_ERROR",
		Message: "Internal server error",
	})
}

func writeOAuthCallbackError(w http.ResponseWriter, popup bool, status int, code, msg string) {
	if popup {
		writeOAuthPopupHTML(w, status, false, msg)
		return
	}
	writeBFFError(w, NewError(status, code, msg))
}

var popupJSONEscaper = strings.NewReplacer(
	"<", `\u003c`,
	"\u2028", `\u2028`,
	"\u2029", `\u2029`,
)

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func writeOAuthPopupHTML(w http.ResponseWriter, status int, ok bool, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'")
	w.WriteHeader(status)

	payload := map[string]any{
		"type": "glink:oauth",
		"ok":   ok,
	}
	if !ok {
		if trimmed := truncateRunes(strings.TrimSpace(errMsg), 200); trimmed != "" {
			payload["error"] = trimmed
		}
	}
	encoded, _ := json.Marshal(payload)
	safeJSON := popupJSONEscaper.Replace(string(encoded))

	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><title>Glink</title></head><body><script>
(function () {
  var payload = %s;
  try {
    if (typeof BroadcastChannel !== "undefined") {
      var bc = new BroadcastChannel("glink:oauth");
      bc.postMessage(payload);
      bc.close();
    }
  } catch (_) {}
  try {
    if (window.opener) {
      window.opener.postMessage(payload, window.location.origin);
    }
  } finally {
    window.close();
  }
})();
</script></body></html>`, safeJSON)
}
