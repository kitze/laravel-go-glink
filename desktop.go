package glink

import (
	"context"
	"errors"
	"fmt"
	"html"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultDesktopSessionTTL is the default sliding lifetime for glk_desk_ sessions (30 days).
	DefaultDesktopSessionTTL = 30 * 24 * time.Hour
	// DefaultDesktopSessionMaxTTL is the default absolute maximum lifetime for
	// glk_desk_ sessions (90 days). Sliding touches never extend past this cap.
	DefaultDesktopSessionMaxTTL = 90 * 24 * time.Hour

	desktopOTPEmailCooldown       = 60 * time.Second
	desktopOTPEmailDailyWindow    = 24 * time.Hour
	desktopOTPEmailMaxPerDay      = 15
	desktopOTPIPWindow            = time.Hour
	desktopOTPIPMaxPerHour        = 10
	desktopOTPConfirmMaxFailures  = 5
	desktopOTPConfirmChallengeTTL = 30 * time.Minute
	desktopOTPConfirmIPWindow     = time.Hour
	desktopOTPConfirmIPMaxPerHour = 30
	desktopOTPLimiterMaxEntries   = 4096
	desktopSessionTouchInterval   = time.Hour
	maxDesktopDeviceNameRunes     = 100
	maxDesktopOAuthErrorRunes     = 120

	newsletterIPWindow          = 10 * time.Minute
	newsletterIPMaxPerWindow    = 10
	newsletterEmailCooldown     = 60 * time.Second
	newsletterEmailHourWindow   = time.Hour
	newsletterEmailMaxPerHour   = 5
	newsletterLimiterMaxEntries = 4096
)

var validDeepLinkSchemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]{0,31}$`)

var blockedDeepLinkSchemes = map[string]struct{}{
	"http":       {},
	"https":      {},
	"javascript": {},
	"data":       {},
	"vbscript":   {},
	"file":       {},
	"blob":       {},
	"about":      {},
	"mailto":     {},
	"tel":        {},
}

func isSafeDeepLinkScheme(scheme string) bool {
	if !validDeepLinkSchemeRe.MatchString(scheme) {
		return false
	}
	_, blocked := blockedDeepLinkSchemes[scheme]
	return !blocked
}

func isSafeDeepLinkURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return false
	}
	if !isSafeDeepLinkScheme(u.Scheme) {
		return false
	}
	return u.Host == "glink-connected" && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func isValidEmail(email string) bool {
	if len(email) < 3 || len(email) > 254 {
		return false
	}
	for i := 0; i < len(email); i++ {
		c := email[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	if strings.Count(email, "@") != 1 {
		return false
	}
	at := strings.IndexByte(email, '@')
	local, domain := email[:at], email[at+1:]
	if local == "" || len(local) > 64 || domain == "" || len(domain) > 253 {
		return false
	}
	if !strings.Contains(domain, ".") || strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	return true
}

func sanitizeControlChars(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func sanitizeDeviceName(raw string) string {
	return truncateRunes(sanitizeControlChars(raw), maxDesktopDeviceNameRunes)
}

func sanitizeDesktopOAuthError(msg string) string {
	clean := truncateRunes(sanitizeControlChars(msg), maxDesktopOAuthErrorRunes)
	if clean == "" {
		return "Failed to connect Glink account"
	}
	return clean
}

// canonicalOTPEmailKey canonicalizes Gmail / Googlemail dot and "+tag" aliases
// so attackers cannot bypass per-email OTP cooldowns or daily caps using
// victim+1@gmail.com or v.i.c.t.i.m@googlemail.com variants.
func canonicalOTPEmailKey(email string) string {
	norm := normalizeEmail(email)
	at := strings.IndexByte(norm, '@')
	if at <= 0 || at >= len(norm)-1 {
		return norm
	}
	local, domain := norm[:at], norm[at+1:]
	if domain == "gmail.com" || domain == "googlemail.com" {
		if plus := strings.IndexByte(local, '+'); plus >= 0 {
			local = local[:plus]
		}
		local = strings.ReplaceAll(local, ".", "")
		return local + "@gmail.com"
	}
	return norm
}

type challengeFailureEntry struct {
	count       int
	lastAttempt time.Time
}

// desktopOTPLimiter enforces local rate limits on desktop OTP endpoints before
// calling Glink upstream:
//   - POST /desktop/auth/start: 60s per-email cooldown, 15/day per-email cap
//     (with Gmail/Googlemail dot & +tag canonicalization), and 10/hr per-IP cap.
//   - POST /desktop/auth/confirm: max 5 failed attempts per challengeId (then
//     locked locally with 429 OTP_CHALLENGE_LOCKED) and 30/hr per-IP cap.
type desktopOTPLimiter struct {
	mu                  sync.Mutex
	emailLast           map[string]time.Time
	emailDaily          map[string][]time.Time
	ipTimestamps        map[string][]time.Time
	confirmIPTimestamps map[string][]time.Time
	challengeFailures   map[string]challengeFailureEntry
}

func newDesktopOTPLimiter() *desktopOTPLimiter {
	return &desktopOTPLimiter{
		emailLast:           make(map[string]time.Time),
		emailDaily:          make(map[string][]time.Time),
		ipTimestamps:        make(map[string][]time.Time),
		confirmIPTimestamps: make(map[string][]time.Time),
		challengeFailures:   make(map[string]challengeFailureEntry),
	}
}

func pruneTimestampMap(m map[string][]time.Time, cutoff time.Time) {
	for k, stamps := range m {
		kept := stamps[:0]
		for _, ts := range stamps {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(m, k)
		} else {
			m[k] = kept
		}
	}
}

func pruneTimestampsForKey(m map[string][]time.Time, key string, cutoff time.Time) []time.Time {
	stamps := m[key]
	kept := stamps[:0]
	for _, ts := range stamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(m, key)
	} else {
		m[key] = kept
	}
	return kept
}

func (l *desktopOTPLimiter) allowStart(ip, email string, now time.Time) (retryAfter time.Duration, ok bool) {
	now = now.UTC()
	ipCutoff := now.Add(-desktopOTPIPWindow)
	dailyCutoff := now.Add(-desktopOTPEmailDailyWindow)
	emailKey := canonicalOTPEmailKey(email)

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.emailLast) > desktopOTPLimiterMaxEntries {
		emailCutoff := now.Add(-desktopOTPEmailCooldown)
		for k, ts := range l.emailLast {
			if ts.Before(emailCutoff) {
				delete(l.emailLast, k)
			}
		}
	}
	if len(l.emailDaily) > desktopOTPLimiterMaxEntries {
		pruneTimestampMap(l.emailDaily, dailyCutoff)
	}
	if len(l.ipTimestamps) > desktopOTPLimiterMaxEntries {
		pruneTimestampMap(l.ipTimestamps, ipCutoff)
	}

	if ip != "" {
		kept := pruneTimestampsForKey(l.ipTimestamps, ip, ipCutoff)
		if len(kept) >= desktopOTPIPMaxPerHour {
			wait := kept[0].Add(desktopOTPIPWindow).Sub(now)
			if wait < time.Second {
				wait = time.Second
			}
			return wait, false
		}
	}

	if last, exists := l.emailLast[emailKey]; exists {
		nextAllowed := last.Add(desktopOTPEmailCooldown)
		if now.Before(nextAllowed) {
			wait := nextAllowed.Sub(now)
			if wait < time.Second {
				wait = time.Second
			}
			return wait, false
		}
	}

	dailyKept := pruneTimestampsForKey(l.emailDaily, emailKey, dailyCutoff)
	if len(dailyKept) >= desktopOTPEmailMaxPerDay {
		wait := dailyKept[0].Add(desktopOTPEmailDailyWindow).Sub(now)
		if wait < time.Second {
			wait = time.Second
		}
		return wait, false
	}

	if ip != "" {
		l.ipTimestamps[ip] = append(l.ipTimestamps[ip], now)
	}
	l.emailLast[emailKey] = now
	l.emailDaily[emailKey] = append(l.emailDaily[emailKey], now)
	return 0, true
}

func (l *desktopOTPLimiter) allowConfirm(ip, challengeID string, now time.Time) (locked bool, retryAfter time.Duration, ok bool) {
	now = now.UTC()
	ipCutoff := now.Add(-desktopOTPConfirmIPWindow)
	challengeCutoff := now.Add(-desktopOTPConfirmChallengeTTL)

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.confirmIPTimestamps) > desktopOTPLimiterMaxEntries {
		pruneTimestampMap(l.confirmIPTimestamps, ipCutoff)
	}
	if len(l.challengeFailures) > desktopOTPLimiterMaxEntries {
		for k, entry := range l.challengeFailures {
			if entry.lastAttempt.Before(challengeCutoff) {
				delete(l.challengeFailures, k)
			}
		}
	}

	if entry, exists := l.challengeFailures[challengeID]; exists {
		if entry.lastAttempt.Before(challengeCutoff) {
			delete(l.challengeFailures, challengeID)
		} else if entry.count >= desktopOTPConfirmMaxFailures {
			return true, 0, false
		}
	}

	if ip != "" {
		kept := pruneTimestampsForKey(l.confirmIPTimestamps, ip, ipCutoff)
		if len(kept) >= desktopOTPConfirmIPMaxPerHour {
			wait := kept[0].Add(desktopOTPConfirmIPWindow).Sub(now)
			if wait < time.Second {
				wait = time.Second
			}
			return false, wait, false
		}
		l.confirmIPTimestamps[ip] = append(kept, now)
	}

	return false, 0, true
}

func (l *desktopOTPLimiter) recordConfirmFailure(challengeID string, now time.Time) {
	if challengeID == "" {
		return
	}
	now = now.UTC()
	challengeCutoff := now.Add(-desktopOTPConfirmChallengeTTL)

	l.mu.Lock()
	defer l.mu.Unlock()

	entry := l.challengeFailures[challengeID]
	if !entry.lastAttempt.IsZero() && entry.lastAttempt.Before(challengeCutoff) {
		entry = challengeFailureEntry{}
	}
	entry.count++
	entry.lastAttempt = now
	l.challengeFailures[challengeID] = entry
}

func (l *desktopOTPLimiter) clearConfirmFailures(challengeID string) {
	if challengeID == "" {
		return
	}
	l.mu.Lock()
	delete(l.challengeFailures, challengeID)
	l.mu.Unlock()
}

// newsletterLimiter enforces bounded local rate limits on POST /newsletter/subscribe
// before forwarding to Glink's public newsletter endpoint:
//   - 10 requests per 10 minutes per client IP
//   - 60s cooldown and 5 requests per hour per canonicalized email
type newsletterLimiter struct {
	mu           sync.Mutex
	ipTimestamps map[string][]time.Time
	emailLast    map[string]time.Time
	emailHourly  map[string][]time.Time
}

func newNewsletterLimiter() *newsletterLimiter {
	return &newsletterLimiter{
		ipTimestamps: make(map[string][]time.Time),
		emailLast:    make(map[string]time.Time),
		emailHourly:  make(map[string][]time.Time),
	}
}

func (l *newsletterLimiter) allow(ip, email string, now time.Time) (retryAfter time.Duration, ok bool) {
	now = now.UTC()
	ipCutoff := now.Add(-newsletterIPWindow)
	hourCutoff := now.Add(-newsletterEmailHourWindow)
	emailKey := canonicalOTPEmailKey(email)

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.ipTimestamps) > newsletterLimiterMaxEntries {
		pruneTimestampMap(l.ipTimestamps, ipCutoff)
	}
	if len(l.emailLast) > newsletterLimiterMaxEntries {
		emailCutoff := now.Add(-newsletterEmailCooldown)
		for k, ts := range l.emailLast {
			if ts.Before(emailCutoff) {
				delete(l.emailLast, k)
			}
		}
	}
	if len(l.emailHourly) > newsletterLimiterMaxEntries {
		pruneTimestampMap(l.emailHourly, hourCutoff)
	}

	if ip != "" {
		kept := pruneTimestampsForKey(l.ipTimestamps, ip, ipCutoff)
		if len(kept) >= newsletterIPMaxPerWindow {
			wait := kept[0].Add(newsletterIPWindow).Sub(now)
			if wait < time.Second {
				wait = time.Second
			}
			return wait, false
		}
	}

	if emailKey != "" {
		if last, exists := l.emailLast[emailKey]; exists {
			nextAllowed := last.Add(newsletterEmailCooldown)
			if now.Before(nextAllowed) {
				wait := nextAllowed.Sub(now)
				if wait < time.Second {
					wait = time.Second
				}
				return wait, false
			}
		}
		hourlyKept := pruneTimestampsForKey(l.emailHourly, emailKey, hourCutoff)
		if len(hourlyKept) >= newsletterEmailMaxPerHour {
			wait := hourlyKept[0].Add(newsletterEmailHourWindow).Sub(now)
			if wait < time.Second {
				wait = time.Second
			}
			return wait, false
		}
	}

	if ip != "" {
		l.ipTimestamps[ip] = append(l.ipTimestamps[ip], now)
	}
	if emailKey != "" {
		l.emailLast[emailKey] = now
		l.emailHourly[emailKey] = append(l.emailHourly[emailKey], now)
	}
	return 0, true
}

func parseClientIPString(raw string) (string, bool) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" {
		return "", false
	}
	if h, _, err := net.SplitHostPort(candidate); err == nil {
		candidate = h
	}
	candidate = strings.TrimPrefix(strings.TrimSuffix(candidate, "]"), "[")
	if ip := net.ParseIP(candidate); ip != nil {
		return ip.String(), true
	}
	return "", false
}

func (s *Service) clientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if s.cfg.TrustProxyHeaders {
		if xffValues := r.Header.Values("X-Forwarded-For"); len(xffValues) > 0 {
			// Walk all X-Forwarded-For header values right-to-left to take the
			// rightmost hop appended by the trusted reverse proxy (never the
			// client-spoofable leftmost hop or an earlier header line).
			var parts []string
			for _, hdr := range xffValues {
				for _, part := range strings.Split(hdr, ",") {
					if trimmed := strings.TrimSpace(part); trimmed != "" {
						parts = append(parts, trimmed)
					}
				}
			}
			for i := len(parts) - 1; i >= 0; i-- {
				if ip, ok := parseClientIPString(parts[i]); ok {
					return ip
				}
			}
		}
		if xriValues := r.Header.Values("X-Real-IP"); len(xriValues) == 1 && !strings.Contains(xriValues[0], ",") {
			if ip, ok := parseClientIPString(xriValues[0]); ok {
				return ip
			}
		}
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if ip, ok := parseClientIPString(host); ok {
		return ip
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}

func extractBearerToken(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) < 7 || !strings.EqualFold(authz[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(authz[7:])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func (s *Service) desktopOwnerPrefix() string {
	return s.cfg.OwnerScope + "desk:"
}

func (s *Service) matchesDesktopSessionScope(ownerID string) bool {
	return strings.HasPrefix(ownerID, s.desktopOwnerPrefix())
}

func (s *Service) matchesOwnerScope(ownerID string) bool {
	if s.cfg.OwnerScope == "" {
		return true
	}
	return strings.HasPrefix(ownerID, s.cfg.OwnerScope)
}

// ResolveCaller resolves the authenticated Caller for r. When EnableDesktopAuth
// is true and the request carries an Authorization: Bearer glk_desk_... token,
// the session is resolved directly from Store (with IsTokenAuth = true) before
// falling back to Config.ResolveIdentity.
func (s *Service) ResolveCaller(r *http.Request) (*Caller, error) {
	if s == nil {
		return nil, NewError(http.StatusServiceUnavailable, "GLINK_UNAVAILABLE", "Glink service is not initialized")
	}

	if s.cfg.EnableDesktopAuth {
		if tok, ok := extractBearerToken(r); ok && strings.HasPrefix(tok, DesktopTokenPrefix) {
			return s.resolveDesktopSessionCaller(r.Context(), tok)
		}
	}

	if s.cfg.ResolveIdentity == nil {
		if s.cfg.EnableDesktopAuth {
			return nil, nil
		}
		return nil, NewError(http.StatusInternalServerError, "IDENTITY_RESOLVER_UNCONFIGURED", "IdentityResolver is not configured")
	}
	return s.cfg.ResolveIdentity(r)
}

func (s *Service) resolveDesktopSessionCaller(ctx context.Context, token string) (*Caller, error) {
	tokenHash := SHA256Hex(token)
	sess, err := s.store.GetDesktopSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	if sess == nil || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) || (!sess.AbsoluteExpiresAt.IsZero() && !sess.AbsoluteExpiresAt.After(now)) || !s.matchesDesktopSessionScope(sess.OwnerID) {
		return nil, NewError(http.StatusUnauthorized, "INVALID_DESKTOP_SESSION", "Invalid or expired desktop session")
	}

	// Best-effort sliding TTL refresh when enough time has elapsed since last touch,
	// capped strictly by AbsoluteExpiresAt.
	if now.Sub(sess.UpdatedAt) >= desktopSessionTouchInterval {
		newExp := now.Add(s.cfg.DesktopSessionTTL)
		if !sess.AbsoluteExpiresAt.IsZero() && newExp.After(sess.AbsoluteExpiresAt) {
			newExp = sess.AbsoluteExpiresAt
		}
		touchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		_ = s.store.TouchDesktopSession(touchCtx, tokenHash, newExp, now)
		cancel()
	}

	var proofPlain string
	if s.crypto != nil && sess.EmailProofEnc != "" && sess.ProofExpiresAt != nil && sess.ProofExpiresAt.After(now) {
		if decrypted, err := s.crypto.DecryptEmailProof(sess.OwnerID, sess.EmailProofEnc); err == nil {
			proofPlain = strings.TrimSpace(decrypted)
		}
	}

	// Return unscoped UserID ("desk:" + hash) so scopedOwnerID() applies OwnerScope strictly once.
	unscopedUserID := strings.TrimPrefix(sess.OwnerID, s.cfg.OwnerScope)

	return &Caller{
		UserID:            unscopedUserID,
		Email:             normalizeEmail(sess.Email),
		EmailVerified:     true,
		IsTokenAuth:       true,
		desktopEmailProof: proofPlain,
	}, nil
}

// DesktopAuthStart initiates a 6-digit email OTP verification challenge for a
// self-service desktop device session (requires Config.EnableDesktopAuth = true).
// Enforces a local 60s per-email cooldown and 10/hour per-IP rate limit before
// delegating to Glink's POST /api/external/verify/start with purpose "report".
func (s *Service) DesktopAuthStart(ctx context.Context, clientIP string, in DesktopAuthStartInput) (*VerifyStartResponse, time.Duration, error) {
	if !s.cfg.EnableDesktopAuth {
		return nil, 0, NewError(http.StatusNotFound, "DESKTOP_AUTH_DISABLED", "Desktop authentication is not enabled")
	}
	if err := s.requireEnabled(); err != nil {
		return nil, 0, err
	}
	email := normalizeEmail(in.Email)
	if !isValidEmail(email) {
		return nil, 0, NewError(http.StatusBadRequest, "INVALID_EMAIL", "A valid email address is required")
	}
	if retryAfter, ok := s.desktopLimiter.allowStart(clientIP, email, s.now().UTC()); !ok {
		return nil, retryAfter, NewError(http.StatusTooManyRequests, "RATE_LIMITED", "Too many verification requests; please wait before retrying")
	}
	// Use purpose "report" so the resulting emailProof from verify/confirm is
	// immediately accepted on Glink's /api/external/requests and /api/external/uploads.
	resp, err := s.client.VerifyStart(ctx, email, "report")
	if err != nil {
		return nil, 0, err
	}
	return resp, 0, nil
}

// DesktopAuthConfirm verifies the 6-digit OTP code via Glink and mints an
// opaque glk_desk_ desktop session token with sliding TTL (capped by
// Config.DesktopSessionMaxTTL) and deterministic owner ID scoped by Config.OwnerScope.
func (s *Service) DesktopAuthConfirm(ctx context.Context, clientIP string, in DesktopAuthConfirmInput) (*DesktopAuthConfirmResponse, time.Duration, error) {
	if !s.cfg.EnableDesktopAuth {
		return nil, 0, NewError(http.StatusNotFound, "DESKTOP_AUTH_DISABLED", "Desktop authentication is not enabled")
	}
	if err := s.requireEnabled(); err != nil {
		return nil, 0, err
	}
	if s.crypto == nil {
		return nil, 0, NewError(http.StatusServiceUnavailable, "ENCRYPTION_UNCONFIGURED", "Glink encryption secret is not configured")
	}

	challengeID := strings.TrimSpace(in.ChallengeID)
	email := normalizeEmail(in.Email)
	code := strings.TrimSpace(in.Code)
	if challengeID == "" || code == "" {
		return nil, 0, NewError(http.StatusBadRequest, "INVALID_VERIFICATION_INPUT", "challengeId and code are required")
	}
	if !isValidEmail(email) {
		return nil, 0, NewError(http.StatusBadRequest, "INVALID_EMAIL", "A valid email address is required")
	}

	now := s.now().UTC()
	if locked, retryAfter, ok := s.desktopLimiter.allowConfirm(clientIP, challengeID, now); !ok {
		if locked {
			return nil, 0, NewError(http.StatusTooManyRequests, "OTP_CHALLENGE_LOCKED", "Too many failed verification attempts; please request a new code")
		}
		return nil, retryAfter, NewError(http.StatusTooManyRequests, "RATE_LIMITED", "Too many verification attempts; please wait before retrying")
	}

	resp, err := s.client.VerifyConfirm(ctx, challengeID, email, code)
	if err != nil {
		s.desktopLimiter.recordConfirmFailure(challengeID, now)
		return nil, 0, err
	}
	if !resp.Verified {
		s.desktopLimiter.recordConfirmFailure(challengeID, now)
		return nil, 0, NewError(http.StatusBadRequest, "VERIFICATION_FAILED", "Email verification failed")
	}

	verifiedEmail := normalizeEmail(resp.Email)
	if verifiedEmail == "" {
		s.desktopLimiter.recordConfirmFailure(challengeID, now)
		return nil, 0, NewError(http.StatusBadGateway, "INVALID_UPSTREAM_RESPONSE", "Verification response did not include verified email")
	}
	if verifiedEmail != email {
		s.desktopLimiter.recordConfirmFailure(challengeID, now)
		return nil, 0, NewError(http.StatusBadRequest, "EMAIL_MISMATCH", "Verified email does not match requested email")
	}
	s.desktopLimiter.clearConfirmFailures(challengeID)

	unscopedOwnerID := "desk:" + SHA256Hex(verifiedEmail)[:32]
	ownerID := s.scopedOwnerID(unscopedOwnerID)
	rawToken, err := GenerateDesktopSessionToken()
	if err != nil {
		return nil, 0, err
	}
	sessID, err := GenerateStateToken()
	if err != nil {
		return nil, 0, err
	}

	var (
		proofEnc       string
		proofExpiresAt *time.Time
	)
	if proof := strings.TrimSpace(resp.EmailProof); proof != "" {
		proofEnc, err = s.crypto.EncryptEmailProof(ownerID, proof)
		if err != nil {
			return nil, 0, err
		}
		exp := resp.ExpiresAt.UTC()
		if resp.ExpiresAt.IsZero() {
			exp = now.Add(24 * time.Hour)
		}
		proofExpiresAt = &exp
	}

	absoluteExpiresAt := now.Add(s.cfg.DesktopSessionMaxTTL)
	expiresAt := now.Add(s.cfg.DesktopSessionTTL)
	if expiresAt.After(absoluteExpiresAt) {
		expiresAt = absoluteExpiresAt
	}
	deviceName := sanitizeDeviceName(in.DeviceName)

	if err := s.store.CreateDesktopSession(ctx, DesktopSession{
		ID:                "dsk_" + sessID[:24],
		TokenHash:         SHA256Hex(rawToken),
		OwnerID:           ownerID,
		Email:             verifiedEmail,
		DeviceName:        deviceName,
		EmailProofEnc:     proofEnc,
		ProofExpiresAt:    proofExpiresAt,
		ExpiresAt:         expiresAt,
		AbsoluteExpiresAt: absoluteExpiresAt,
		CreatedAt:         now,
		UpdatedAt:         now,
	}); err != nil {
		return nil, 0, err
	}

	return &DesktopAuthConfirmResponse{
		Token:     rawToken,
		ExpiresAt: expiresAt,
		Email:     verifiedEmail,
		OwnerID:   ownerID,
	}, 0, nil
}

// RevokeDesktopSession revokes the active glk_desk_ session for bearerToken.
func (s *Service) RevokeDesktopSession(ctx context.Context, bearerToken string) error {
	if !s.cfg.EnableDesktopAuth {
		return NewError(http.StatusNotFound, "DESKTOP_AUTH_DISABLED", "Desktop authentication is not enabled")
	}
	tok := strings.TrimSpace(bearerToken)
	if !strings.HasPrefix(tok, DesktopTokenPrefix) {
		return NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Desktop session Bearer token is required")
	}
	tokenHash := SHA256Hex(tok)
	sess, err := s.store.GetDesktopSessionByTokenHash(ctx, tokenHash)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	if sess == nil || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) || (!sess.AbsoluteExpiresAt.IsZero() && !sess.AbsoluteExpiresAt.After(now)) || !s.matchesDesktopSessionScope(sess.OwnerID) {
		return NewError(http.StatusUnauthorized, "INVALID_DESKTOP_SESSION", "Invalid or expired desktop session")
	}
	return s.store.RevokeDesktopSessionByTokenHash(ctx, tokenHash, now)
}

// StartDesktopOAuth starts an RFC 8252 system-browser OAuth 2.0 + PKCE S256
// flow for an authenticated caller and returns the authorize URL + poll token.
func (s *Service) StartDesktopOAuth(ctx context.Context, caller *Caller, redirectURI string, in DesktopOAuthStartInput) (*DesktopOAuthStartResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	if s.crypto == nil {
		return nil, NewError(http.StatusServiceUnavailable, "ENCRYPTION_UNCONFIGURED", "Glink encryption secret is not configured")
	}
	if s.cfg.ProjectID == "" {
		return nil, NewError(http.StatusServiceUnavailable, "PROJECT_ID_UNCONFIGURED", "Glink ProjectID is required for OAuth")
	}

	var deepLinkURL string
	if in.DeepLinkScheme != "" {
		if !isSafeDeepLinkScheme(in.DeepLinkScheme) {
			return nil, NewError(http.StatusBadRequest, "INVALID_DEEP_LINK_SCHEME", "Invalid or disallowed deepLinkScheme")
		}
		if _, allowed := s.allowedDeepLinkSchemes[in.DeepLinkScheme]; !allowed {
			return nil, NewError(http.StatusBadRequest, "INVALID_DEEP_LINK_SCHEME", "Disallowed deepLinkScheme")
		}
		deepLinkURL = in.DeepLinkScheme + "://glink-connected"
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		return nil, err
	}
	state, err := GenerateStateToken()
	if err != nil {
		return nil, err
	}
	pollToken, err := GenerateStateToken()
	if err != nil {
		return nil, err
	}

	ownerID := s.scopedOwnerID(caller.UserID)
	verifierEnc, err := s.crypto.EncryptDesktopOAuthVerifier(ownerID, verifier)
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	expiresAt := now.Add(oauthStateTTL)

	if err := s.store.CreateDesktopOAuthState(ctx, DesktopOAuthState{
		StateHash:       SHA256Hex(state),
		PollTokenHash:   SHA256Hex(pollToken),
		OwnerID:         ownerID,
		CodeVerifierEnc: verifierEnc,
		RedirectURI:     redirectURI,
		DeepLinkURL:     deepLinkURL,
		Status:          DesktopOAuthStatusPending,
		ExpiresAt:       expiresAt,
		CreatedAt:       now,
	}); err != nil {
		return nil, err
	}

	q := url.Values{}
	q.Set("client_id", s.cfg.ProjectID)
	q.Set("redirect_uri", redirectURI)
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("scope", "reporter:write")
	if claimTok := strings.TrimSpace(in.ClaimToken); claimTok != "" {
		q.Set("claim_token", claimTok)
	}

	return &DesktopOAuthStartResponse{
		AuthorizeURL: s.cfg.BaseURL + "/api/external/oauth/authorize?" + q.Encode(),
		PollToken:    pollToken,
		ExpiresAt:    expiresAt,
	}, nil
}

// PollDesktopOAuth checks the status of an RFC 8252 desktop OAuth flow for the
// exact same owner who initiated POST /desktop/oauth/start.
func (s *Service) PollDesktopOAuth(ctx context.Context, caller *Caller, pollToken string) (*DesktopOAuthPollResponse, error) {
	if err := s.requireEnabled(); err != nil {
		return nil, err
	}
	if caller == nil || strings.TrimSpace(caller.UserID) == "" {
		return nil, NewError(http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required")
	}
	tok := strings.TrimSpace(pollToken)
	if tok == "" {
		return nil, NewError(http.StatusBadRequest, "POLL_TOKEN_REQUIRED", "pollToken is required")
	}

	ownerID := s.scopedOwnerID(caller.UserID)
	now := s.now().UTC()
	var (
		row        *DesktopOAuthState
		atomicLink *AccountLink
		hasAtomic  bool
		err        error
	)
	if atomicStore, ok := s.store.(DesktopOAuthAtomicStore); ok {
		hasAtomic = true
		row, atomicLink, err = atomicStore.PollDesktopOAuthStateWithAccount(ctx, SHA256Hex(tok), ownerID, now)
	} else {
		row, err = s.store.PollDesktopOAuthState(ctx, SHA256Hex(tok), ownerID, now)
	}
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, NewError(http.StatusNotFound, "POLL_STATE_NOT_FOUND", "Desktop OAuth session not found or expired")
	}

	switch row.Status {
	case DesktopOAuthStatusPending:
		return &DesktopOAuthPollResponse{
			Status: DesktopOAuthStatusPending,
		}, nil
	case DesktopOAuthStatusFailed:
		return &DesktopOAuthPollResponse{
			Status: DesktopOAuthStatusFailed,
			Error:  row.ErrorMsg,
		}, nil
	case DesktopOAuthStatusCompleted:
		link := atomicLink
		if !hasAtomic {
			link, err = s.store.GetAccountLink(ctx, ownerID)
			if err != nil {
				return nil, err
			}
		}
		return &DesktopOAuthPollResponse{
			Status:  DesktopOAuthStatusCompleted,
			Account: accountProfileFromLink(link),
		}, nil
	default:
		return nil, NewError(http.StatusInternalServerError, "INVALID_OAUTH_STATUS", "Unknown desktop OAuth status")
	}
}

func (s *Service) handleDesktopAuthStart(w http.ResponseWriter, r *http.Request) {
	var body DesktopAuthStartInput
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	resp, retryAfter, err := s.DesktopAuthStart(r.Context(), s.clientIP(r), body)
	if err != nil {
		if retryAfter > 0 {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDesktopAuthConfirm(w http.ResponseWriter, r *http.Request) {
	var body DesktopAuthConfirmInput
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	resp, retryAfter, err := s.DesktopAuthConfirm(r.Context(), s.clientIP(r), body)
	if err != nil {
		if retryAfter > 0 {
			secs := int(math.Ceil(retryAfter.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDesktopAuthRevoke(w http.ResponseWriter, r *http.Request) {
	tok, _ := extractBearerToken(r)
	if err := s.RevokeDesktopSession(r.Context(), tok); err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleDesktopOAuthStart(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	var body DesktopOAuthStartInput
	if err := decodeBFFJSON(r, &body); err != nil {
		writeBFFError(w, err)
		return
	}
	resp, err := s.StartDesktopOAuth(r.Context(), caller, s.callbackURL(r), body)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDesktopOAuthPoll(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	pollToken := strings.TrimSpace(r.Header.Get("X-Glink-Poll-Token"))
	if pollToken == "" {
		pollToken = strings.TrimSpace(r.URL.Query().Get("pollToken"))
	}
	resp, err := s.PollDesktopOAuth(r.Context(), caller, pollToken)
	if err != nil {
		writeBFFError(w, err)
		return
	}
	writeBFFJSON(w, http.StatusOK, resp)
}

func (s *Service) handleDesktopOAuthCallback(w http.ResponseWriter, r *http.Request, row *DesktopOAuthState, now time.Time) {
	completeFail := func(status int, msg string) {
		safeMsg := sanitizeDesktopOAuthError(msg)
		failCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer cancel()
		if err := s.store.CompleteDesktopOAuthState(failCtx, row.StateHash, DesktopOAuthStatusFailed, safeMsg); err != nil {
			if errors.Is(err, ErrNotPending) {
				writeDesktopOAuthHTML(w, http.StatusConflict, false, "This OAuth authorization has already been finalized", "")
				return
			}
			s.reportError("complete_desktop_oauth_failed", err)
			writeDesktopOAuthHTML(w, http.StatusInternalServerError, false, "Failed to finalize desktop OAuth state", "")
			return
		}
		writeDesktopOAuthHTML(w, status, false, safeMsg, "")
	}

	if !s.matchesOwnerScope(row.OwnerID) {
		completeFail(http.StatusBadRequest, "OAuth state does not belong to this project")
		return
	}

	if oauthErr := strings.TrimSpace(r.URL.Query().Get("error")); oauthErr != "" {
		msg := "Glink authorization was declined or failed"
		if strings.EqualFold(oauthErr, "access_denied") {
			msg = "Glink authorization was cancelled"
		}
		completeFail(http.StatusBadRequest, msg)
		return
	}

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		completeFail(http.StatusBadRequest, "Missing authorization code")
		return
	}

	verifier, err := s.crypto.DecryptDesktopOAuthVerifier(row.OwnerID, row.CodeVerifierEnc)
	if err != nil {
		completeFail(http.StatusInternalServerError, "Failed to verify OAuth session")
		return
	}

	redirectURI := row.RedirectURI
	if redirectURI == "" {
		redirectURI = s.callbackURL(r)
	}

	tokResp, err := s.client.ExchangeOAuthToken(r.Context(), OAuthTokenRequest{
		GrantType:    "authorization_code",
		Code:         code,
		CodeVerifier: verifier,
		RedirectURI:  redirectURI,
	})
	if err != nil {
		status := http.StatusBadGateway
		var ge *GlinkError
		if errors.As(err, &ge) && ge.Status >= 400 && ge.Status <= 599 {
			status = ge.Status
		}
		// Never persist or reflect raw upstream error strings into stored OAuth state or HTML.
		completeFail(status, "Failed to complete Glink OAuth exchange")
		return
	}

	accessEnc, err := s.crypto.EncryptOAuthToken(row.OwnerID, tokResp.AccessToken)
	if err != nil {
		completeFail(http.StatusInternalServerError, "Failed to secure Glink credentials")
		return
	}
	refreshEnc, err := s.crypto.EncryptOAuthToken(row.OwnerID, tokResp.RefreshToken)
	if err != nil {
		completeFail(http.StatusInternalServerError, "Failed to secure Glink credentials")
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
		OwnerID:         row.OwnerID,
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
	saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer saveCancel()

	if atomicStore, ok := s.store.(DesktopOAuthAtomicStore); ok {
		if err := atomicStore.CompleteDesktopOAuthWithAccountLink(saveCtx, row.StateHash, link); err != nil {
			if errors.Is(err, ErrNotPending) {
				writeDesktopOAuthHTML(w, http.StatusConflict, false, "This OAuth authorization has already been finalized", "")
				return
			}
			s.reportError("complete_desktop_oauth_account", err)
			completeFail(http.StatusInternalServerError, "Failed to save linked Glink account")
			return
		}
	} else {
		if err := s.store.UpsertAccountLink(saveCtx, link); err != nil {
			completeFail(http.StatusInternalServerError, "Failed to save linked Glink account")
			return
		}
		if err := s.store.CompleteDesktopOAuthState(saveCtx, row.StateHash, DesktopOAuthStatusCompleted, ""); err != nil {
			if errors.Is(err, ErrNotPending) {
				writeDesktopOAuthHTML(w, http.StatusConflict, false, "This OAuth authorization has already been finalized", "")
				return
			}
			s.reportError("complete_desktop_oauth_state", err)
			writeDesktopOAuthHTML(w, http.StatusInternalServerError, false, "Failed to finalize desktop OAuth state", "")
			return
		}
	}

	writeDesktopOAuthHTML(w, http.StatusOK, true, "Connected to Glink — you can close this tab and return to the app.", row.DeepLinkURL)
}

func writeDesktopOAuthHTML(w http.ResponseWriter, status int, ok bool, message, deepLinkURL string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.WriteHeader(status)

	title := "Connected to Glink"
	if !ok {
		title = "Glink Connection Failed"
	}
	var actionHTML string
	if ok && isSafeDeepLinkURL(deepLinkURL) {
		actionHTML = fmt.Sprintf(`<p style="margin-top:20px"><a href="%s" rel="noopener" style="display:inline-block;padding:10px 18px;border-radius:8px;background:#111;color:#fff;text-decoration:none;font-weight:600">Return to app</a></p>`, html.EscapeString(deepLinkURL))
	}

	_, _ = fmt.Fprintf(w, `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title><style>body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;background:#fafafa;color:#111}main{max-width:420px;padding:32px;background:#fff;border:1px solid #e5e7eb;border-radius:12px;text-align:center}h1{font-size:18px;margin:0 0 12px}p{font-size:14px;color:#52525b;line-height:1.5;margin:0}</style></head><body><main><h1>%s</h1><p>%s</p>%s</main></body></html>`,
		html.EscapeString(title),
		html.EscapeString(title),
		html.EscapeString(message),
		actionHTML,
	)
}

var defaultCORSAllowedHeaders = []string{
	"Authorization",
	"Content-Type",
	"X-Requested-With",
	"X-Glink-Poll-Token",
}

func isValidHTTPHeaderName(h string) bool {
	if h == "" || len(h) > 128 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func buildCORSAllowedHeaders(extra []string) string {
	seen := make(map[string]struct{}, len(defaultCORSAllowedHeaders)+len(extra))
	out := make([]string, 0, len(defaultCORSAllowedHeaders)+len(extra))
	add := func(raw string) {
		h := strings.TrimSpace(raw)
		if !isValidHTTPHeaderName(h) {
			return
		}
		key := strings.ToLower(h)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, h)
	}
	for _, h := range defaultCORSAllowedHeaders {
		add(h)
	}
	for _, h := range extra {
		add(h)
	}
	return strings.Join(out, ", ")
}

// CORSMiddleware returns a standard net/http middleware that reflects
// allowlisted origins and (when allowDesktop is true) Electron / desktop
// renderer origins (app://, file://, localhost / 127.0.0.1 / [::1]).
// Optional allowedHeaders are merged with the default CORS header allowlist
// (Authorization, Content-Type, X-Requested-With, X-Glink-Poll-Token).
// It never sets Access-Control-Allow-Credentials on wildcards or desktop origins.
func CORSMiddleware(allowedOrigins []string, allowDesktop bool, allowedHeaders ...string) func(http.Handler) http.Handler {
	normalized := normalizeAllowedOrigins(allowedOrigins)
	headersVal := buildCORSAllowedHeaders(allowedHeaders)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if applyCORSHeaders(w, r, normalized, allowDesktop, headersVal) {
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CORSMiddleware wraps next using this Service's CORSAllowedOrigins,
// CORSAllowedHeaders, and AllowDesktopCORS configuration.
func (s *Service) CORSMiddleware(next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if applyCORSHeaders(w, r, s.corsAllowedOrigins, s.cfg.AllowDesktopCORS, s.corsAllowedHeaders) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func normalizeAllowedOrigins(origins []string) []string {
	if len(origins) == 0 {
		return nil
	}
	out := make([]string, 0, len(origins))
	for _, o := range origins {
		trimmed := strings.TrimRight(strings.TrimSpace(o), "/")
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func isAllowedCORSOrigin(origin string, allowedOrigins []string, allowDesktop bool) (reflectValue string, allowed bool) {
	if origin == "" {
		return "", false
	}
	for _, a := range allowedOrigins {
		if a == "*" {
			return "*", true
		}
		if strings.EqualFold(a, origin) {
			return origin, true
		}
	}
	if !allowDesktop {
		return "", false
	}
	if origin == "file://" || strings.HasPrefix(strings.ToLower(origin), "file://") {
		return origin, true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "app", "capacitor", "tauri":
		return origin, true
	case "http", "https":
		host := strings.ToLower(u.Hostname())
		if isLocalhostHost(host) || host == "tauri.localhost" {
			return origin, true
		}
	}
	return "", false
}

func applyCORSHeaders(w http.ResponseWriter, r *http.Request, allowedOrigins []string, allowDesktop bool, allowedHeaders string) bool {
	if len(allowedOrigins) == 0 && !allowDesktop {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}

	w.Header().Add("Vary", "Origin")
	reflectVal, ok := isAllowedCORSOrigin(origin, allowedOrigins, allowDesktop)
	if !ok {
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusForbidden)
			return true
		}
		return false
	}

	if allowedHeaders == "" {
		allowedHeaders = buildCORSAllowedHeaders(nil)
	}

	w.Header().Set("Access-Control-Allow-Origin", reflectVal)
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", allowedHeaders)
	w.Header().Set("Access-Control-Max-Age", "600")

	if r.Method == http.MethodOptions {
		w.Header().Add("Vary", "Access-Control-Request-Method")
		w.Header().Add("Vary", "Access-Control-Request-Headers")
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	return false
}
