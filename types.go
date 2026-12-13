// Package glink provides a reusable Laravel for Go and net/http backend
// integration for Glink (https://glink.so):
//   - Typed HTTP client for Glink's /api/external/* API with optional
//     stale-while-revalidate caching strictly for project-wide public data
//   - Host-app Store interface with in-memory and PostgreSQL implementations
//     tracking seen vs. manual read state, encrypted OAuth account links,
//     verified email OTP proofs, and rolling 24h upload quotas
//   - HKDF-SHA256 + AES-256-GCM encryption for tokens and OAuth state cookies,
//     PKCE S256 helpers, and open-redirect-proof returnTo validation
//   - Drop-in /api/glink/* BFF HTTP handlers for Laravel for Go routing and
//     standard net/http servers
package glink

import (
	"fmt"
	"time"
)

// DefaultBaseURL is the default Glink server origin.
const DefaultBaseURL = "https://glink.so"

// ItemKind values stored in glink_item_states.
const (
	ItemKindChangelog = "changelog"
	ItemKindRequest   = "request"
)

// OwnerActivityKind values returned on RequestListItem and Thread states.
const (
	OwnerActivityReply        = "owner_reply"
	OwnerActivityStatusChange = "status_change"
)

// CommentAuthorKind values returned on Thread comments.
const (
	CommentAuthorGuest = "guest"
	CommentAuthorOwner = "owner"
	CommentAuthorUser  = "user"
)

// DesktopTokenPrefix is the opaque token prefix minted by POST /desktop/auth/confirm.
const DesktopTokenPrefix = "glk_desk_"

// DesktopOAuthStatus values stored in glink_desktop_oauth_states and returned
// by GET /desktop/oauth/poll.
const (
	DesktopOAuthStatusPending   = "pending"
	DesktopOAuthStatusCompleted = "completed"
	DesktopOAuthStatusFailed    = "failed"
)

// GlinkError represents a structured HTTP error from Glink or the BFF layer.
type GlinkError struct {
	Status  int    `json:"-"`
	Code    string `json:"code,omitempty"`
	Message string `json:"error"`
	cause   error
}

func (e *GlinkError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return fmt.Sprintf("glink (%d %s): %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("glink (%d): %s", e.Status, e.Message)
}

// Unwrap returns the underlying internal error, if any.
func (e *GlinkError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// NewError creates a structured GlinkError.
func NewError(status int, code, message string) *GlinkError {
	return &GlinkError{
		Status:  status,
		Code:    code,
		Message: message,
	}
}

func wrapError(status int, code, message string, cause error) *GlinkError {
	return &GlinkError{
		Status:  status,
		Code:    code,
		Message: message,
		cause:   cause,
	}
}

// Category is a Glink request category (e.g. Bug, Feature, Improvement).
type Category struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ChangelogChange is a structured bullet change inside a changelog release.
type ChangelogChange struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Tag   string `json:"tag"`
}

// ChangelogMedia is a media item attached to a changelog entry.
type ChangelogMedia struct {
	URL      string `json:"url"`
	MimeType string `json:"mimeType"`
}

// ChangelogEntry is a markdown entry inside a changelog release.
type ChangelogEntry struct {
	ID      string           `json:"id"`
	Emoji   *string          `json:"emoji"`
	Content string           `json:"content"`
	Media   []ChangelogMedia `json:"media"`
}

// Changelog represents a published public Glink changelog release.
type Changelog struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Slug        string            `json:"slug"`
	Version     *string           `json:"version"`
	PublishedAt time.Time         `json:"publishedAt"`
	URL         string            `json:"url"`
	Changes     []ChangelogChange `json:"changes"`
	Entries     []ChangelogEntry  `json:"entries"`
}

// ChangelogFilter scopes changelog queries to an optional release channel,
// product/app slug, and visibility mode ("cumulative" or "exact").
type ChangelogFilter struct {
	Limit   int
	Channel string
	App     string
	Mode    string
}

// NewsletterSubscribeInput is the payload for Client.SubscribeNewsletter
// and POST /api/glink/newsletter/subscribe.
type NewsletterSubscribeInput struct {
	Username    string `json:"username,omitempty"`
	ProjectSlug string `json:"projectSlug,omitempty"`
	Email       string `json:"email"`
	FirstName   string `json:"firstName,omitempty"`
	Honeypot    string `json:"honeypot,omitempty"`
}

// NewsletterSubscribeResponse is returned by POST /api/public/newsletter/subscribe
// and POST /api/glink/newsletter/subscribe.
type NewsletterSubscribeResponse struct {
	OK                  bool    `json:"ok"`
	Status              string  `json:"status,omitempty"`
	Message             string  `json:"message,omitempty"`
	SuggestedCorrection *string `json:"suggestedCorrection,omitempty"`
}

// Attachment is an uploaded image or video attached to a request or comment.
type Attachment struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	MimeType string `json:"mimeType"`
}

// RequestEvent represents a timeline event (e.g. Closed, Reopen, status change).
type RequestEvent struct {
	ID        string    `json:"id"`
	Event     string    `json:"event"`
	CreatedAt time.Time `json:"createdAt"`
	ByOwner   bool      `json:"byOwner"`
}

// CommentAuthor identifies who posted a comment without leaking guest emails.
type CommentAuthor struct {
	Kind      string  `json:"kind"`
	Name      *string `json:"name,omitempty"`
	AvatarURL *string `json:"avatarUrl,omitempty"`
}

// Comment is a single reply inside a request thread.
type Comment struct {
	ID        string        `json:"id"`
	Text      string        `json:"text"`
	CreatedAt time.Time     `json:"createdAt"`
	Author    CommentAuthor `json:"author"`
	Images    []Attachment  `json:"images"`
}

// RequestListItem is a summary item returned by GET /api/external/requests.
type RequestListItem struct {
	ID                    string     `json:"id"`
	Title                 string     `json:"title"`
	ContentPreview        string     `json:"contentPreview"`
	CreatedAt             time.Time  `json:"createdAt"`
	UpdatedAt             time.Time  `json:"updatedAt"`
	Closed                bool       `json:"closed"`
	Public                bool       `json:"public"`
	StatusLabel           string     `json:"statusLabel"`
	StatusColor           *string    `json:"statusColor"`
	Category              *Category  `json:"category"`
	CommentCount          int        `json:"commentCount"`
	LastCommentAt         *time.Time `json:"lastCommentAt"`
	LastCommentByOwner    bool       `json:"lastCommentByOwner"`
	LastStatusChangeAt    *time.Time `json:"lastStatusChangeAt"`
	LastOwnerActivityAt   *time.Time `json:"lastOwnerActivityAt"`
	LastOwnerActivityKind *string    `json:"lastOwnerActivityKind"`
	Claimed               bool       `json:"claimed"`
}

// Thread is a full request conversation returned by GET /api/external/requests/:id.
type Thread struct {
	ID          string         `json:"id"`
	Title       string         `json:"title"`
	Content     string         `json:"content"`
	CreatedAt   time.Time      `json:"createdAt"`
	UpdatedAt   time.Time      `json:"updatedAt"`
	Closed      bool           `json:"closed"`
	Public      bool           `json:"public"`
	StatusLabel string         `json:"statusLabel"`
	StatusColor *string        `json:"statusColor"`
	Claimed     bool           `json:"claimed"`
	Category    *Category      `json:"category"`
	Images      []Attachment   `json:"images"`
	Events      []RequestEvent `json:"events"`
	Comments    []Comment      `json:"comments"`
}

// CreatedRequest is returned by POST /api/external/requests and POST /api/glink/requests.
type CreatedRequest struct {
	ID                string     `json:"id"`
	Title             string     `json:"title"`
	Content           string     `json:"content"`
	CreatedAt         time.Time  `json:"createdAt"`
	UpdatedAt         time.Time  `json:"updatedAt"`
	Public            bool       `json:"public"`
	Approved          bool       `json:"approved"`
	Closed            bool       `json:"closed"`
	Locked            bool       `json:"locked"`
	DeletedAt         *time.Time `json:"deletedAt"`
	ProjectID         string     `json:"projectId"`
	RequestCategoryID *string    `json:"requestCategoryId"`
	RoadmapEntryID    *string    `json:"roadmapEntryId"`
	Category          *Category  `json:"category"`
	StatusLabel       string     `json:"statusLabel"`
	Claimed           bool       `json:"claimed"`
}

// CloseReopenResponse is returned by close/reopen request endpoints.
type CloseReopenResponse struct {
	ID     string `json:"id"`
	Closed bool   `json:"closed"`
}

// UploadResponse is returned by POST /api/external/uploads and POST /api/glink/uploads.
type UploadResponse struct {
	ImageID   string `json:"imageId"`
	UploadURL string `json:"uploadUrl"`
	PublicURL string `json:"publicUrl"`
}

// ReporterSessionResponse is returned by POST /api/external/reporter-sessions.
type ReporterSessionResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// VerifyStartResponse is returned by POST /api/external/verify/start and POST /api/glink/verify/start.
type VerifyStartResponse struct {
	ChallengeID        string    `json:"challengeId"`
	ExpiresAt          time.Time `json:"expiresAt"`
	ResendAfterSeconds int       `json:"resendAfterSeconds"`
}

// VerifyConfirmResponse is returned by POST /api/external/verify/confirm and POST /api/glink/verify/confirm.
type VerifyConfirmResponse struct {
	Verified   bool      `json:"verified"`
	Email      string    `json:"email"`
	EmailProof string    `json:"emailProof"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// ClaimableRequest describes a verified unclaimed request eligible for 2-way claiming.
type ClaimableRequest struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	CreatedAt time.Time `json:"createdAt"`
	Category  *Category `json:"category"`
	SourceApp string    `json:"sourceApp"`
}

// ClaimHandoff is returned by POST /api/external/claim-handoff and POST /api/glink/account/claim-handoff.
type ClaimHandoff struct {
	HandoffToken   string             `json:"handoffToken"`
	ClaimURL       string             `json:"claimUrl"`
	ExpiresAt      time.Time          `json:"expiresAt"`
	Email          string             `json:"email"`
	ClaimableCount int                `json:"claimableCount"`
	Requests       []ClaimableRequest `json:"requests"`
}

// ClaimPreview is returned by POST /api/external/claim/preview and POST /api/glink/account/claim/preview.
type ClaimPreview struct {
	Email       string             `json:"email"`
	SourceApp   string             `json:"sourceApp"`
	ProjectName string             `json:"projectName"`
	ExpiresAt   time.Time          `json:"expiresAt"`
	Requests    []ClaimableRequest `json:"requests"`
}

// ClaimConfirmResult is returned by POST /api/external/claim/confirm and POST /api/glink/account/claim/confirm.
type ClaimConfirmResult struct {
	ClaimedCount   int      `json:"claimedCount"`
	DismissedCount int      `json:"dismissedCount"`
	ClaimedIDs     []string `json:"claimedIds"`
	DismissedIDs   []string `json:"dismissedIds"`
}

// GlinkAccountProfile describes a linked or authenticated Glink user account.
type GlinkAccountProfile struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Username      string     `json:"username"`
	Email         string     `json:"email"`
	EmailVerified bool       `json:"emailVerified,omitempty"`
	AvatarURL     *string    `json:"avatarUrl"`
	LinkedAt      *time.Time `json:"linkedAt,omitempty"`
}

// OAuthTokenResponse is returned by POST /api/external/oauth/token.
type OAuthTokenResponse struct {
	AccessToken  string              `json:"accessToken"`
	RefreshToken string              `json:"refreshToken"`
	ExpiresIn    int                 `json:"expiresIn"`
	TokenType    string              `json:"tokenType"`
	User         GlinkAccountProfile `json:"user"`
}

// StatusResponse is returned by GET /api/glink/status.
type StatusResponse struct {
	Enabled          bool                 `json:"enabled"`
	EmailVerified    bool                 `json:"emailVerified"`
	CanReport        bool                 `json:"canReport"`
	ReportingEmail   string               `json:"reportingEmail"`
	GlinkAccount     *GlinkAccountProfile `json:"glinkAccount"`
	UnreadChangelogs int                  `json:"unreadChangelogs"`
	UnseenChangelogs int                  `json:"unseenChangelogs"`
	UnreadRequests   int                  `json:"unreadRequests"`
	TotalUnread      int                  `json:"totalUnread"`
	Categories       []Category           `json:"categories"`
}

// ChangelogWithState augments a Changelog with per-user seen and read state.
type ChangelogWithState struct {
	Changelog
	Seen   bool       `json:"seen"`
	SeenAt *time.Time `json:"seenAt"`
	Read   bool       `json:"read"`
	ReadAt *time.Time `json:"readAt"`
}

// ChangelogsResponse is returned by GET /api/glink/changelogs.
type ChangelogsResponse struct {
	Changelogs  []ChangelogWithState `json:"changelogs"`
	UnseenCount int                  `json:"unseenCount"`
	UnreadCount int                  `json:"unreadCount"`
}

// RequestListItemWithState augments a RequestListItem with per-user seen/read/unread state.
type RequestListItemWithState struct {
	RequestListItem
	Seen         bool       `json:"seen"`
	SeenAt       *time.Time `json:"seenAt"`
	Read         bool       `json:"read"`
	ReadAt       *time.Time `json:"readAt"`
	Unread       bool       `json:"unread"`
	UnreadReason *string    `json:"unreadReason"`
}

// RequestsResponse is returned by GET /api/glink/requests.
type RequestsResponse struct {
	Requests    []RequestListItemWithState `json:"requests"`
	UnreadCount int                        `json:"unreadCount"`
}

// ThreadWithState augments a Thread with per-user seen/read/unread state.
type ThreadWithState struct {
	Thread
	Seen         bool       `json:"seen"`
	SeenAt       *time.Time `json:"seenAt"`
	Read         bool       `json:"read"`
	ReadAt       *time.Time `json:"readAt"`
	Unread       bool       `json:"unread"`
	UnreadReason *string    `json:"unreadReason"`
}

// EmbedURLResponse is returned by GET /api/glink/embed-url.
type EmbedURLResponse struct {
	URL       string     `json:"url"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
}

// DesktopAuthStartInput is the request payload for POST /api/glink/desktop/auth/start.
type DesktopAuthStartInput struct {
	Email      string `json:"email"`
	DeviceName string `json:"deviceName,omitempty"`
}

// DesktopAuthConfirmInput is the request payload for POST /api/glink/desktop/auth/confirm.
type DesktopAuthConfirmInput struct {
	ChallengeID string `json:"challengeId"`
	Email       string `json:"email"`
	Code        string `json:"code"`
	DeviceName  string `json:"deviceName,omitempty"`
}

// DesktopAuthConfirmResponse is returned by POST /api/glink/desktop/auth/confirm.
type DesktopAuthConfirmResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
	Email     string    `json:"email"`
	OwnerID   string    `json:"ownerId"`
}

// DesktopOAuthStartInput is the request payload for POST /api/glink/desktop/oauth/start.
type DesktopOAuthStartInput struct {
	DeepLinkScheme string `json:"deepLinkScheme,omitempty"`
	ClaimToken     string `json:"claimToken,omitempty"`
}

// DesktopOAuthStartResponse is returned by POST /api/glink/desktop/oauth/start.
type DesktopOAuthStartResponse struct {
	AuthorizeURL string    `json:"authorizeUrl"`
	PollToken    string    `json:"pollToken"`
	ExpiresAt    time.Time `json:"expiresAt"`
}

// DesktopOAuthPollResponse is returned by GET /api/glink/desktop/oauth/poll.
type DesktopOAuthPollResponse struct {
	Status  string               `json:"status"`
	Account *GlinkAccountProfile `json:"account,omitempty"`
	Error   string               `json:"error,omitempty"`
}

// CreateUploadInput is the request payload for POST /api/external/uploads.
type CreateUploadInput struct {
	Email    string `json:"email,omitempty"`
	FileName string `json:"fileName"`
	FileType string `json:"fileType"`
	FileSize int64  `json:"fileSize"`
}

// CreateRequestInput is the request payload for POST /api/external/requests.
type CreateRequestInput struct {
	Title              string         `json:"title"`
	Content            string         `json:"content"`
	GuestEmail         string         `json:"guestEmail,omitempty"`
	CategoryID         string         `json:"categoryId,omitempty"`
	ImageIDs           []string       `json:"imageIds,omitempty"`
	Meta               map[string]any `json:"meta,omitempty"`
	EmailVerifiedByApp bool           `json:"emailVerifiedByApp,omitempty"`
	SourceApp          string         `json:"sourceApp,omitempty"`
	ExternalUserID     string         `json:"externalUserId,omitempty"`
}

// CreateCommentInput is the request payload for POST /api/external/requests/:id/comments.
type CreateCommentInput struct {
	Email    string   `json:"email,omitempty"`
	Text     string   `json:"text"`
	ImageIDs []string `json:"imageIds,omitempty"`
}

// ReporterSessionInput is the request payload for POST /api/external/reporter-sessions.
type ReporterSessionInput struct {
	Email        string `json:"email,omitempty"`
	ActivationID string `json:"activationId,omitempty"`
}

// ClaimHandoffInput is the request payload for POST /api/external/claim-handoff.
type ClaimHandoffInput struct {
	Email          string `json:"email"`
	SourceApp      string `json:"sourceApp,omitempty"`
	ExternalUserID string `json:"externalUserId,omitempty"`
}

// ClaimConfirmInput is the request payload for POST /api/external/claim/confirm.
type ClaimConfirmInput struct {
	HandoffToken string   `json:"handoffToken"`
	RequestIDs   []string `json:"requestIds"`
	DismissIDs   []string `json:"dismissIds"`
}

// OAuthTokenRequest is the request payload for POST /api/external/oauth/token.
type OAuthTokenRequest struct {
	GrantType    string `json:"grantType"`
	Code         string `json:"code,omitempty"`
	CodeVerifier string `json:"codeVerifier,omitempty"`
	RedirectURI  string `json:"redirectUri,omitempty"`
	RefreshToken string `json:"refreshToken,omitempty"`
}

func normalizeChangelog(c *Changelog) {
	if c.Changes == nil {
		c.Changes = []ChangelogChange{}
	}
	if c.Entries == nil {
		c.Entries = []ChangelogEntry{}
	}
	for i := range c.Entries {
		if c.Entries[i].Media == nil {
			c.Entries[i].Media = []ChangelogMedia{}
		}
	}
}

func normalizeThread(t *Thread) {
	if t.Images == nil {
		t.Images = []Attachment{}
	}
	if t.Events == nil {
		t.Events = []RequestEvent{}
	}
	if t.Comments == nil {
		t.Comments = []Comment{}
	}
	for i := range t.Comments {
		if t.Comments[i].Images == nil {
			t.Comments[i].Images = []Attachment{}
		}
	}
}

func normalizeComment(c *Comment) {
	if c.Images == nil {
		c.Images = []Attachment{}
	}
}

func normalizeClaimHandoff(h *ClaimHandoff) {
	if h.Requests == nil {
		h.Requests = []ClaimableRequest{}
	}
}

func normalizeClaimPreview(p *ClaimPreview) {
	if p.Requests == nil {
		p.Requests = []ClaimableRequest{}
	}
}

func normalizeClaimConfirmResult(r *ClaimConfirmResult) {
	if r.ClaimedIDs == nil {
		r.ClaimedIDs = []string{}
	}
	if r.DismissedIDs == nil {
		r.DismissedIDs = []string{}
	}
}
