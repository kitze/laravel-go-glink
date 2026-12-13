package glink

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var validBackgroundColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{3,8}$|^[a-zA-Z]{3,32}$`)

// EmbedKind identifies which Glink embed page to build a URL for.
type EmbedKind string

const (
	EmbedKindWidget           EmbedKind = "widget"
	EmbedKindCreateRequest    EmbedKind = "create-request"
	EmbedKindChangelogSummary EmbedKind = "changelog-summary"
	EmbedKindVersionSummary   EmbedKind = "version-summary"
)

// EmbedOptions configures BuildEmbedURL.
type EmbedOptions struct {
	Kind            EmbedKind
	Theme           string
	BackgroundColor string
	Token           string
	ActivationID    string
	Slug            string
	Version         string
	VersionFrom     string
	VersionTo       string
	ContentOnly     bool
	Channel         string
	App             string
	Mode            string
	Switcher        *bool
}

// BuildEmbedURL constructs a themed Glink embed URL for widget, create-request,
// changelog-summary, or version-summary embeds.
func BuildEmbedURL(baseURL, username, projectSlug string, opts EmbedOptions) (string, error) {
	base := strings.TrimSpace(baseURL)
	if base == "" {
		base = DefaultBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return "", errors.New("glink: invalid baseURL for embed")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Always allowed.
	case "http":
		if !isLocalhostHost(u.Hostname()) {
			return "", fmt.Errorf("glink: insecure embed baseURL %q (use https or localhost)", base)
		}
	default:
		return "", fmt.Errorf("glink: unsupported embed baseURL scheme %q", u.Scheme)
	}

	user := strings.TrimSpace(username)
	slug := strings.TrimSpace(projectSlug)
	if user == "" || slug == "" {
		return "", errors.New("glink: username and projectSlug are required to build embed URL")
	}
	if err := validateEmbedSegment("username", user); err != nil {
		return "", err
	}
	if err := validateEmbedSegment("projectSlug", slug); err != nil {
		return "", err
	}

	kind := opts.Kind
	if kind == "" {
		kind = EmbedKindWidget
	}

	segments := []string{user, slug}
	switch kind {
	case EmbedKindWidget:
		segments = append(segments, "widget")
	case EmbedKindCreateRequest:
		segments = append(segments, "create-request")
	case EmbedKindChangelogSummary:
		cSlug := strings.TrimSpace(opts.Slug)
		vFrom := strings.TrimSpace(opts.VersionFrom)
		vTo := strings.TrimSpace(opts.VersionTo)
		switch {
		case cSlug != "":
			if err := validateEmbedSegment("slug", cSlug); err != nil {
				return "", err
			}
			segments = append(segments, "changelog", cSlug, "summary")
		case vFrom != "" && vTo != "":
			if err := validateEmbedSegment("versionFrom", vFrom); err != nil {
				return "", err
			}
			if err := validateEmbedSegment("versionTo", vTo); err != nil {
				return "", err
			}
			segments = append(segments, "changelog", "summary", vFrom, vTo)
		default:
			return "", errors.New("glink: changelog-summary requires slug or versionFrom and versionTo")
		}
		if opts.ContentOnly {
			segments = append(segments, "content")
		}
	case EmbedKindVersionSummary:
		ver := strings.TrimSpace(opts.Version)
		if ver == "" {
			return "", errors.New("glink: version-summary requires version")
		}
		if err := validateEmbedSegment("version", ver); err != nil {
			return "", err
		}
		segments = append(segments, "changelog", "v", ver)
		if opts.ContentOnly {
			segments = append(segments, "content")
		} else {
			segments = append(segments, "summary")
		}
	default:
		return "", fmt.Errorf("glink: unsupported embed kind %q", kind)
	}

	escaped := make([]string, len(segments))
	for i, segment := range segments {
		escaped[i] = url.PathEscape(segment)
	}
	u = u.JoinPath(escaped...)
	u.Fragment = ""

	q := url.Values{}
	theme := strings.ToLower(strings.TrimSpace(opts.Theme))
	if theme == "light" || theme == "dark" {
		q.Set("theme", theme)
	}
	if bg := strings.TrimSpace(opts.BackgroundColor); bg != "" {
		if !validBackgroundColorRe.MatchString(bg) {
			return "", fmt.Errorf("glink: invalid backgroundColor %q", bg)
		}
		q.Set("backgroundColor", bg)
	}
	if tok := strings.TrimSpace(opts.Token); tok != "" {
		q.Set("token", tok)
	}
	if act := strings.TrimSpace(opts.ActivationID); act != "" {
		q.Set("activationId", act)
	}
	if kind == EmbedKindWidget {
		if ch := strings.TrimSpace(opts.Channel); ch != "" {
			clean, err := validateScopeToken("channel", ch)
			if err != nil {
				return "", err
			}
			q.Set("channel", clean)
		}
		if app := strings.TrimSpace(opts.App); app != "" {
			clean, err := validateScopeToken("app", app)
			if err != nil {
				return "", err
			}
			q.Set("app", clean)
		}
		if mode := strings.TrimSpace(opts.Mode); mode != "" {
			clean, err := validateVisibilityMode(mode)
			if err != nil {
				return "", err
			}
			q.Set("mode", clean)
		}
		if opts.Switcher != nil {
			if *opts.Switcher {
				q.Set("switcher", "true")
			} else {
				q.Set("switcher", "false")
			}
		}
	}
	u.RawQuery = q.Encode()

	return u.String(), nil
}

func isLocalhostHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

func validateEmbedSegment(name, seg string) error {
	if seg == "." || seg == ".." || strings.ContainsAny(seg, `/\`) {
		return fmt.Errorf("glink: invalid %s path segment %q", name, seg)
	}
	return nil
}
