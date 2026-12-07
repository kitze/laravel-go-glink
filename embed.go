package glink

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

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
}

// BuildEmbedURL constructs a themed Glink embed URL for widget, create-request,
// changelog-summary, or version-summary embeds.
func BuildEmbedURL(baseURL, username, projectSlug string, opts EmbedOptions) (string, error) {
	base := strings.TrimSpace(baseURL)
	if base == "" {
		base = DefaultBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("glink: invalid baseURL for embed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("glink: unsupported embed baseURL scheme %q", u.Scheme)
	}

	user := strings.TrimSpace(username)
	slug := strings.TrimSpace(projectSlug)
	if user == "" || slug == "" {
		return "", errors.New("glink: username and projectSlug are required to build embed URL")
	}

	kind := opts.Kind
	if kind == "" {
		kind = EmbedKindWidget
	}

	prefix := "/" + url.PathEscape(user) + "/" + url.PathEscape(slug)
	var embedPath string
	switch kind {
	case EmbedKindWidget:
		embedPath = prefix + "/widget"
	case EmbedKindCreateRequest:
		embedPath = prefix + "/create-request"
	case EmbedKindChangelogSummary:
		cSlug := strings.TrimSpace(opts.Slug)
		vFrom := strings.TrimSpace(opts.VersionFrom)
		vTo := strings.TrimSpace(opts.VersionTo)
		switch {
		case cSlug != "":
			embedPath = prefix + "/changelog/" + url.PathEscape(cSlug) + "/summary"
		case vFrom != "" && vTo != "":
			embedPath = prefix + "/changelog/summary/" + url.PathEscape(vFrom) + "/" + url.PathEscape(vTo)
		default:
			return "", errors.New("glink: changelog-summary requires slug or versionFrom and versionTo")
		}
		if opts.ContentOnly {
			embedPath += "/content"
		}
	case EmbedKindVersionSummary:
		ver := strings.TrimSpace(opts.Version)
		if ver == "" {
			return "", errors.New("glink: version-summary requires version")
		}
		embedPath = prefix + "/changelog/v/" + url.PathEscape(ver)
		if opts.ContentOnly {
			embedPath += "/content"
		} else {
			embedPath += "/summary"
		}
	default:
		return "", fmt.Errorf("glink: unsupported embed kind %q", kind)
	}

	basePath := strings.TrimRight(u.Path, "/")
	u.Path = basePath + embedPath
	u.RawPath = ""
	u.Fragment = ""

	q := url.Values{}
	theme := strings.ToLower(strings.TrimSpace(opts.Theme))
	if theme == "light" || theme == "dark" {
		q.Set("theme", theme)
	}
	if bg := strings.TrimSpace(opts.BackgroundColor); bg != "" {
		q.Set("backgroundColor", bg)
	}
	if tok := strings.TrimSpace(opts.Token); tok != "" {
		q.Set("token", tok)
	}
	if act := strings.TrimSpace(opts.ActivationID); act != "" {
		q.Set("activationId", act)
	}
	u.RawQuery = q.Encode()

	return u.String(), nil
}
