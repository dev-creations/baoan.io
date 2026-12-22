package sync

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/agentvault"
)

func DefaultRegistry(allowedSyncDir string, allowPrivate bool) map[string]Provider {
	providers := []Provider{
		&CoolifyProvider{AllowPrivate: allowPrivate},
		&GitHubActionsProvider{AllowPrivate: allowPrivate},
		&GitLabCIProvider{AllowPrivate: allowPrivate},
		&CloudflareWorkersProvider{AllowPrivate: allowPrivate},
		&VercelProvider{AllowPrivate: allowPrivate},
		&KubernetesProvider{AllowPrivate: allowPrivate},
		&WebhookProvider{AllowPrivate: allowPrivate},
		&DotenvFileProvider{AllowedBaseDir: allowedSyncDir},
	}
	reg := make(map[string]Provider, len(providers))
	for _, p := range providers {
		reg[p.Meta().ID] = p
	}
	return reg
}

func validateHTTPURL(raw, fieldName string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s must be a valid http:// or https:// URL", fieldName)
	}
	return nil
}

func newSafeSyncHTTPClient(timeout time.Duration, allowPrivate, skipTLS bool) *http.Client {
	return &http.Client{
		Timeout: timeout,
		// Never automatically follow redirects when sending secrets or bearer tokens
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: agentvault.NewSafeDialContext(allowPrivate),
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: skipTLS, //nolint:gosec
			},
		},
	}
}
