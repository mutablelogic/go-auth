// Copyright 2026 David Thorpe
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package httpclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	// Packages
	goauth "github.com/mutablelogic/go-auth"
	client "github.com/mutablelogic/go-client"
	httpresponse "github.com/mutablelogic/go-server/pkg/httpresponse"
)

///////////////////////////////////////////////////////////////////////////////
// TYPES

// Metadata is how a token for a resource is got: the resource's metadata,
// when it has it, and that of its authorization servers
type Metadata struct {
	Resource             ResourceMetadata `json:"resource,omitzero"`
	AuthorizationServers []ServerMetadata `json:"authorization_servers,omitempty"`
}

// ResourceMetadata is a protected resource's metadata, which says which
// authorization servers issue tokens for it
// https://datatracker.ietf.org/doc/html/rfc9728
type ResourceMetadata struct {
	Resource               string   `json:"resource,omitempty"`
	AuthorizationServers   []string `json:"authorization_servers,omitempty"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
	BearerMethodsSupported []string `json:"bearer_methods_supported,omitempty"`
	ResourceName           string   `json:"resource_name,omitempty"`
}

// ServerMetadata is an authorization server's metadata, which says where a
// person authorizes a client, a token is got, and a client is registered
// https://datatracker.ietf.org/doc/html/rfc8414
type ServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                     string   `json:"token_endpoint,omitempty"`
	RegistrationEndpoint              string   `json:"registration_endpoint,omitempty"`
	RevocationEndpoint                string   `json:"revocation_endpoint,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitempty"`
	GrantTypesSupported               []string `json:"grant_types_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	IssParameterSupported             bool     `json:"authorization_response_iss_parameter_supported,omitempty"`
}

///////////////////////////////////////////////////////////////////////////////
// GLOBALS

// The well-known paths of a resource's metadata, and of an authorization
// server's, as OAuth, and OpenID Connect, have them
const (
	ResourceMetadataPath = ".well-known/oauth-protected-resource"
	OAuthMetadataPath    = ".well-known/oauth-authorization-server"
	OIDCMetadataPath     = ".well-known/openid-configuration"
)

///////////////////////////////////////////////////////////////////////////////
// PUBLIC METHODS

// Discover returns how a token for the resource at the URL, or the client's
// endpoint, when it's empty, is got: its metadata, at its well-known path,
// with its path, or without, and that of its authorization servers, or of
// its origin, as an authorization server, when it says none. Returns
// ErrNotFound when no authorization server's metadata is found.
func (c *Client) Discover(ctx context.Context, resource string) (*Metadata, error) {
	if resource = strings.TrimSpace(resource); resource == "" {
		resource = c.endpoint
	}
	// The resource, which is the one asked for, even when it has no
	// metadata, so a token is asked for it, rather than another
	result := &Metadata{Resource: ResourceMetadata{Resource: resource}}
	if metadata, err := c.wellKnownResource(ctx, resource); err == nil {
		result.Resource = *metadata
	}
	issuers := result.Resource.AuthorizationServers
	if len(issuers) == 0 {
		issuers = []string{origin(resource)}
	}
	return c.servers(ctx, result, issuers)
}

// DiscoverWithError returns how a token is got, as the error, which is an
// AuthError, says, from the URL of the resource's metadata it has, when it
// has one, or otherwise as Discover does, for the client's endpoint.
// Returns the error, when it isn't an AuthError.
func (c *Client) DiscoverWithError(ctx context.Context, err error) (*Metadata, error) {
	authErr := AsAuthError(err)
	if authErr == nil {
		return nil, err
	}
	endpoint := strings.TrimSpace(authErr.Get("resource_metadata"))
	if endpoint == "" {
		return c.Discover(ctx, "")
	}
	resource, err := c.resource(ctx, endpoint, c.endpoint)
	if err != nil {
		return nil, err
	}
	result := &Metadata{Resource: *resource}
	issuers := result.Resource.AuthorizationServers
	if len(issuers) == 0 {
		issuers = []string{origin(c.endpoint)}
	}
	return c.servers(ctx, result, issuers)
}

// DiscoverResource returns the metadata of the resource, alone, without
// that of its authorization servers, such as for its name: from the URL of
// its metadata the error has, when it's an AuthError which has one, or
// otherwise at its well-known path, of the client's endpoint, with its
// path, or without. Returns ErrNotFound when it has none.
func (c *Client) DiscoverResource(ctx context.Context, err error) (*ResourceMetadata, error) {
	if authErr := AsAuthError(err); authErr != nil {
		if endpoint := strings.TrimSpace(authErr.Get("resource_metadata")); endpoint != "" {
			return c.resource(ctx, endpoint, c.endpoint)
		}
	}
	return c.wellKnownResource(ctx, c.endpoint)
}

///////////////////////////////////////////////////////////////////////////////
// PRIVATE METHODS

// resource returns the resource's metadata, at the URL, or
// ErrServiceUnavailable, when it can't be got, or doesn't say which
// resource it's of
func (c *Client) resource(ctx context.Context, endpoint, expected string) (*ResourceMetadata, error) {
	var metadata ResourceMetadata
	if err := c.metadata.DoWithContext(ctx, nil, &metadata, client.OptReqEndpoint(endpoint)); err != nil {
		return nil, goauth.ErrServiceUnavailable.Withf("resource metadata %q: %v", endpoint, err)
	} else if metadata.Resource == "" {
		return nil, goauth.ErrServiceUnavailable.Withf("resource metadata %q has no resource", endpoint)
	} else if !sameResource(metadata.Resource, expected) {
		// Another resource's, whose token isn't this one's, as RFC 9728 has
		// it
		return nil, goauth.ErrServiceUnavailable.Withf("resource metadata %q is of the resource %q, not %q", endpoint, metadata.Resource, expected)
	}
	return &metadata, nil
}

// wellKnownResource returns the metadata of the resource at the URL, at
// its well-known path, with its path, or without, or ErrNotFound, when
// neither is its metadata
func (c *Client) wellKnownResource(ctx context.Context, resource string) (*ResourceMetadata, error) {
	for _, endpoint := range wellKnown(resource, ResourceMetadataPath) {
		// A document which doesn't say which resource it's of, such as {},
		// isn't its metadata, so the next is tried
		if metadata, err := c.resource(ctx, endpoint, resource); err == nil {
			return metadata, nil
		}
	}
	return nil, goauth.ErrNotFound.Withf("no resource metadata for %q", resource)
}

// servers adds the metadata of each of the authorization servers, by their
// issuers, which have it, and returns the result, or ErrNotFound, when none
// have it
func (c *Client) servers(ctx context.Context, result *Metadata, issuers []string) (*Metadata, error) {
	var errs []error
	for _, issuer := range issuers {
		server, err := c.server(ctx, issuer)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		result.AuthorizationServers = append(result.AuthorizationServers, *server)
	}
	if len(result.AuthorizationServers) == 0 {
		// It's ErrNoMetadata only when each of them was
		for _, err := range errs {
			if !errors.Is(err, ErrNoMetadata) {
				return nil, goauth.ErrNotFound.Withf("no authorization server's metadata: %v", errors.Join(errs...))
			}
		}
		return nil, goauth.ErrNotFound.Withf("no authorization server's metadata: %w", errors.Join(errs...))
	}
	return result, nil
}

// server returns the authorization server's metadata, by its issuer, at
// OAuth's well-known path, or OpenID Connect's, which says where a token is
// got, and is of the issuer, as RFC 8414 has it, rather than another, such
// as another tenant's, at the root, or ErrNotFound, when it hasn't any, with why each of its well-known
// URLs which isn't missing, such as one which failed, or isn't metadata,
// wasn't, so it's known why
func (c *Client) server(ctx context.Context, issuer string) (*ServerMetadata, error) {
	var errs []error
	for _, path := range []string{OAuthMetadataPath, OIDCMetadataPath} {
		for _, endpoint := range wellKnown(issuer, path) {
			var metadata ServerMetadata
			if err := c.metadata.DoWithContext(ctx, nil, &metadata, client.OptReqEndpoint(endpoint)); err != nil {
				if !missing(err) {
					errs = append(errs, fmt.Errorf("%s: %w", endpoint, err))
				}
				continue
			} else if !sameIssuer(metadata.Issuer, issuer) {
				// Another issuer's, such as another tenant's, at the root
				errs = append(errs, fmt.Errorf("%s: is of the issuer %q, not %q", endpoint, metadata.Issuer, issuer))
				continue
			} else if metadata.TokenEndpoint == "" {
				errs = append(errs, fmt.Errorf("%s: has no token_endpoint", endpoint))
				continue
			}
			return &metadata, nil
		}
	}
	if len(errs) > 0 {
		return nil, goauth.ErrNotFound.Withf("authorization server %q has no metadata: %v", issuer, errors.Join(errs...))
	}
	return nil, goauth.ErrNotFound.Withf("authorization server %q has %w", issuer, ErrNoMetadata)
}

// ErrNoMetadata is wrapped by discovery's ErrNotFound when each of the
// authorization servers' well-known URLs was missing (404 or 405), rather
// than failed, or wasn't metadata, so the server isn't an authorization
// server, rather than one which couldn't be discovered
var ErrNoMetadata = errors.New("no metadata")

// missing returns true when the error is that what was asked for isn't
// there, which a well-known URL which isn't the one a server has is, so
// it's tried at another, rather than said to have failed
func missing(err error) bool {
	var httpErr httpresponse.Err
	return errors.As(err, &httpErr) && (httpErr == httpresponse.ErrNotFound || httpErr == httpresponse.Err(http.StatusMethodNotAllowed))
}

///////////////////////////////////////////////////////////////////////////////
// PRIVATE FUNCTIONS

// wellKnown returns the URLs of the well-known path of the URL: inserted
// between its host and its path, as RFC 8414 and RFC 9728 have it, then
// after its path, as OpenID Connect has it, and at its root, without
// those which are the same
func wellKnown(raw, path string) []string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	base := &url.URL{Scheme: u.Scheme, Host: u.Host}
	suffix := strings.Trim(u.EscapedPath(), "/")
	candidates := []string{}
	if suffix != "" {
		// A resource's path is inserted as it is, with a slash at its end,
		// when it has one, as RFC 9728 has it, as well as without, which
		// some servers use, while an issuer's is without, as RFC 8414 has it
		if path == ResourceMetadataPath && strings.HasSuffix(u.EscapedPath(), "/") {
			candidates = append(candidates, base.JoinPath(path, suffix).String()+"/")
		}
		candidates = append(candidates, base.JoinPath(path, suffix).String(), base.JoinPath(suffix, path).String())
	}
	candidates = append(candidates, base.JoinPath(path).String())
	seen := map[string]bool{}
	result := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if !seen[candidate] {
			seen[candidate] = true
			result = append(result, candidate)
		}
	}
	return result
}

// sameResource returns whether the resource metadata's resource is the
// resource's: the same, apart from a slash at the end of its path, or, as
// some servers say, its origin, or a parent of its path, with the same
// scheme and host, and without a query, or fragment. Another host's, or
// another path's, such as a sibling's, isn't.
func sameResource(metadata, resource string) bool {
	// A resource is sent as it's named, so one with spaces isn't one
	resource = strings.TrimSpace(resource)
	if metadata == "" || metadata != strings.TrimSpace(metadata) {
		return false
	}
	m, err := url.Parse(metadata)
	if err != nil || m.RawQuery != "" || m.Fragment != "" || m.User != nil {
		return false
	}
	r, err := url.Parse(resource)
	if err != nil || !strings.EqualFold(m.Scheme, r.Scheme) || !strings.EqualFold(m.Host, r.Host) || m.Host == "" {
		return false
	}
	parent, path := strings.TrimRight(m.EscapedPath(), "/"), strings.TrimRight(r.EscapedPath(), "/")
	return parent == path || strings.HasPrefix(path, parent+"/")
}

// sameIssuer returns true when the metadata's issuer is the issuer,
// exactly, as RFC 8414 and OpenID Connect have it, as one with a slash at
// its end can be another, apart from a host's, with or without its slash,
// which are the same URL, as RFC 3986 has it, as Google's resources name
// https://accounts.google.com/, whose metadata's is without it
func sameIssuer(metadata, issuer string) bool {
	metadata, issuer = strings.TrimSpace(metadata), strings.TrimSpace(issuer)
	if metadata == "" {
		return false
	} else if metadata == issuer {
		return true
	}
	m, r := rootOf(metadata), rootOf(issuer)
	return m != "" && m == r
}

// rootOf returns the URL, without its slash, when it's a host's, with no
// path, but that slash, and no query, fragment, or user, or nothing
func rootOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.User != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// origin returns the URL's scheme, and host, or nothing, when it isn't one
func origin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
}
