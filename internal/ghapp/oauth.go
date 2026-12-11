package ghapp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OAuth is the app's user sign-in (the web application flow). The user
// token is used for two calls, who the user is and which installations of
// the app the user can see, and is then discarded.
type OAuth struct {
	ClientID     string
	ClientSecret string
	WebBase      string // https://github.com
	APIBase      string // https://api.github.com
	APIVersion   string // DefaultAPIVersion when empty
	HTTP         *http.Client
}

// AuthorizeURL is where the browser is sent; state ties the callback to the
// browser that started the flow.
func (o OAuth) AuthorizeURL(redirect, state string) string {
	q := url.Values{"client_id": {o.ClientID}, "redirect_uri": {redirect}, "state": {state}}
	return o.WebBase + "/login/oauth/authorize?" + q.Encode()
}

// UserToken is GitHub's answer to the code exchange. With expiring tokens
// enabled (the default for new apps) it lasts eight hours.
type UserToken struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	Error       string `json:"error"`
}

// Exchange trades the callback code for a user token.
func (o OAuth) Exchange(ctx context.Context, code, redirect string) (UserToken, error) {
	form := url.Values{"client_id": {o.ClientID}, "client_secret": {o.ClientSecret}, "code": {code}, "redirect_uri": {redirect}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, o.WebBase+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := o.HTTP.Do(req)
	if err != nil {
		return UserToken{}, err
	}
	defer resp.Body.Close()
	var t UserToken
	if err := json.NewDecoder(resp.Body).Decode(&t); err != nil {
		return t, err
	}
	if t.Error != "" || t.AccessToken == "" {
		return t, fmt.Errorf("code exchange refused: %s", t.Error)
	}
	return t, nil
}

// Identity is who signed in and which installations they can see.
type Identity struct {
	UserID        int64
	Login         string
	Installations []int64
}

// Identify reads the user and the app installations visible to the user.
func (o OAuth) Identify(ctx context.Context, t UserToken) (Identity, error) {
	c := &Client{Base: o.APIBase, APIVersion: o.APIVersion, HTTP: o.HTTP, UserAgent: "rotation-autopilot", MaxWait: 10 * time.Second, Remaining: -1,
		Auth: func(context.Context) (string, error) { return t.AccessToken, nil }}
	var u struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if err := c.Do(ctx, http.MethodGet, "/user", nil, &u); err != nil {
		return Identity{}, err
	}
	id := Identity{UserID: u.ID, Login: u.Login}
	for page := 1; page <= 10; page++ {
		var r struct {
			Installations []struct {
				ID int64 `json:"id"`
			} `json:"installations"`
		}
		if err := c.Do(ctx, http.MethodGet, fmt.Sprintf("/user/installations?per_page=100&page=%d", page), nil, &r); err != nil {
			return id, err
		}
		for _, i := range r.Installations {
			id.Installations = append(id.Installations, i.ID)
		}
		if len(r.Installations) < 100 {
			break
		}
	}
	return id, nil
}
