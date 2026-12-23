package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Split mode. `kvault keeper` runs Core behind a unix socket and holds the
// master key. `kvault front` runs the agent-facing listener and reaches the
// keeper through keeperClient. A bug in the front's parsing of untrusted
// input then exposes no key material: the most a compromised front can do
// is ask the keeper for requests that the policy would have allowed anyway.

const (
	hdrToken = "X-Kvault-Token"
	hdrHost  = "X-Kvault-Host"
	hdrMode  = "X-Kvault-Mode"
	hdrURI   = "X-Kvault-Uri"
	// hdrRemote carries the agent's peer address as the front saw it. The
	// keeper has to take the front's word for it.
	hdrRemote = "X-Kvault-Remote"
)

func callerFrom(h http.Header) Caller {
	return Caller{Token: h.Get(hdrToken), Remote: h.Get(hdrRemote)}
}

func stripInternal(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-kvault-") {
			h.Del(k)
		}
	}
}

func keeperHandler(c *Core) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /check", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(c.Check(callerFrom(r.Header), r.Header.Get(hdrHost), r.Header.Get(hdrMode)))
	})
	mux.HandleFunc("POST /note", func(w http.ResponseWriter, r *http.Request) {
		h := r.Header
		c.Note(callerFrom(h), h.Get(hdrMode), clip(h.Get("X-Kvault-Method"), 16), h.Get(hdrHost), clip(h.Get(hdrURI), 512), h.Get("X-Kvault-Decision"), clip(h.Get("X-Kvault-Reason"), 300))
	})
	api := func(w http.ResponseWriter, r *http.Request) {
		remote := r.Header.Get(hdrRemote)
		stripInternal(r.Header)
		c.API(w, r, remote)
	}
	for _, p := range []string{"/app", "/v1/", "/auth/", "/static/"} {
		mux.HandleFunc(p, api)
	}
	mux.HandleFunc("/fwd", func(w http.ResponseWriter, r *http.Request) {
		who, hostport, mode, uri := callerFrom(r.Header), r.Header.Get(hdrHost), r.Header.Get(hdrMode), r.Header.Get(hdrURI)
		stripInternal(r.Header)
		u, err := url.Parse("https://" + displayHost(hostport) + uri)
		if err != nil || !strings.HasPrefix(uri, "/") || !validHostPort(hostport) || u.Host != displayHost(hostport) || u.User != nil {
			http.Error(w, "kvault: malformed keeper request", http.StatusBadRequest)
			return
		}
		if mode != "gateway" {
			mode = "mitm"
		}
		r.URL = u
		c.Forward(w, r, who, hostport, mode)
	})
	return mux
}

type keeperClient struct{ hc *http.Client }

func newKeeperClient(socket string) *keeperClient { return &keeperClient{hc: unixClient(socket)} }

// API passes a people-facing request through to the keeper, credentials
// (Authorization header or login cookie) included.
func (k *keeperClient) API(w http.ResponseWriter, r *http.Request, remote string) {
	out := r.Clone(r.Context())
	out.URL = &url.URL{Scheme: "http", Host: "keeper", Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	out.Host, out.RequestURI = "keeper", ""
	if r.ContentLength == 0 {
		out.Body = http.NoBody
	}
	stripInternal(out.Header)
	stripHop(out.Header)
	out.Header.Set(hdrRemote, remote)
	resp, err := k.hc.Transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "kvault: keeper unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for key, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(key, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (k *keeperClient) Note(who Caller, mode, method, hostport, path, decision, reason string) {
	req, _ := http.NewRequest(http.MethodPost, "http://keeper/note", nil)
	req.Header.Set(hdrToken, who.Token)
	req.Header.Set(hdrRemote, who.Remote)
	req.Header.Set(hdrHost, hostport)
	req.Header.Set(hdrMode, mode)
	req.Header.Set(hdrURI, path)
	req.Header.Set("X-Kvault-Method", method)
	req.Header.Set("X-Kvault-Decision", decision)
	req.Header.Set("X-Kvault-Reason", reason)
	if resp, err := k.hc.Do(req); err == nil {
		resp.Body.Close()
	}
}

func (k *keeperClient) Check(who Caller, hostport, mode string) Verdict {
	req, _ := http.NewRequest(http.MethodPost, "http://keeper/check", nil)
	req.Header.Set(hdrToken, who.Token)
	req.Header.Set(hdrRemote, who.Remote)
	req.Header.Set(hdrHost, hostport)
	req.Header.Set(hdrMode, mode)
	resp, err := k.hc.Do(req)
	if err != nil {
		return Verdict{Action: "deny"} // fail closed
	}
	defer resp.Body.Close()
	var v Verdict
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&v) != nil {
		return Verdict{Action: "deny"}
	}
	return v
}

func (k *keeperClient) Forward(w http.ResponseWriter, r *http.Request, who Caller, hostport, mode string) {
	out := r.Clone(r.Context())
	uri := r.URL.RequestURI()
	out.URL = &url.URL{Scheme: "http", Host: "keeper", Path: "/fwd"}
	out.Host, out.RequestURI = "keeper", ""
	if r.ContentLength == 0 {
		out.Body = http.NoBody
	}
	stripInternal(out.Header) // an agent must not be able to forge these
	websocket := wantsWebSocket(out.Header)
	stripHop(out.Header)
	if websocket {
		out.Header.Set("Connection", "Upgrade")
		out.Header.Set("Upgrade", "websocket")
	}
	out.Header.Set(hdrToken, who.Token)
	out.Header.Set(hdrRemote, who.Remote)
	out.Header.Set(hdrHost, hostport)
	out.Header.Set(hdrMode, mode)
	out.Header.Set(hdrURI, uri)
	resp, err := k.hc.Transport.RoundTrip(out)
	if err != nil {
		http.Error(w, "kvault: keeper unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for key, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(key, v)
		}
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		splice(w, resp, nil) // the keeper watches for revocation and idleness
		return
	}
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(flushWriter{w}, resp.Body); err != nil {
		panic(http.ErrAbortHandler) // the keeper cut the response; do not pass it on as complete
	}
}
