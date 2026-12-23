package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// sigv4Spec is the encrypted value of a "sigv4" secret.
type sigv4Spec struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
	Region          string `json:"region"`
	Service         string `json:"service"`
}

func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }

// strictJSON decodes a secret's JSON and refuses fields it does not know:
// a misspelt "refresh_tokn" should be an error at the keyboard, not a
// secret that quietly lacks its refresh token.
func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected data after the JSON object")
	}
	return nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// uriEncode percent-encodes everything except RFC 3986 unreserved
// characters and, optionally, the slash.
func uriEncode(s string, keepSlash bool) string {
	const hexdigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~', c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexdigits[c>>4])
			b.WriteByte(hexdigits[c&15])
		}
	}
	return b.String()
}

// signV4 signs r in place with AWS Signature Version 4. bodyHash is the hex
// SHA-256 of the request body. Any credential headers already on the
// request are replaced.
func signV4(r *http.Request, bodyHash string, c sigv4Spec, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	for _, h := range []string{"Authorization", "X-Amz-Date", "X-Amz-Security-Token", "X-Amz-Content-Sha256"} {
		r.Header.Del(h)
	}
	r.Header.Set("X-Amz-Date", amzDate)
	signed := map[string]string{"host": r.URL.Host, "x-amz-date": amzDate}
	if c.SessionToken != "" {
		r.Header.Set("X-Amz-Security-Token", c.SessionToken)
		signed["x-amz-security-token"] = c.SessionToken
	}
	if r.ContentLength > 0 {
		signed["content-length"] = strconv.FormatInt(r.ContentLength, 10)
	}
	if c.Service == "s3" {
		r.Header.Set("X-Amz-Content-Sha256", bodyHash)
		signed["x-amz-content-sha256"] = bodyHash
	}
	// Every other x-amz-* header the caller sent is covered too. For AWS
	// JSON APIs the operation is named in X-Amz-Target, not in the path.
	for name, vals := range r.Header {
		if l := strings.ToLower(name); strings.HasPrefix(l, "x-amz-") {
			if _, done := signed[l]; !done {
				signed[l] = strings.Join(vals, ",")
			}
		}
	}
	names := make([]string, 0, len(signed))
	for n := range signed {
		names = append(names, n)
	}
	sort.Strings(names)
	var headers strings.Builder
	for _, n := range names {
		// Trimmed, and runs of spaces collapsed, as the SigV4 specification
		// canonicalises header values.
		headers.WriteString(n + ":" + strings.Join(strings.Fields(signed[n]), " ") + "\n")
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if c.Service != "s3" {
		path = uriEncode(path, true) // every service but S3 encodes the path twice
	}
	q := r.URL.Query()
	for k := range q {
		sort.Strings(q[k])
	}
	query := strings.ReplaceAll(q.Encode(), "+", "%20")
	canonical := strings.Join([]string{r.Method, path, query, headers.String(), strings.Join(names, ";"), bodyHash}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	scope := date + "/" + c.Region + "/" + c.Service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	key := hmacSHA256([]byte("AWS4"+c.SecretAccessKey), date)
	key = hmacSHA256(key, c.Region)
	key = hmacSHA256(key, c.Service)
	key = hmacSHA256(key, "aws4_request")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/"+scope+
		", SignedHeaders="+strings.Join(names, ";")+", Signature="+hex.EncodeToString(hmacSHA256(key, toSign)))
}

func parseSigV4(b []byte) (*sigv4Spec, error) {
	var c sigv4Spec
	if err := strictJSON(b, &c); err != nil {
		return nil, fmt.Errorf("sigv4 secret must be a JSON object: %w", err)
	}
	if c.AccessKeyID == "" || len(c.SecretAccessKey) < 8 || c.Region == "" || c.Service == "" {
		return nil, errors.New("sigv4 secret needs access_key_id, secret_access_key, region and service")
	}
	return &c, nil
}

// maxSignedBody bounds how much of a request kvault buffers to hash it.
const maxSignedBody = 32 << 20

// hmacSpec is the encrypted value of an "hmac" secret: a key that signs a
// string built from the request, with the result placed in a header.
//
// Payload is a template. {header:Name} is the value of a request header,
// {method} and {path} are the request line. iFlow, for example, signs
// "{header:User-Agent}:{header:session-id}:{header:x-iflow-timestamp}"
// into x-iflow-signature.
//
// If the secret also has --header, Key itself is injected there as usual.
type hmacSpec struct {
	Key        string `json:"key"`
	SignHeader string `json:"sign_header"`
	Payload    string `json:"payload"`
	Encoding   string `json:"encoding,omitempty"` // hex (default) or base64
}

var hmacRef = regexp.MustCompile(`\{(method|path|query|header:[A-Za-z0-9-]+)\}`)

func parseHMAC(b []byte) (*hmacSpec, error) {
	var c hmacSpec
	if err := strictJSON(b, &c); err != nil {
		return nil, fmt.Errorf("hmac secret must be a JSON object: %w", err)
	}
	if len(c.Key) < 8 || c.SignHeader == "" || c.Payload == "" {
		return nil, errors.New("hmac secret needs key (at least 8 characters), sign_header and payload")
	}
	if rest := hmacRef.ReplaceAllString(c.Payload, ""); strings.ContainsAny(rest, "{}") {
		return nil, errors.New("hmac payload may only use {method}, {path}, {query} and {header:Name}")
	}
	// Two fields side by side could trade characters between them without
	// changing what is signed.
	if strings.Contains(hmacRef.ReplaceAllString(c.Payload, "\x00"), "\x00\x00") {
		return nil, errors.New("hmac payload needs a separator between fields, e.g. {method}:{path}")
	}
	if c.Encoding != "" && c.Encoding != "hex" && c.Encoding != "base64" {
		return nil, errors.New("hmac encoding must be hex or base64")
	}
	return &c, nil
}

// sign computes the signature for r and sets it, replacing whatever the
// caller put in that header. It refuses a request that repeats a signed
// header: only one value would be signed while all of them were sent.
func (c *hmacSpec) sign(r *http.Request) (string, error) {
	var bad error
	// The characters the template puts between fields. A header value that
	// contains one could shift where a field ends: "p:q" + "r" and "p" +
	// "q:r" would sign the same.
	seps := hmacRef.ReplaceAllString(c.Payload, "")
	payload := hmacRef.ReplaceAllStringFunc(c.Payload, func(m string) string {
		switch ref := m[1 : len(m)-1]; {
		case ref == "method":
			return r.Method
		case ref == "path":
			return r.URL.EscapedPath()
		case ref == "query":
			return r.URL.RawQuery
		default:
			name := strings.TrimPrefix(ref, "header:")
			switch len(r.Header.Values(name)) {
			case 0:
				bad = fmt.Errorf("the request lacks header %s, which the signature covers", name)
			case 1:
			default:
				bad = fmt.Errorf("signed header %s is repeated", name)
			}
			v := r.Header.Get(name)
			if seps != "" && strings.ContainsAny(v, seps) {
				bad = fmt.Errorf("header %s contains a character the signature uses as a separator", name)
			}
			return v
		}
	})
	if bad != nil {
		return "", bad
	}
	mac := hmacSHA256([]byte(c.Key), payload)
	sig := hex.EncodeToString(mac)
	if c.Encoding == "base64" {
		sig = base64.StdEncoding.EncodeToString(mac)
	}
	r.Header.Set(c.SignHeader, sig)
	return sig, nil
}

// sigQuerySpec is the encrypted value of a "sigquery" secret: the scheme
// exchange APIs use. The API key travels in a header; the request is
// authenticated by a signature over the query string and body, appended as
// a query parameter.
//
// kvault sets the timestamp itself, so an agent cannot have requests signed
// for a later time, and discards any signature the caller supplied.
type sigQuerySpec struct {
	APIKey       string `json:"api_key"`
	APIKeyHeader string `json:"api_key_header,omitempty"` // default X-MBX-APIKEY
	Algo         string `json:"algo,omitempty"`           // hmac-sha256 (default), ed25519, rsa-sha256
	Secret       string `json:"secret,omitempty"`         // for hmac-sha256
	PrivateKey   string `json:"private_key_pem,omitempty"`
	SigParam     string `json:"sig_param,omitempty"` // default signature
	TsParam      string `json:"ts_param,omitempty"`  // default timestamp; "-" leaves the caller's alone
}

func parseSigQuery(b []byte) (*sigQuerySpec, error) {
	var c sigQuerySpec
	if err := strictJSON(b, &c); err != nil {
		return nil, fmt.Errorf("sigquery secret must be a JSON object: %w", err)
	}
	if c.APIKeyHeader == "" {
		c.APIKeyHeader = "X-MBX-APIKEY"
	}
	if c.Algo == "" {
		c.Algo = "hmac-sha256"
	}
	if c.SigParam == "" {
		c.SigParam = "signature"
	}
	if c.TsParam == "" {
		c.TsParam = "timestamp"
	}
	if len(c.APIKey) < 8 {
		return nil, errors.New("sigquery secret needs api_key (at least 8 characters)")
	}
	switch c.Algo {
	case "hmac-sha256":
		if len(c.Secret) < 8 {
			return nil, errors.New("sigquery with hmac-sha256 needs secret (at least 8 characters)")
		}
	case "ed25519", "rsa-sha256":
		if _, err := c.signer(); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("sigquery algo must be hmac-sha256, ed25519 or rsa-sha256")
	}
	return &c, nil
}

func (c *sigQuerySpec) signer() (crypto.Signer, error) {
	blk, _ := pem.Decode([]byte(c.PrivateKey))
	if blk == nil {
		return nil, errors.New("private_key_pem is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("private_key_pem must be a PKCS#8 private key")
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key cannot sign")
	}
	switch s.(type) {
	case ed25519.PrivateKey:
		if c.Algo != "ed25519" {
			return nil, errors.New("key is Ed25519 but algo is " + c.Algo)
		}
	case *rsa.PrivateKey:
		if c.Algo != "rsa-sha256" {
			return nil, errors.New("key is RSA but algo is " + c.Algo)
		}
	default:
		return nil, errors.New("unsupported private key type")
	}
	return s, nil
}

// dropParam removes every key=value pair for key from a raw query string
// without re-encoding the rest: the bytes that are signed must be the bytes
// that are sent.
func dropParam(raw, key string) string {
	if raw == "" {
		return ""
	}
	kept := strings.Split(raw, "&")[:0]
	for _, pair := range strings.Split(raw, "&") {
		k, _, _ := strings.Cut(pair, "=")
		if dk, err := url.QueryUnescape(k); pair != "" && (err != nil || dk != key) {
			kept = append(kept, pair)
		}
	}
	return strings.Join(kept, "&")
}

// dropParamFold is dropParam ignoring case, for a parameter kvault itself
// supplies: "API_KEY=x" must not ride along beside the injected "api_key".
func dropParamFold(raw, key string) string {
	if raw == "" {
		return ""
	}
	kept := strings.Split(raw, "&")[:0]
	for _, pair := range strings.Split(raw, "&") {
		k, _, _ := strings.Cut(pair, "=")
		if dk, err := url.QueryUnescape(k); pair != "" && (err != nil || !strings.EqualFold(dk, key)) {
			kept = append(kept, pair)
		}
	}
	return strings.Join(kept, "&")
}

// sign rewrites r's query: the caller's signature (and timestamp) are
// dropped, kvault's timestamp is added, and the signature over query+body
// is appended. It returns the signature so it can be scrubbed from the
// response.
func (c *sigQuerySpec) sign(r *http.Request, body []byte, now time.Time) (string, error) {
	q := dropParam(r.URL.RawQuery, c.SigParam)
	bodyStr := string(body)
	if c.TsParam != "-" {
		q = dropParam(q, c.TsParam)
		// A timestamp in the body would give the upstream two to choose from.
		if f, err := url.ParseQuery(bodyStr); err == nil && (f.Has(c.TsParam) || f.Has(c.SigParam)) {
			return "", errors.New("timestamp and signature belong in the query string, not the body")
		}
		if q != "" {
			q += "&"
		}
		q += c.TsParam + "=" + strconv.FormatInt(now.UnixMilli(), 10)
	}
	payload := q + bodyStr
	var sig string
	switch c.Algo {
	case "hmac-sha256":
		sig = hex.EncodeToString(hmacSHA256([]byte(c.Secret), payload))
	default:
		s, err := c.signer()
		if err != nil {
			return "", err
		}
		var raw []byte
		if c.Algo == "ed25519" {
			raw, err = s.Sign(rand.Reader, []byte(payload), crypto.Hash(0))
		} else {
			d := sha256.Sum256([]byte(payload))
			raw, err = s.Sign(rand.Reader, d[:], crypto.SHA256)
		}
		if err != nil {
			return "", err
		}
		sig = base64.StdEncoding.EncodeToString(raw)
	}
	r.URL.RawQuery = q + "&" + c.SigParam + "=" + url.QueryEscape(sig)
	r.Header.Set(c.APIKeyHeader, c.APIKey)
	return sig, nil
}
