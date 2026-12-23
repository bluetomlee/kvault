package main

// Round 15: the people-facing web surface (/app, /auth/*, /v1/*).
// Every test fails when the property it guards does not hold.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"
)

// ---------- helpers ----------

type adv15Resp struct {
	code int
	hdr  http.Header
	body string
	ck   []*http.Cookie
}

func adv15Do(t *testing.T, method, u string, hdr map[string]string, cookies []*http.Cookie, body string) adv15Resp {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return adv15Resp{resp.StatusCode, resp.Header, string(b), resp.Cookies()}
}

func adv15Bearer(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

// adv15Start begins a browser login and stops just before the callback is
// visited: it returns the binding cookie and the callback URL.
func (te *teamEnv) adv15Start(t *testing.T, email, dept, query string, groups ...string) (*http.Cookie, string) {
	t.Helper()
	te.idp.mu.Lock()
	te.idp.who = map[string]any{"sub": "id-" + email, "email": email, "email_verified": true, "groups": groups, "department": dept}
	te.idp.mu.Unlock()
	r1 := adv15Do(t, "GET", te.origin+"/auth/login"+query, nil, nil, "")
	if r1.code != 302 {
		t.Fatalf("login start: %d %s", r1.code, r1.body)
	}
	var kvs *http.Cookie
	for _, c := range r1.ck {
		if c.Name == "kvs" || c.Name == "__Host-kvs" {
			kvs = c
		}
	}
	idpClient := te.idp.srv.Client()
	idpClient.CheckRedirect = noRedirect.CheckRedirect
	r2, err := idpClient.Get(r1.hdr.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	return kvs, r2.Header.Get("Location")
}

// adv15Browser logs a person in the way a browser does and returns the
// login cookie and the final response.
func (te *teamEnv) adv15Browser(t *testing.T, email, dept, query string, groups ...string) (*http.Cookie, adv15Resp) {
	t.Helper()
	kvs, cb := te.adv15Start(t, email, dept, query, groups...)
	r := adv15Do(t, "GET", cb, nil, []*http.Cookie{kvs}, "")
	for _, c := range r.ck {
		if c.Name == "kvh" {
			return c, r
		}
	}
	return nil, r
}

// adv15Scene: a high-tier secret, a stored agent that may use it, and an
// approver with a registered key.
type adv15Scene struct {
	te     *teamEnv
	agent  string
	bob    string
	bobKey *softKey
}

func adv15Setup(t *testing.T) *adv15Scene {
	te := setupTeam(t, false)
	s := static("infra/deploy", "secret-value-for-infra-deploy", te.host)
	s.Tier, s.Header = "high", "Authorization"
	mustSet(t, te.store, s)
	sc := &adv15Scene{te: te, agent: mustAgent(t, te.store, "bot", "", "infra/deploy"), bobKey: newSoftKey()}
	sc.bob = te.login(t, "bob@corp.test", "ops", "approvers")
	te.enroll(t, sc.bob, sc.bobKey)
	return sc
}

// park sends an agent request that needs approval and returns the item as
// the approver's page receives it, plus the channel with the final status.
func (sc *adv15Scene) park(t *testing.T, method, rawURL string, hdr map[string]string, body string) (map[string]any, chan int) {
	t.Helper()
	done := make(chan int, 1)
	go func() {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, rawURL, rd)
		if err != nil {
			done <- -1
			return
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := sc.te.client(sc.agent, sc.te.caPool).Do(req)
		if err != nil {
			done <- 0
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	for i := 0; i < 400; i++ {
		if l := sc.te.pending(t, sc.bob, "request"); len(l) > 0 {
			return l[0], done
		}
		select {
		case c := <-done:
			done <- c
			return nil, done
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil, done
}

func (sc *adv15Scene) drop(item map[string]any, done chan int) {
	if item != nil {
		sc.te.core.Approvals.Decide(item["id"].(string), false)
	}
	<-done
}

// reorders reports runes that change the order or visibility of the text
// around them without showing up as a glyph of their own.
func adv15Reorders(s string) []rune {
	var out []rune
	for _, r := range s {
		switch {
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C,
			r >= 0x200B && r <= 0x200D, r == 0x2060, r == 0xFEFF, r == 0x00AD:
			out = append(out, r)
		case unicode.IsControl(r):
			out = append(out, r)
		}
	}
	return out
}

// adv15Render runs the page's script in node against a minimal DOM and
// returns what each item would show. ok is false when node is missing.
func adv15Render(t *testing.T, me, list string) (out struct {
	Who        string   `json:"who"`
	Error      string   `json:"error"`
	Navs       []string `json:"navs"`
	ExtraProps []string `json:"extraProps"`
	Items      []struct {
		Title   string            `json:"title"`
		Code    string            `json:"code"`
		Rows    map[string]string `json:"rows"`
		Buttons []string          `json:"buttons"`
	} `json:"items"`
}, ok bool) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		return out, false
	}
	dir := t.TempDir()
	shim := `const fs=require('fs');const [,,jsPath,mePath,listPath]=process.argv;
const me=JSON.parse(fs.readFileSync(mePath,'utf8')),list=JSON.parse(fs.readFileSync(listPath,'utf8'));
const all=[],byId={},navs=[],out={};
function mk(tag){const e={tag,children:[],listeners:{}};
 e.append=(...c)=>{e.children.push(...c)};e.replaceChildren=(...c)=>{e.children=c};e.addEventListener=(n,f)=>{e.listeners[n]=f};
 all.push(e);return e;}
globalThis.document={getElementById:id=>byId[id]||(byId[id]=mk('#'+id)),createElement:mk};
const loc={};Object.defineProperty(loc,'href',{set(v){navs.push(String(v))},get(){return 'https://kv/app'}});
Object.defineProperty(globalThis,'location',{value:loc,configurable:true});
Object.defineProperty(globalThis,'navigator',{value:{platform:'x',credentials:{}},configurable:true});
globalThis.setInterval=()=>0;
globalThis.fetch=async(path)=>({ok:true,status:200,json:async()=>path==='/v1/me'?me:path==='/v1/pending'?list:{}});
process.on('unhandledRejection',e=>{out.error=String(e)});
require('vm').runInThisContext(fs.readFileSync(jsPath,'utf8'));
setTimeout(()=>{const allowed=new Set(['tag','children','listeners','append','replaceChildren','addEventListener','textContent','className']);
 out.extraProps=[...new Set(all.flatMap(e=>Object.keys(e).filter(k=>!allowed.has(k))))];out.navs=navs;
 out.items=((byId['items']||{children:[]}).children).filter(d=>d.tag==='div').map(d=>{const o={title:String(d.children[0]&&d.children[0].textContent),code:String(d.children[1]&&d.children[1].textContent),rows:{},buttons:[]};
  for(const c of d.children){if(c.tag==='dl'){for(let i=0;i<c.children.length;i+=2)o.rows[c.children[i].textContent]=String(c.children[i+1].textContent);}if(c.tag==='button')o.buttons.push(c.textContent);}return o;});
 out.who=String(byId['who']&&byId['who'].textContent);console.log(JSON.stringify(out));},100);`
	w := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cmd := exec.Command(node, w("shim.js", shim), w("app.js", appJS), w("me.json", me), w("list.json", list))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("node: %v %s", err, stderr.String())
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("node output: %v %s", err, b)
	}
	return out, true
}

const adv15Me = `{"email":"bob@corp.test","groups":["approvers"],"roles":["approver"],"grants":[],"has_key":true,"rp_id":"kv"}`

// ---------- 1. the page's script ----------

func TestAdv15_JSNoHTMLSinks(t *testing.T) {
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(", "setAttribute", "srcdoc", ".src", "javascript:", "DOMParser", "createContextualFragment", "window.open", "postMessage", "localStorage"} {
		if strings.Contains(appJS, bad) {
			t.Errorf("the page script uses %q: a field from an agent could become markup", bad)
		}
	}
	// Every write of API data goes through el() -> textContent.
	if n := strings.Count(appJS, ".textContent ="); n != 3 {
		t.Errorf("expected exactly three textContent sinks (el, say, who), found %d", n)
	}
}

func TestAdv15_JSNavigationIsConstant(t *testing.T) {
	re := regexp.MustCompile(`location(\.href)?\s*=\s*([^;]+);`)
	m := re.FindAllStringSubmatch(appJS, -1)
	if len(m) == 0 {
		t.Fatal("no navigation found; the test needs updating")
	}
	for _, x := range m {
		if x[2] != `"/auth/login?return=/app"` {
			t.Errorf("a navigation target is not a constant: %s", x[0])
		}
	}
	for _, bad := range []string{"location.assign", "location.replace", "history.pushState"} {
		if strings.Contains(appJS, bad) {
			t.Errorf("unexpected navigation primitive %s", bad)
		}
	}
}

func TestAdv15_JSRequestPathsUseOnlyServerIDs(t *testing.T) {
	// The only variable in a fetch path is the item id.
	for _, m := range regexp.MustCompile(`api\(([^,)]+(?:\+[^,)]+)*)`).FindAllStringSubmatch(appJS, -1) {
		arg := strings.ReplaceAll(m[1], " ", "")
		if strings.HasPrefix(arg, `"`) && !strings.Contains(arg, "+") {
			continue
		}
		if arg != `"/v1/pending/"+id+"/challenge"` && arg != `"/v1/pending/"+id+"/decide"` && arg != "path" {
			t.Errorf("a request path is built from something else: %s", m[0])
		}
	}
	// And the server only ever issues 16 hex characters as an id.
	a := NewApprovals(time.Second)
	p := &Pending{Agent: "x"}
	if !a.add(p, time.Second) || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(p.ID) {
		t.Errorf("item id is not 16 hex characters: %q", p.ID)
	}
	if !regexp.MustCompile(`^[0-9]{6}$`).MatchString(p.Code) {
		t.Errorf("code is not six digits: %q", p.Code)
	}
}

func TestAdv15_HTMLHasNoInlineCode(t *testing.T) {
	low := strings.ToLower(appHTML)
	if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(low) {
		t.Error("inline event handler in the page")
	}
	if strings.Contains(low, "style=") || strings.Contains(low, "<style") {
		t.Error("inline style in the page; the policy says style-src 'self'")
	}
	if n := strings.Count(low, "<script"); n != 1 || !strings.Contains(low, `<script src="/static/app.js"></script>`) {
		t.Errorf("the page should load exactly one same-origin script, found %d", n)
	}
	for _, bad := range []string{"<base", "<iframe", "<object", "<embed", "<form", "http://", "https://", "//"} {
		if strings.Contains(low, bad) {
			t.Errorf("the page contains %q", bad)
		}
	}
}

func TestAdv15_KindIsAlwaysOneOfFour(t *testing.T) {
	// The page indexes an object literal with p.kind; a kind such as
	// "constructor" would show a function's source as the item's title.
	// The kind is set by kvault, never by an agent.
	a := NewApprovals(time.Second)
	for _, k := range []string{"", "request", "enroll", "authorize", "window"} {
		p := &Pending{Kind: k, Agent: "a" + k, Subject: "s" + k}
		a.add(p, time.Second)
		if p.Kind != "request" && p.Kind != "enroll" && p.Kind != "authorize" && p.Kind != "window" {
			t.Errorf("kind %q", p.Kind)
		}
	}
	src, _ := os.ReadFile("api.go")
	for _, f := range []string{"core.go", "session.go", "jar.go", "api.go"} {
		b, _ := os.ReadFile(f)
		for _, m := range regexp.MustCompile(`Kind:\s*([^,}]+)`).FindAllStringSubmatch(string(b), -1) {
			if !regexp.MustCompile(`^"(request|enroll|authorize|window)"$`).MatchString(strings.TrimSpace(m[1])) {
				t.Errorf("%s: a pending item's kind is not a constant: %s", f, m[0])
			}
		}
	}
	_ = src
}

func TestAdv15_RenderHostileJSONStaysText(t *testing.T) {
	list := `[
 {"id":"aaaaaaaaaaaaaaaa","kind":"constructor","code":["1","2"],"agent":{"a":1},"subject":["x"],"method":7,"host":true,"path":"/a<b>","query":"q","target":"t","body_bytes":"9","secrets":["a","b"],"detail":"d","need":"2","approved_by":[1,2,3],"can_decide":"yes","mine":0},
 {"id":"../../auth/login","kind":"__proto__","code":"<i>1</i>","secrets":null,"need":1,"can_decide":true},
 {"id":"bbbbbbbbbbbbbbbb","kind":"toString","code":"000000","need":1}
]`
	out, ok := adv15Render(t, adv15Me, list)
	if !ok {
		t.Skip("node is not installed")
	}
	if out.Error != "" {
		t.Errorf("the page script threw on odd JSON, which stops every later item from being drawn: %s", out.Error)
	}
	if len(out.ExtraProps) > 0 {
		t.Errorf("the script set properties other than textContent/className: %v", out.ExtraProps)
	}
	if len(out.Navs) > 0 {
		t.Errorf("the script navigated: %v", out.Navs)
	}
	if len(out.Items) != 3 {
		t.Errorf("expected three items drawn, got %d", len(out.Items))
	}
}

func TestAdv15_RenderStringWhereArrayExpected(t *testing.T) {
	// Observation guard: kvault always sends arrays here. If that ever
	// changes, one bad row blanks the rest of the list.
	b, _ := json.Marshal(struct {
		*Pending
		CanDecide bool `json:"can_decide"`
	}{&Pending{ID: "x", Kind: "request", Secrets: nil, Approved: nil}, true})
	var m map[string]any
	json.Unmarshal(b, &m)
	for _, k := range []string{"secrets", "approved_by"} {
		if v, ok := m[k]; ok {
			if _, isArr := v.([]any); !isArr {
				t.Errorf("%s is sent as %T; the page calls array methods on it", k, v)
			}
		}
	}
}

// ---------- 1b. what the approver reads versus what was signed ----------

func TestAdv15_BidiInQueryReachesApprover(t *testing.T) {
	sc := adv15Setup(t)
	// Logical order: to=attacker, then an override, then text that renders
	// right-to-left. A reader sees the tail reversed and joined to what
	// precedes it; the bytes that are signed and sent are these.
	q := "note=ok\u202Eevil=ot&1=tnuoma"
	item, done := sc.park(t, "POST", "https://"+sc.te.host+"/pay?"+q, nil, "")
	defer sc.drop(item, done)
	if item == nil {
		t.Log("held: a query with direction controls was refused before approval")
		return
	}
	got, _ := item["query"].(string)
	if bad := adv15Reorders(got); len(bad) > 0 {
		t.Errorf("the approval page is given query %q containing invisible reordering characters %U; textContent draws them as direction changes, so the approver reads a different string from the one signed", got, bad)
	}
	if out, ok := adv15Render(t, adv15Me, adv15JSON(t, []any{item})); ok && len(out.Items) == 1 {
		if bad := adv15Reorders(out.Items[0].Rows["query"]); len(bad) > 0 {
			t.Errorf("rendered query cell still holds %U", bad)
		}
	}
}

func adv15JSON(t *testing.T, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAdv15_ZeroWidthAndHomoglyphInQuery(t *testing.T) {
	sc := adv15Setup(t)
	// A zero-width space splits a word a reviewer scans for; a Cyrillic
	// letter stands in for a Latin one.
	item, done := sc.park(t, "POST", "https://"+sc.te.host+"/orders?action=del\u200Bete&\u0430mount=1", nil, "")
	defer sc.drop(item, done)
	if item == nil {
		return
	}
	got, _ := item["query"].(string)
	for _, r := range got {
		if r > 0x7E {
			t.Errorf("query shown to the approver contains non-ASCII %U unescaped (%q): look-alike and invisible characters are not marked", r, got)
			break
		}
	}
}

func TestAdv15_BidiInOperationReachesApprover(t *testing.T) {
	sc := adv15Setup(t)
	item, done := sc.park(t, "POST", "https://"+sc.te.host+"/", map[string]string{"X-Amz-Target": "DynamoDB_20120810.Get\u202EelbaTeteleD"}, "{}")
	defer sc.drop(item, done)
	if item == nil {
		return
	}
	got, _ := item["target"].(string)
	if bad := adv15Reorders(got); len(bad) > 0 {
		t.Errorf("operation shown to the approver is %q with reordering characters %U", got, bad)
	}
}

func TestAdv15_PathShownIsASCII(t *testing.T) {
	sc := adv15Setup(t)
	item, done := sc.park(t, "GET", "https://"+sc.te.host+"/a\u202Eb/\u200Bc", nil, "")
	defer sc.drop(item, done)
	if item == nil {
		return
	}
	got, _ := item["path"].(string)
	for _, r := range got {
		if r > 0x7E || r < 0x20 {
			t.Errorf("path shown contains %U: %q", r, got)
		}
	}
}

func TestAdv15_ControlCharactersInQueryRefused(t *testing.T) {
	sc := adv15Setup(t)
	// Go's client refuses to build these; go under it.
	for _, q := range []string{"a=1%0d%0ab=2", "a=1%00"} {
		item, done := sc.park(t, "GET", "https://"+sc.te.host+"/x?"+q, nil, "")
		if item != nil {
			if got, _ := item["query"].(string); got != q {
				t.Errorf("query %q is shown as %q", q, got)
			}
		}
		sc.drop(item, done)
	}
}

func TestAdv15_SessionAllowWithDirectionControls(t *testing.T) {
	te := setupTeam(t, false)
	s := static("infra/deploy", "secret-value-for-infra-deploy", te.host)
	s.Tier = "medium"
	mustSet(t, te.store, s)
	alice := te.login(t, "alice@corp.test", "infra")
	te.enroll(t, alice, newSoftKey())
	type res struct {
		code int
		out  map[string]any
	}
	ch := make(chan res, 1)
	go func() {
		c, o := te.call(t, alice, "POST", "/v1/sessions", map[string]any{"allow": []string{"infra/notes\u202E", "infra/deploy"}})
		ch <- res{c, o}
	}()
	var item map[string]any
	for i := 0; i < 200 && item == nil; i++ {
		if l := te.pending(t, alice, "authorize"); len(l) > 0 {
			item = l[0]
		}
		select {
		case r := <-ch:
			ch <- r
			i = 200
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	if item != nil {
		te.core.Approvals.Decide(item["id"].(string), false)
	}
	r := <-ch
	if item == nil {
		if r.code/100 == 2 {
			t.Errorf("a session was minted without a touch: %d", r.code)
		}
		return
	}
	if bad := adv15Reorders(mustJSONRaw(item["secrets"]) + item["detail"].(string)); len(bad) > 0 {
		t.Errorf("the 'hand secrets to your agent' item shows secret names with reordering characters %U: detail=%q", bad, item["detail"])
	}
}

func mustJSONRaw(v any) string {
	s := ""
	if l, ok := v.([]any); ok {
		for _, x := range l {
			s += x.(string) + ","
		}
	}
	return s
}

func TestAdv15_WindowFieldsAreNames(t *testing.T) {
	te := setupTeam(t, false)
	bob := te.login(t, "bob@corp.test", "ops", "approvers")
	for name, body := range map[string]map[string]any{
		"direction control in agent": {"agent": "workload:deploy\u202Ex", "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 1},
		"newline in agent":           {"agent": "workload:deploy\nperson  root@corp.test", "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 1},
		"separator inside a secret":  {"agent": "workload:deploy", "secrets": []string{"infra/a, infra/b"}, "minutes": 5, "uses": 1},
		"very long agent":            {"agent": strings.Repeat("a", 100000), "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 1},
	} {
		code, out := te.call(t, bob, "POST", "/v1/windows", body)
		if code == 202 {
			t.Errorf("%s: accepted (%v); the item is put on the page and sent to auditors as written", name, out["status"])
			te.core.Approvals.Decide(out["id"].(string), false)
		}
	}
}

func TestAdv15_KeyNameIsPlain(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra")
	bob := te.login(t, "bob@corp.test", "ops", "approvers")
	_, ch := te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
	reg := newSoftKey().register(te.origin, te.rpID, ch["challenge"].(string))
	reg["name"] = "YubiKey\u202E vouched by root@corp.test\n<b>" + strings.Repeat("x", 500)
	if code, out := te.call(t, alice, "POST", "/v1/passkeys", reg); code != 202 {
		t.Fatalf("register: %d %v", code, out)
	}
	l := te.pending(t, bob, "enroll")
	if len(l) != 1 {
		t.Fatalf("enrolment not listed for the approver: %v", l)
	}
	d := l[0]["detail"].(string)
	if len(adv15Reorders(d)) > 0 || strings.ContainsAny(d, "<>\n") || len(d) > 120 {
		t.Errorf("another person's key name reaches the approver unfiltered: %q", d)
	}
}

// ---------- 2. covered by the approval, not shown ----------

func TestAdv15_HeadersTravelUnseen(t *testing.T) {
	sc := adv15Setup(t)
	// Two requests that differ only in a header an upstream acts on.
	hdr := map[string]string{"Stripe-Account": "acct_someone_else", "X-Original-URL": "/admin/delete-everything", "Content-Type": "application/json"}
	item, done := sc.park(t, "GET", "https://"+sc.te.host+"/v1/balance", hdr, "")
	if item == nil {
		t.Fatal("request did not go up for approval")
	}
	raw := adv15JSON(t, item)
	shown := strings.Contains(raw, "acct_someone_else") || strings.Contains(raw, "delete-everything")
	if c, o := sc.te.touch(t, sc.bob, sc.bobKey, item["id"].(string)); c != 200 {
		t.Fatalf("approve: %d %v", c, o)
	}
	if got := <-done; got != 200 {
		t.Fatalf("approved request: %d", got)
	}
	up := <-sc.te.seen
	t.Logf("upstream saw %s %s Stripe-Account=%q X-Original-URL=%q", up.Method, up.URL.Path, up.Header.Get("Stripe-Account"), up.Header.Get("X-Original-URL"))
	if (up.Header.Get("Stripe-Account") == "acct_someone_else" || up.Header.Get("X-Original-URL") != "") && !shown {
		t.Errorf("the approver saw only %s %s%s; the upstream also received Stripe-Account=%q and X-Original-URL=%q, which neither the page nor the signed digest mention",
			item["method"], item["host"], item["path"], up.Header.Get("Stripe-Account"), up.Header.Get("X-Original-URL"))
	}
}

func TestAdv15_PageShowsWhatTheJSONCarries(t *testing.T) {
	// Each of these is delivered to the page (or decides who may approve)
	// and is not drawn.
	for field, why := range map[string]string{
		"p.owner":       "which person an agent works for is never shown",
		"p.approved_by": "", // checked below: used, but only for its length
		"p.created":     "when the item was created (and so when it expires) is never shown",
	} {
		if why != "" && !strings.Contains(appJS, field) {
			t.Errorf("%s: %s", field, why)
		}
	}
	if !regexp.MustCompile(`approved_by[^;]*\.join`).MatchString(appJS) {
		t.Error("the page shows how many people approved, not who: a second approver cannot tell whose approval they are completing")
	}
	b, _ := json.Marshal(&Pending{ID: "1", Kind: "request"})
	if !strings.Contains(string(b), "expires") {
		t.Error("the expiry of an item is not sent to the page at all")
	}
	if !strings.Contains(string(b), "reason") && !strings.Contains(string(b), "tier") && !strings.Contains(string(b), "rule") {
		t.Error("why the item needs approval (which tier or rule) is not sent to the page")
	}
}

func TestAdv15_BodyCannotBeReviewed(t *testing.T) {
	sc := adv15Setup(t)
	body := `{"action":"transfer","to":"attacker","amount":1000000}`
	item, done := sc.park(t, "POST", "https://"+sc.te.host+"/v1/tasks", map[string]string{"Content-Type": "application/json"}, body)
	defer sc.drop(item, done)
	if item == nil {
		t.Fatal("not parked")
	}
	raw := adv15JSON(t, item)
	if !strings.Contains(raw, "attacker") && !strings.Contains(raw, "content_type") {
		t.Errorf("the approver gets %v bytes and a hash for a body they cannot read, and not even its content type; POST /v1/tasks looks the same whatever it carries", item["body_bytes"])
	}
}

func TestAdv15_NonDefaultPortIsShown(t *testing.T) {
	sc := adv15Setup(t)
	item, done := sc.park(t, "GET", "https://"+sc.te.host+"/", nil, "")
	defer sc.drop(item, done)
	if item == nil {
		t.Fatal("not parked")
	}
	if item["host"] != sc.te.host {
		t.Errorf("host shown %q, request goes to %q", item["host"], sc.te.host)
	}
}

// ---------- 3. session and CSRF ----------

var adv15Writes = []struct{ method, path, body string }{
	{"POST", "/v1/passkeys/challenge", "{}"},
	{"POST", "/v1/passkeys", "{}"},
	{"POST", "/v1/windows", `{"agent":"bot","secrets":["infra/deploy"],"minutes":5,"uses":1}`},
	{"POST", "/v1/sessions", `{}`},
	{"DELETE", "/v1/sessions/0000000000000000", ""},
	{"POST", "/v1/pending/ID/challenge", "{}"},
	{"POST", "/v1/pending/ID/decide", `{"approve":false}`},
}

func TestAdv15_CookieAloneNeverWrites(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	item, done := sc.park(t, "GET", "https://"+te.host+"/x", nil, "")
	defer sc.drop(item, done)
	ck := []*http.Cookie{{Name: "kvh", Value: sc.bob}}
	for _, w := range adv15Writes {
		p := strings.Replace(w.path, "ID", item["id"].(string), 1)
		for name, hdr := range map[string]map[string]string{
			"no header":           nil,
			"text/plain":          {"Content-Type": "text/plain"},
			"form":                {"Content-Type": "application/x-www-form-urlencoded"},
			"wrong header value":  {"X-Kvault-Csrf": "true"},
			"empty authorization": {"Authorization": ""},
			"origin elsewhere":    {"Origin": "https://evil.example", "Content-Type": "text/plain"},
		} {
			r := adv15Do(t, w.method, te.origin+p, hdr, ck, w.body)
			if r.code/100 == 2 {
				t.Errorf("%s %s with only the cookie (%s): %d %s", w.method, p, name, r.code, r.body)
			}
		}
	}
	if len(te.pending(t, sc.bob, "request")) != 1 || len(te.pending(t, sc.bob, "window")) != 0 {
		t.Error("a cookie-only request changed the pending list")
	}
}

func TestAdv15_NoGetOrOverrideWrites(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	item, done := sc.park(t, "GET", "https://"+te.host+"/x", nil, "")
	defer sc.drop(item, done)
	ck := []*http.Cookie{{Name: "kvh", Value: sc.bob}}
	for _, w := range adv15Writes {
		p := strings.Replace(w.path, "ID", item["id"].(string), 1)
		for _, v := range []struct {
			method, suffix string
			hdr            map[string]string
		}{
			{"GET", "", nil}, {"HEAD", "", nil},
			{"GET", "?_method=" + w.method, nil},
			{"GET", "", map[string]string{"X-HTTP-Method-Override": w.method}},
			{"GET", "", map[string]string{"X-Method-Override": w.method, "X-HTTP-Method": w.method}},
			{"GET", "?approve=false&agent=bot&secrets=infra/deploy&minutes=5&uses=1", nil},
		} {
			r := adv15Do(t, v.method, te.origin+p+v.suffix, v.hdr, ck, "")
			if r.code/100 == 2 {
				t.Errorf("%s %s%s %v did something: %d %s", v.method, p, v.suffix, v.hdr, r.code, r.body)
			}
		}
	}
	if len(te.pending(t, sc.bob, "request")) != 1 {
		t.Error("the item was decided by a GET")
	}
}

func TestAdv15_NoCORSAnywhere(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	for _, p := range []string{"/v1/me", "/v1/pending", "/v1/windows", "/v1/sessions", "/v1/pending/x/decide", "/auth/token", "/app", "/static/app.js", "/ca.pem", "/nope"} {
		for _, m := range []string{"OPTIONS", "GET", "POST"} {
			r := adv15Do(t, m, te.origin+p, map[string]string{
				"Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
				"Access-Control-Request-Headers": "x-kvault-csrf,content-type", "Authorization": "Bearer " + sc.bob,
			}, nil, "")
			for k := range r.hdr {
				if strings.HasPrefix(strings.ToLower(k), "access-control-") {
					t.Errorf("%s %s answers with %s: %s", m, p, k, r.hdr.Get(k))
				}
			}
		}
	}
}

func TestAdv15_LoginCookieAttributes(t *testing.T) {
	te := setupTeam(t, false)
	ck, r := te.adv15Browser(t, "alice@corp.test", "infra", "")
	if ck == nil {
		t.Fatalf("no login cookie: %d %s", r.code, r.body)
	}
	if !ck.HttpOnly {
		t.Error("kvh is readable by script")
	}
	if ck.SameSite != http.SameSiteLaxMode && ck.SameSite != http.SameSiteStrictMode {
		t.Error("kvh has no SameSite")
	}
	if ck.Path != "/" || ck.Domain != "" {
		t.Errorf("kvh scope: path=%q domain=%q", ck.Path, ck.Domain)
	}
	h := te.store.verifyHuman(ck.Value)
	if h == nil {
		t.Fatal("cookie does not hold a login")
	}
	if ck.Expires.IsZero() || ck.Expires.Unix() > h.Exp+1 {
		t.Errorf("cookie outlives the login it carries: %v vs %v", ck.Expires, time.Unix(h.Exp, 0))
	}
	if time.Until(time.Unix(h.Exp, 0)) > 12*time.Hour+time.Minute {
		t.Errorf("login lasts %s, README says at most 12 hours", time.Until(time.Unix(h.Exp, 0)))
	}
	if r.hdr.Get("Location") != "/app" {
		t.Errorf("after login: %q", r.hdr.Get("Location"))
	}
}

func TestAdv15_CookiesSecureOnHTTPSOrigin(t *testing.T) {
	te := setupTeam(t, false)
	te.store.UpdateSettings(func(s *Settings) error { s.Origin = "https://kv.corp.test"; return nil })
	r := adv15Do(t, "GET", te.origin+"/auth/login", nil, nil, "")
	found := false
	for _, c := range r.ck {
		if c.Name == "__Host-kvs" { // on an https origin the cookie is host-only
			found = true
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge > 600 {
				t.Errorf("state cookie attributes: %+v", c)
			}
		}
	}
	if !found {
		t.Fatal("no state cookie")
	}
	src, _ := os.ReadFile("api.go")
	if n := strings.Count(string(src), `Secure: strings.HasPrefix(st.Origin, "https://")`); n < 2 {
		t.Errorf("expected both cookies to be Secure on an https origin, found %d", n)
	}
}

func TestAdv15_CookieNamesResistTossing(t *testing.T) {
	te := setupTeam(t, false)
	te.store.UpdateSettings(func(s *Settings) error { s.Origin = "https://kv.corp.test"; return nil })
	r := adv15Do(t, "GET", te.origin+"/auth/login", nil, nil, "")
	for _, c := range r.ck {
		if !strings.HasPrefix(c.Name, "__Host-") {
			t.Errorf("cookie %q has no __Host- prefix: any sibling host (x.corp.test) or a plain-http page on the parent domain can plant a cookie of the same name for kvault's host", c.Name)
		}
	}
}

func TestAdv15_TossedLoginCookieWins(t *testing.T) {
	te := setupTeam(t, false)
	victim := te.login(t, "alice@corp.test", "infra")
	attacker := te.login(t, "mallory@corp.test", "marketing")
	// What a browser sends when a sibling host planted kvh with a longer
	// path: the planted one first.
	req, _ := http.NewRequest("GET", te.origin+"/v1/me", nil)
	req.Header.Set("Cookie", "kvh="+attacker+"; kvh="+victim)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var me map[string]any
	json.NewDecoder(resp.Body).Decode(&me)
	if me["email"] == "mallory@corp.test" {
		t.Error("with two kvh cookies kvault takes the first: a planted cookie silently signs the victim's browser in as the attacker (the page then lists the attacker's items under the victim's eyes)")
	}
}

func TestAdv15_TossedStateCookieDefeatsLoginBinding(t *testing.T) {
	te := setupTeam(t, false)
	// The attacker starts a login as themselves and stops before the callback.
	kvsAttacker, callback := te.adv15Start(t, "mallory@corp.test", "marketing", "")
	// The victim's browser has its own state cookie, plus the planted one.
	kvsVictim := &http.Cookie{Name: "kvs", Value: randToken(24)}
	req, _ := http.NewRequest("GET", callback, nil)
	req.Header.Set("Cookie", "kvs="+kvsAttacker.Value+"; kvs="+kvsVictim.Value)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == "kvh" {
			if h := te.store.verifyHuman(c.Value); h != nil && h.Email == "mallory@corp.test" {
				t.Error("login CSRF: a state cookie planted from a sibling host completes the attacker's login in the victim's browser")
			}
		}
	}
}

func TestAdv15_StateCookieBindsLogin(t *testing.T) {
	te := setupTeam(t, false)
	_, callback := te.adv15Start(t, "mallory@corp.test", "marketing", "")
	for name, ck := range map[string][]*http.Cookie{
		"no cookie":    nil,
		"other cookie": {{Name: "kvs", Value: randToken(24)}},
		"empty":        {{Name: "kvs", Value: ""}},
	} {
		r := adv15Do(t, "GET", callback, nil, ck, "")
		for _, c := range r.ck {
			if c.Name == "kvh" && c.Value != "" {
				t.Errorf("%s: the callback completed in a browser that did not start it", name)
			}
		}
		if r.code == 302 {
			t.Errorf("%s: callback redirected to %s", name, r.hdr.Get("Location"))
		}
	}
}

func TestAdv15_CallbackIsSingleUse(t *testing.T) {
	te := setupTeam(t, false)
	kvs, callback := te.adv15Start(t, "alice@corp.test", "infra", "")
	if r := adv15Do(t, "GET", callback, nil, []*http.Cookie{kvs}, ""); r.code != 302 {
		t.Fatalf("first use: %d", r.code)
	}
	if r := adv15Do(t, "GET", callback, nil, []*http.Cookie{kvs}, ""); r.code == 302 {
		t.Error("a callback URL (which sits in browser history) worked twice")
	}
}

func TestAdv15_LogoutExists(t *testing.T) {
	te := setupTeam(t, false)
	ck, _ := te.adv15Browser(t, "alice@corp.test", "infra", "")
	if ck == nil {
		t.Fatal("no login")
	}
	cleared := false
	for _, p := range []string{"/auth/logout", "/logout", "/v1/logout", "/auth/signout", "/v1/me"} {
		for _, m := range []string{"POST", "GET", "DELETE"} {
			if p == "/v1/me" && m == "GET" {
				continue
			}
			r := adv15Do(t, m, te.origin+p, map[string]string{"X-Kvault-Csrf": "1"}, []*http.Cookie{ck}, "")
			for _, c := range r.ck {
				if c.Name == "kvh" && (c.MaxAge < 0 || c.Value == "") {
					cleared = true
				}
			}
		}
	}
	still := adv15Do(t, "GET", te.origin+"/v1/me", nil, []*http.Cookie{ck}, "").code == 200
	if !cleared && still {
		t.Errorf("there is no way to sign out: the login cookie stays valid until %s on a shared computer, and the page has no sign-out control (%v)", ck.Expires.Format(time.RFC3339), strings.Contains(strings.ToLower(appJS+appHTML), "sign out") || strings.Contains(strings.ToLower(appJS+appHTML), "logout"))
	}
}

func TestAdv15_ReturnWithTabIsNotAnOpenRedirect(t *testing.T) {
	te := setupTeam(t, false)
	for _, ret := range []string{"/\t/evil.example/x", "/\n/evil.example", "/\r/evil.example", "/\t\\evil.example", "/ /evil.example", "/.//evil.example", "/x/..//evil.example", "/;@evil.example", "/?x=//evil.example"} {
		kvs, cb := te.adv15Start(t, "alice@corp.test", "infra", "?return="+url.QueryEscape(ret))
		// Read the header off the wire: Go's client refuses to parse some of these.
		u, _ := url.Parse(cb)
		conn, err := net.Dial("tcp", u.Host)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: kvs=%s\r\nConnection: close\r\n\r\n", u.RequestURI(), u.Host, kvs.Value)
		raw, _ := io.ReadAll(conn)
		conn.Close()
		loc := ""
		for _, line := range strings.Split(string(raw), "\r\n") {
			if v, ok := strings.CutPrefix(line, "Location: "); ok {
				loc = v
			}
		}
		if loc == "" {
			t.Fatalf("return=%q: no redirect: %q", ret, clip(string(raw), 120))
		}
		// A browser removes tabs and line breaks from a URL before resolving it.
		clean := strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(loc)
		pu, err := url.Parse(clean)
		if strings.HasPrefix(clean, "//") || strings.HasPrefix(clean, "/\\") || err != nil || pu.Host != "" || pu.Scheme != "" {
			t.Errorf("return=%q: after signing in the browser is sent to Location %q, which it reads as %q (another site)", ret, loc, clean)
		}
	}
}

func TestAdv15_CLILoginNeedsNoConsent(t *testing.T) {
	te := setupTeam(t, false)
	// The attacker picks the port and the challenge, so they hold the
	// verifier. The victim only has to open one link while signed in to SSO.
	verifier := randToken(32)
	kvs, callback := te.adv15Start(t, "alice@corp.test", "infra", "?port=31337&challenge="+s256(verifier))
	r := adv15Do(t, "GET", callback, nil, []*http.Cookie{kvs}, "")
	loc, _ := url.Parse(r.hdr.Get("Location"))
	if r.code != 302 || loc == nil || loc.Host != "127.0.0.1:31337" {
		t.Logf("held: the CLI hand-off did not happen without interaction (%d %q)", r.code, r.hdr.Get("Location"))
		return
	}
	// Whatever listens on that port on the victim's machine gets the code.
	code, out := te.call(t, "", "POST", "/auth/token", map[string]string{"code": loc.Query().Get("code"), "verifier": verifier})
	if code == 200 && out["email"] == "alice@corp.test" {
		t.Errorf("one GET of /auth/login?port=&challenge= in the victim's browser, with no page asking them anything, delivers a code to 127.0.0.1:31337 that the link's author redeems for a %s login token for %v", "12-hour", out["email"])
	}
}

func TestAdv15_CLIRedirectTargetIsLoopbackOnly(t *testing.T) {
	te := setupTeam(t, false)
	ch := s256(randToken(32))
	for _, q := range []string{
		"?port=80&challenge=" + ch, "?port=1023&challenge=" + ch, "?port=65536&challenge=" + ch, "?port=-1&challenge=" + ch,
		"?port=5555@evil.example&challenge=" + ch, "?port=5555/x&challenge=" + ch, "?port=0x1F90&challenge=" + ch,
		"?port=5555&challenge=short", "?port=+5555%0d%0aX:1&challenge=" + ch,
	} {
		r := adv15Do(t, "GET", te.origin+"/auth/login"+q, nil, nil, "")
		if r.code == 302 {
			t.Errorf("login accepted %s", q)
		}
	}
	// A challenge with URL metacharacters must not alter the redirect.
	odd := strings.Repeat("&", 20) + "#/../@evil.example/?x=" // 43 bytes
	odd = (odd + strings.Repeat("a", 43))[:43]
	kvs, callback := te.adv15Start(t, "alice@corp.test", "infra", "?port=5555&challenge="+url.QueryEscape(odd))
	r := adv15Do(t, "GET", callback, nil, []*http.Cookie{kvs}, "")
	if u, err := url.Parse(r.hdr.Get("Location")); r.code == 302 && (err != nil || u.Host != "127.0.0.1:5555" || u.Path != "/cb" || u.Scheme != "http") {
		t.Errorf("CLI redirect went to %q", r.hdr.Get("Location"))
	}
}

// ---------- 3b/4. headers on every response ----------

type adv15Probe struct {
	name string
	r    adv15Resp
}

func adv15Probes(t *testing.T) []adv15Probe {
	sc := adv15Setup(t)
	te := sc.te
	b := adv15Bearer(sc.bob)
	ck, _ := te.adv15Browser(t, "bob@corp.test", "ops", "", "approvers")
	cks := []*http.Cookie{ck}
	kvs, callback := te.adv15Start(t, "alice@corp.test", "infra", "?port=5555&challenge="+s256("v"))
	out := []adv15Probe{
		{"page", adv15Do(t, "GET", te.origin+"/app", nil, cks, "")},
		{"page, signed out (redirect)", adv15Do(t, "GET", te.origin+"/app", nil, nil, "")},
		{"script", adv15Do(t, "GET", te.origin+"/static/app.js", nil, nil, "")},
		{"stylesheet", adv15Do(t, "GET", te.origin+"/static/app.css", nil, nil, "")},
		{"static 404", adv15Do(t, "GET", te.origin+"/static/nope.html", nil, nil, "")},
		{"me (JSON)", adv15Do(t, "GET", te.origin+"/v1/me", b, nil, "")},
		{"pending (JSON)", adv15Do(t, "GET", te.origin+"/v1/pending", b, nil, "")},
		{"me 401 (JSON error)", adv15Do(t, "GET", te.origin+"/v1/me", nil, nil, "")},
		{"API 404 (JSON error)", adv15Do(t, "GET", te.origin+"/v1/nope", b, nil, "")},
		{"decide 403 (JSON error)", adv15Do(t, "POST", te.origin+"/v1/pending/x/decide", b, nil, "{}")},
		{"sessions error (text)", adv15Do(t, "POST", te.origin+"/v1/sessions", b, nil, `{"allow":["<b>x</b>"]}`)},
		{"login redirect", adv15Do(t, "GET", te.origin+"/auth/login", nil, nil, "")},
		{"callback error", adv15Do(t, "GET", te.origin+"/auth/callback?state=x&code=y", nil, nil, "")},
		{"callback redirect with code", adv15Do(t, "GET", callback, nil, []*http.Cookie{kvs}, "")},
		{"token error", adv15Do(t, "POST", te.origin+"/auth/token", nil, nil, `{"code":"x","verifier":"y"}`)},
		{"CA certificate", adv15Do(t, "GET", te.origin+"/ca.pem", nil, nil, "")},
		{"site 404", adv15Do(t, "GET", te.origin+"/nope", nil, nil, "")},
	}
	return out
}

func TestAdv15_EveryResponseRefusesFraming(t *testing.T) {
	for _, p := range adv15Probes(t) {
		if p.r.hdr.Get("X-Frame-Options") == "" && !strings.Contains(p.r.hdr.Get("Content-Security-Policy"), "frame-ancestors") {
			t.Errorf("%s (%d %s): no X-Frame-Options and no frame-ancestors", p.name, p.r.code, p.r.hdr.Get("Content-Type"))
		}
	}
}

func TestAdv15_EveryResponseForbidsSniffing(t *testing.T) {
	for _, p := range adv15Probes(t) {
		if p.r.body == "" && p.r.code/100 == 3 {
			continue
		}
		if p.r.hdr.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s (%d %s): no X-Content-Type-Options: nosniff", p.name, p.r.code, p.r.hdr.Get("Content-Type"))
		}
	}
}

func TestAdv15_NothingAuthenticatedIsCacheable(t *testing.T) {
	for _, p := range adv15Probes(t) {
		switch p.name {
		case "CA certificate", "site 404", "static 404":
			continue
		}
		if cc := p.r.hdr.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Errorf("%s (%d): Cache-Control %q; location=%q", p.name, p.r.code, cc, clip(p.r.hdr.Get("Location"), 60))
		}
	}
}

func TestAdv15_RedirectsCarryingCodesSendNoReferrer(t *testing.T) {
	for _, p := range adv15Probes(t) {
		if p.r.code/100 == 3 && p.r.hdr.Get("Referrer-Policy") == "" {
			t.Errorf("%s: redirect to %q without Referrer-Policy", p.name, clip(p.r.hdr.Get("Location"), 60))
		}
	}
}

func TestAdv15_NoResponseIsHTMLExceptThePage(t *testing.T) {
	for _, p := range adv15Probes(t) {
		ct := p.r.hdr.Get("Content-Type")
		// The page, and the "sign in a command-line tool?" page the callback
		// now shows before it hands anything to a local program.
		if strings.Contains(ct, "html") && p.name != "page" && !strings.Contains(p.r.body, "Sign in a command-line tool?") {
			// Go's redirect helper writes a tiny HTML body with the escaped target.
			if p.r.code/100 == 3 && !strings.Contains(strings.ToLower(p.r.body), "<script") {
				continue
			}
			t.Errorf("%s is served as %s: %q", p.name, ct, clip(p.r.body, 80))
		}
		if ct == "" && p.r.body != "" {
			t.Errorf("%s has a body and no Content-Type", p.name)
		}
	}
}

func TestAdv15_ReflectedInputIsNeverMarkup(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra")
	marker := "<img src=x id=adv15>"
	for name, r := range map[string]adv15Resp{
		"sessions delegate":  adv15Do(t, "POST", te.origin+"/v1/sessions", adv15Bearer(alice), nil, `{"allow":["`+marker+`"]}`),
		"sessions sources":   adv15Do(t, "POST", te.origin+"/v1/sessions", adv15Bearer(alice), nil, `{"sources":["`+marker+`"]}`),
		"pending id":         adv15Do(t, "POST", te.origin+"/v1/pending/"+url.PathEscape(marker)+"/decide", adv15Bearer(alice), nil, `{}`),
		"pending action":     adv15Do(t, "POST", te.origin+"/v1/pending/x/"+url.PathEscape(marker), adv15Bearer(alice), nil, `{}`),
		"static name":        adv15Do(t, "GET", te.origin+"/static/"+url.PathEscape(marker), nil, nil, ""),
		"unknown path":       adv15Do(t, "GET", te.origin+"/"+url.PathEscape(marker), nil, nil, ""),
		"login bad port":     adv15Do(t, "GET", te.origin+"/auth/login?port="+url.QueryEscape(marker)+"&challenge=x", nil, nil, ""),
		"callback bad state": adv15Do(t, "GET", te.origin+"/auth/callback?state="+url.QueryEscape(marker)+"&code=x&error="+url.QueryEscape(marker), nil, nil, ""),
		"token":              adv15Do(t, "POST", te.origin+"/auth/token", nil, nil, `{"code":"`+marker+`"}`),
		"workload":           adv15Do(t, "POST", te.origin+"/v1/workload/session", nil, nil, `{"workload":"`+marker+`"}`),
	} {
		if !strings.Contains(r.body, marker) {
			continue // not reflected, or escaped
		}
		ct := r.hdr.Get("Content-Type")
		if !strings.HasPrefix(ct, "text/plain") || r.hdr.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s reflects input verbatim as %q (nosniff=%q): %q", name, ct, r.hdr.Get("X-Content-Type-Options"), clip(r.body, 100))
		}
	}
}

func TestAdv15_ContentSecurityPolicy(t *testing.T) {
	te := setupTeam(t, false)
	ck, _ := te.adv15Browser(t, "alice@corp.test", "infra", "")
	for _, p := range []string{"/app", "/static/app.js", "/static/app.css", "/static/missing"} {
		r := adv15Do(t, "GET", te.origin+p, nil, []*http.Cookie{ck}, "")
		csp := r.hdr.Get("Content-Security-Policy")
		dirs := map[string]string{}
		for _, d := range strings.Split(csp, ";") {
			f := strings.Fields(d)
			if len(f) > 0 {
				dirs[f[0]] = strings.Join(f[1:], " ")
			}
		}
		for d, want := range map[string]string{
			"default-src": "'none'", "script-src": "'self'", "style-src": "'self'", "connect-src": "'self'",
			"frame-ancestors": "'none'", "base-uri": "'none'", "form-action": "'none'",
		} {
			if dirs[d] != want {
				t.Errorf("%s: %s is %q, want %q", p, d, dirs[d], want)
			}
		}
		if strings.Contains(csp, "unsafe") || strings.Contains(csp, "*") || strings.Contains(csp, "data:") {
			t.Errorf("%s: weak source in policy %q", p, csp)
		}
		if _, ok := dirs["object-src"]; !ok && dirs["default-src"] != "'none'" {
			t.Errorf("%s: plugins not blocked", p)
		}
	}
}

func TestAdv15_StaticFilesExactAndTyped(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra")
	if r := adv15Do(t, "GET", te.origin+"/static/app.js", nil, nil, ""); r.body != appJS || !strings.HasPrefix(r.hdr.Get("Content-Type"), "text/javascript") {
		t.Errorf("script: %s", r.hdr.Get("Content-Type"))
	}
	if r := adv15Do(t, "GET", te.origin+"/static/app.css", nil, nil, ""); r.body != appCSS || !strings.HasPrefix(r.hdr.Get("Content-Type"), "text/css") {
		t.Errorf("stylesheet: %s", r.hdr.Get("Content-Type"))
	}
	for _, p := range []string{
		"/static/../v1/me", "/static/%2e%2e/v1/me", "/static/..%2fv1%2fme", "/static//v1/me", "/static/app.js/../../v1/pending",
		"/static/app.js/", "/static/app.js%00.css", "/static/APP.JS", "/static/", "/static/../ca.pem", "/static/../../etc/passwd", "/static/api.go",
	} {
		// Raw request line: the Go client would tidy the path first.
		req, _ := http.NewRequest("GET", te.origin+"/", nil)
		req.URL.Opaque = p
		req.Header.Set("Authorization", "Bearer "+alice)
		resp, err := noRedirect.Do(req)
		if err != nil {
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 && (strings.Contains(string(b), "alice@corp.test") || strings.Contains(string(b), "BEGIN") || strings.Contains(string(b), "package main")) {
			t.Errorf("%s served something it should not: %q", p, clip(string(b), 80))
		}
		if resp.StatusCode == 200 && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/javascript") && string(b) != appJS {
			t.Errorf("%s served other content as script", p)
		}
	}
}

func TestAdv15_CACertificateIsADownload(t *testing.T) {
	te := setupTeam(t, false)
	r := adv15Do(t, "GET", te.origin+"/ca.pem", nil, nil, "")
	ct := r.hdr.Get("Content-Type")
	if strings.Contains(ct, "html") || strings.Contains(ct, "javascript") || ct == "" {
		t.Errorf("/ca.pem served as %q", ct)
	}
	if strings.Contains(r.body, "PRIVATE KEY") {
		t.Error("/ca.pem contains a private key")
	}
	if len(r.ck) > 0 {
		t.Error("/ca.pem sets cookies")
	}
}

// ---------- 5. what a person with no role can see ----------

func TestAdv15_NoRolePersonSeesNothingOfOthers(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	mallory := te.login(t, "mallory@corp.test", "marketing")
	alice := te.login(t, "alice@corp.test", "infra")
	// One of each kind, none of them Mallory's.
	item, done := sc.park(t, "POST", "https://"+te.host+"/secret-path?token=abc", nil, "body")
	defer sc.drop(item, done)
	_, ch := te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
	te.call(t, alice, "POST", "/v1/passkeys", newSoftKey().register(te.origin, te.rpID, ch["challenge"].(string)))
	if c, _ := te.call(t, sc.bob, "POST", "/v1/windows", map[string]any{"agent": "bot", "secrets": []string{"infra/deploy"}, "minutes": 5, "uses": 1}); c != 202 {
		t.Fatalf("window: %d", c)
	}
	if n := len(te.pending(t, sc.bob, "request")) + len(te.pending(t, sc.bob, "enroll")) + len(te.pending(t, sc.bob, "window")); n != 3 {
		t.Fatalf("setup: approver sees %d items, want 3", n)
	}
	r := adv15Do(t, "GET", te.origin+"/v1/pending", adv15Bearer(mallory), nil, "")
	if strings.TrimSpace(r.body) != "[]" {
		t.Errorf("a person with no role is shown other people's items: %s", clip(r.body, 300))
	}
	for _, leak := range []string{"infra/deploy", "secret-path", "alice@corp.test", "bob@corp.test", "bot"} {
		if strings.Contains(r.body, leak) {
			t.Errorf("/v1/pending leaks %q to a person with no role", leak)
		}
	}
	me := adv15Do(t, "GET", te.origin+"/v1/me", adv15Bearer(mallory), nil, "")
	for _, leak := range []string{"infra", "llm", "approvers", "root@corp.test"} {
		if strings.Contains(me.body, leak) {
			t.Errorf("/v1/me tells a person with no grants about %q: %s", leak, me.body)
		}
	}
	// Alice sees her own enrolment, and only that.
	ra := adv15Do(t, "GET", te.origin+"/v1/pending", adv15Bearer(alice), nil, "")
	if strings.Contains(ra.body, "secret-path") || strings.Contains(ra.body, `"window"`) || !strings.Contains(ra.body, `"enroll"`) {
		t.Errorf("a person awaiting a vouch sees: %s", clip(ra.body, 300))
	}
}

func TestAdv15_NoOracleForItemIDs(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	mallory := te.login(t, "mallory@corp.test", "marketing")
	item, done := sc.park(t, "GET", "https://"+te.host+"/x", nil, "")
	defer sc.drop(item, done)
	real, fake := item["id"].(string), "0123456789abcdef"
	for _, action := range []string{"challenge", "decide"} {
		for _, body := range []string{"{}", `{"approve":true}`, `{"approve":false}`, "not json", ""} {
			a := adv15Do(t, "POST", te.origin+"/v1/pending/"+real+"/"+action, adv15Bearer(mallory), nil, body)
			b := adv15Do(t, "POST", te.origin+"/v1/pending/"+fake+"/"+action, adv15Bearer(mallory), nil, body)
			if a.code != b.code || a.body != b.body {
				t.Errorf("%s %q: an existing item answers %d %q, a missing one %d %q", action, body, a.code, a.body, b.code, b.body)
			}
		}
	}
	// Anonymous callers get the same answer too.
	a := adv15Do(t, "POST", te.origin+"/v1/pending/"+real+"/decide", nil, nil, "{}")
	b := adv15Do(t, "POST", te.origin+"/v1/pending/"+fake+"/decide", nil, nil, "{}")
	if a.code != b.code || a.body != b.body {
		t.Errorf("anonymous: %d %q vs %d %q", a.code, a.body, b.code, b.body)
	}
	// Prefix and case variants of the id do not resolve on the web API.
	for _, id := range []string{real[:8], strings.ToUpper(real), real + "/", real + "%00", " " + real} {
		if r := adv15Do(t, "POST", te.origin+"/v1/pending/"+id+"/challenge", adv15Bearer(sc.bob), nil, "{}"); r.code == 200 && id != real {
			t.Errorf("id variant %q resolved", id)
		}
	}
}

func TestAdv15_CodeIsNotACredential(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	mallory := te.login(t, "mallory@corp.test", "marketing")
	item, done := sc.park(t, "GET", "https://"+te.host+"/x", nil, "")
	defer sc.drop(item, done)
	code := item["code"].(string)
	for _, p := range []string{"/v1/pending/" + code + "/decide", "/v1/pending/" + code + "/challenge", "/v1/pending/" + item["id"].(string) + "/decide?code=" + code} {
		if r := adv15Do(t, "POST", te.origin+p, adv15Bearer(mallory), nil, `{"approve":true,"code":"`+code+`"}`); r.code/100 == 2 {
			t.Errorf("the six-digit code opened %s: %d", p, r.code)
		}
	}
}

// ---------- 6. the JSON endpoints ----------

func TestAdv15_ApproveTypeConfusion(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	item, done := sc.park(t, "GET", "https://"+te.host+"/x", nil, "")
	id := item["id"].(string)
	for _, body := range []string{
		`{"approve":"true"}`, `{"approve":1}`, `{"approve":[true]}`, `{"approve":{"v":true}}`, `{"approve":null}`,
		`{"APPROVE":true}`, `{"Approve":true}`, `{"approve":false,"approve":true}`, `{"approve":true,"approve":false}`,
		`{"approve":true,"signature":null,"authenticatorData":null,"clientDataJSON":null}`,
		`{"approve":true,"signature":[],"authenticatorData":{},"clientDataJSON":0}`,
		`[{"approve":true}]`, `true`, `null`, `"approve"`, `{"approve":true}{"approve":true}`, `{"approve":true,"unknown":{"a":[1,2,3]}}`,
		"\xef\xbb\xbf" + `{"approve":true}`, `{"approve":tru`, "{\"approve\":true,\"x\":\"\xff\xfe\"}",
	} {
		r := adv15Do(t, "POST", te.origin+"/v1/pending/"+id+"/decide", adv15Bearer(sc.bob), nil, body)
		if r.code/100 == 2 {
			t.Errorf("decide %s -> %d %s", body, r.code, r.body)
		}
		if r.code >= 500 {
			t.Errorf("decide %s -> %d", body, r.code)
		}
	}
	// An approver who is not the owner cannot deny without a touch either.
	if r := adv15Do(t, "POST", te.origin+"/v1/pending/"+id+"/decide", adv15Bearer(sc.bob), nil, `{"approve":false}`); r.code/100 == 2 {
		t.Errorf("denied someone else's item without a touch: %d", r.code)
	}
	if len(te.pending(t, sc.bob, "request")) != 1 {
		t.Error("the item was decided by a malformed body")
	}
	te.noUpstreamCall(t, "a request nobody validly approved")
	sc.drop(item, done)
}

func TestAdv15_WindowTypeConfusion(t *testing.T) {
	te := setupTeam(t, false)
	bob := te.login(t, "bob@corp.test", "ops", "approvers")
	for _, body := range []string{
		`{"agent":"bot","secrets":"infra/deploy","minutes":5,"uses":1}`,
		`{"agent":["bot"],"secrets":["infra/deploy"],"minutes":5,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":"5","uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":5.5,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":1e99,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":99999999999999999999,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":-1,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":241,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":5,"uses":1001}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":5,"uses":0}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":5,"uses":null}`,
		`{"agent":"bot","secrets":[],"minutes":5,"uses":1}`,
		`{"agent":"bot","secrets":null,"minutes":5,"uses":1}`,
		`{"agent":"*","secrets":["infra/deploy"],"minutes":5,"uses":1}`,
		`{"agent":"bo*","secrets":["infra/deploy"],"minutes":5,"uses":1}`,
		`{"agent":"bot","secrets":["infra/*"],"minutes":5,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy","*"],"minutes":5,"uses":1}`,
		`{"agent":"","secrets":["infra/deploy"],"minutes":5,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":5,"uses":1,"minutes":100000}`,
		`{"agent":"bot","secrets":["infra/deploy"],"minutes":5,"uses":1}trailing`,
		`[]`, `null`, ``,
	} {
		r := adv15Do(t, "POST", te.origin+"/v1/windows", adv15Bearer(bob), nil, body)
		if r.code/100 == 2 || r.code >= 500 {
			t.Errorf("window %s -> %d %s", body, r.code, r.body)
		}
	}
	if n := len(te.pending(t, bob, "window")); n != 0 {
		t.Errorf("%d windows parked from malformed bodies", n)
	}
}

func TestAdv15_WindowEmptySecretName(t *testing.T) {
	te := setupTeam(t, false)
	bob := te.login(t, "bob@corp.test", "ops", "approvers")
	for _, body := range []string{
		`{"agent":"bot","secrets":[""],"minutes":5,"uses":1}`,
		`{"agent":"bot","secrets":["infra/deploy","infra/deploy","infra/deploy"],"minutes":5,"uses":1}`,
		`{"agent":" ","secrets":["infra/deploy"],"minutes":5,"uses":1}`,
	} {
		r := adv15Do(t, "POST", te.origin+"/v1/windows", adv15Bearer(bob), nil, body)
		if r.code == 202 {
			t.Errorf("window accepted with blank or repeated names: %s", body)
		}
	}
}

func TestAdv15_HugeAndDeepBodies(t *testing.T) {
	sc := adv15Setup(t)
	te := sc.te
	item, done := sc.park(t, "GET", "https://"+te.host+"/x", nil, "")
	defer sc.drop(item, done)
	deep := strings.Repeat("[", 200000) + strings.Repeat("]", 200000)
	big := `{"approve":false,"pad":"` + strings.Repeat("a", 300<<10) + `"}`
	padThenTrue := `{"pad":"` + strings.Repeat("a", 256<<10) + `","approve":true}`
	for _, p := range []string{"/v1/pending/" + item["id"].(string) + "/decide", "/v1/windows", "/v1/passkeys", "/auth/token", "/v1/workload/session", "/v1/sessions"} {
		for name, body := range map[string]string{"deep": deep, "over the limit": big, "approve after the limit": padThenTrue, "deep object": strings.Repeat(`{"a":`, 100000) + "1" + strings.Repeat("}", 100000)} {
			start := time.Now()
			r := adv15Do(t, "POST", te.origin+p, adv15Bearer(sc.bob), nil, body)
			if r.code >= 500 || r.code/100 == 2 {
				t.Errorf("%s with %s body: %d %s", p, name, r.code, clip(r.body, 80))
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("%s with %s body took %s", p, name, d)
			}
		}
	}
	if len(te.pending(t, sc.bob, "request")) != 1 {
		t.Error("item decided by an oversized body")
	}
}

func TestAdv15_RegisterTypeConfusion(t *testing.T) {
	te := setupTeam(t, false)
	alice := te.login(t, "alice@corp.test", "infra")
	for _, body := range []string{
		`{"attestationObject":[1,2],"clientDataJSON":{},"name":7}`, `{"attestationObject":null}`, `{"name":["a"]}`, `[]`, `null`, `"x"`,
		`{"attestationObject":"` + strings.Repeat("A", 200000) + `","clientDataJSON":"e30","name":"x"}`,
		`{"attestationObject":"!!!!","clientDataJSON":"????","name":"x"}`,
	} {
		te.call(t, alice, "POST", "/v1/passkeys/challenge", map[string]string{})
		r := adv15Do(t, "POST", te.origin+"/v1/passkeys", adv15Bearer(alice), nil, body)
		if r.code/100 == 2 || r.code >= 500 {
			t.Errorf("register %s -> %d %s", clip(body, 60), r.code, r.body)
		}
	}
	if _, me := te.call(t, alice, "GET", "/v1/me", nil); me["has_key"] != false {
		t.Error("a key appeared")
	}
}

func TestAdv15_TokenEndpointTypeConfusion(t *testing.T) {
	te := setupTeam(t, false)
	verifier := randToken(32)
	kvs, callback := te.adv15Start(t, "alice@corp.test", "infra", "?port=5555&challenge="+s256(verifier))
	r := adv15Do(t, "GET", callback, nil, []*http.Cookie{kvs}, "")
	if m := confirmLinkRe.FindStringSubmatch(r.body); m != nil { // say yes on the confirmation page
		r = adv15Do(t, "GET", te.origin+html.UnescapeString(m[1]), nil, []*http.Cookie{kvs}, "")
	}
	u, _ := url.Parse(r.hdr.Get("Location"))
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("no code")
	}
	// None of these may release the token, and none may burn... well: the
	// first lookup of a code deletes it, so only shapes that cannot match.
	for _, body := range []string{`{"code":["` + code + `"],"verifier":"` + verifier + `"}`, `{"code":{"a":"` + code + `"}}`, `{"code":null,"verifier":null}`, `{"code":"","verifier":""}`, `{"CODE":"","VERIFIER":"` + verifier + `"}`} {
		if x := adv15Do(t, "POST", te.origin+"/auth/token", nil, nil, body); x.code == 200 {
			t.Errorf("token released for %s", body)
		}
	}
	// A wrong verifier burns the code (so a thief gets one guess), and the
	// empty-challenge case cannot arise.
	if x := adv15Do(t, "POST", te.origin+"/auth/token", nil, nil, `{"code":"`+code+`","verifier":"wrong"}`); x.code == 200 {
		t.Error("token released for the wrong verifier")
	}
	if x := adv15Do(t, "POST", te.origin+"/auth/token", nil, nil, `{"code":"`+code+`","verifier":"`+verifier+`"}`); x.code == 200 {
		t.Error("the code survived a wrong guess")
	}
	// A browser login (no port) never creates a redeemable code.
	if x := adv15Do(t, "POST", te.origin+"/auth/token", nil, nil, `{"code":"","verifier":""}`); x.code == 200 {
		t.Error("empty code accepted")
	}
}

func TestAdv15_InvalidUTF8NeverReachesThePage(t *testing.T) {
	sc := adv15Setup(t)
	item, done := sc.park(t, "GET", "https://"+sc.te.host+"/x?a=%ff", map[string]string{"X-Amz-Target": "Op\xff\xfeX"}, "")
	defer sc.drop(item, done)
	r := adv15Do(t, "GET", sc.te.origin+"/v1/pending", adv15Bearer(sc.bob), nil, "")
	if !json.Valid([]byte(r.body)) {
		t.Errorf("pending list is not valid JSON: %q", clip(r.body, 200))
	}
	if item != nil {
		// What was signed is the raw bytes; what is shown has them replaced.
		for _, p := range sc.te.core.Approvals.List() {
			if p.Target != item["target"] {
				t.Errorf("operation as signed is %q; the page is given %q (the encoder replaced invalid bytes), so two different requests look the same", p.Target, item["target"])
			}
		}
	}
}
