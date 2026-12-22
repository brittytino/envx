package hosting

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ---------- AWS Systems Manager Parameter Store ----------

var awsParams = &Provider{ID: "aws", Name: "AWS Parameter Store", Token: "Secret access key", TokenURL: "https://console.aws.amazon.com/iam/",
	TokenHelp: "Create an IAM user for envx that may only use ssm:GetParametersByPath, ssm:PutParameter and ssm:DeleteParameters on this path.",
	Account: []Field{{Key: "region", Label: "Region", Example: "ap-south-1", re: regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)},
		{Key: "key_id", Label: "Access key ID", Example: "AKIA…", re: regexp.MustCompile(`^[A-Z0-9]{16,128}$`)}},
	Place:   []Field{{Key: "path", Label: "Path", Help: "Each variable becomes an encrypted parameter below it. ECS, Lambda and EC2 can read them from there.", Example: "/shop/main", re: regexp.MustCompile(`^(/[A-Za-z0-9_.-]+){1,10}$`)}},
	Applies: "Programs get new values when they read them the next time. ECS does that when a task starts.", MaxValue: 4096, NoEmpty: true, Batch: 1,
	open: func(c *conn) Place { return &awsPlace{c} }}

type awsPlace struct{ *conn }

func (a *awsPlace) call(ctx context.Context, action string, in, out any) error {
	region := a.f["region"]
	base := a.base
	if base == "" {
		base = "https://ssm." + region + ".amazonaws.com"
		if strings.HasPrefix(region, "cn-") {
			base += ".cn"
		}
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", base+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "AmazonSSM."+action)
	signAWS(req, body, a.f["key_id"], a.token, region, "ssm", time.Now())
	err = a.send(req, out)
	var e *Error
	if ok := asError(err, &e); ok && e.Status == 400 { // AWS says 400 to almost everything
		switch m := e.Message; {
		case strings.Contains(m, "security token") || strings.Contains(m, "signature") || strings.Contains(m, "not authorized") || strings.Contains(m, "AccessDenied"):
			e.Status = 403
		case strings.Contains(m, "Rate exceeded") || strings.Contains(m, "Throttling") || strings.Contains(m, "TooManyUpdates"):
			e.Wait = 5 * time.Second
		}
	}
	return err
}

func asError(err error, e **Error) bool {
	x, ok := err.(*Error)
	*e = x
	return ok
}

func hmac256(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// signAWS adds a Signature Version 4 for a POST to "/" without a query.
func signAWS(req *http.Request, body []byte, id, secret, region, service string, at time.Time) {
	stamp := at.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	names := "content-type;host;x-amz-date;x-amz-target"
	canon := strings.Join([]string{req.Method, "/", "",
		"content-type:" + req.Header.Get("Content-Type"), "host:" + req.URL.Host, "x-amz-date:" + stamp, "x-amz-target:" + req.Header.Get("X-Amz-Target"), "",
		names, hexSum(body)}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	k := hmac256(hmac256(hmac256(hmac256([]byte("AWS4"+secret), day), region), service), "aws4_request")
	sig := hex.EncodeToString(hmac256(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hexSum([]byte(canon))))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+id+"/"+scope+", SignedHeaders="+names+", Signature="+sig)
}

func (a *awsPlace) Check(ctx context.Context) (string, error) {
	_, err := a.Names(ctx)
	return a.f["region"] + " " + a.f["path"], err
}

func (a *awsPlace) Names(ctx context.Context) (map[string]bool, error) {
	out, next := map[string]bool{}, ""
	for {
		in := map[string]any{"Path": a.f["path"], "Recursive": false, "WithDecryption": false, "MaxResults": 10}
		if next != "" {
			in["NextToken"] = next
		}
		var d struct {
			Parameters []struct{ Name string }
			NextToken  string
		}
		if err := a.call(ctx, "GetParametersByPath", in, &d); err != nil {
			return nil, err
		}
		for _, x := range d.Parameters {
			out[x.Name[strings.LastIndexByte(x.Name, '/')+1:]] = true
		}
		if next = d.NextToken; next == "" {
			return out, nil
		}
	}
}

func (a *awsPlace) Set(ctx context.Context, vals map[string]string) error {
	for _, k := range sortedKeys(vals) {
		if err := a.call(ctx, "PutParameter", map[string]any{"Name": a.f["path"] + "/" + k, "Value": vals[k], "Type": "SecureString", "Overwrite": true}, nil); err != nil {
			return err
		}
	}
	return nil
}

func (a *awsPlace) Delete(ctx context.Context, names []string) error {
	for len(names) > 0 {
		n := min(len(names), 10)
		full := []string{}
		for _, k := range names[:n] {
			full = append(full, a.f["path"]+"/"+k)
		}
		if err := a.call(ctx, "DeleteParameters", map[string]any{"Names": full}, nil); err != nil { // unknown ones are no error
			return err
		}
		names = names[n:]
	}
	return nil
}

// ---------- Google Secret Manager ----------

var googleSecrets = &Provider{ID: "gcp", Name: "Google Secret Manager", Token: "Service account key (JSON)", TokenURL: "https://console.cloud.google.com/iam-admin/serviceaccounts",
	TokenHelp: "Create a service account with the role “Secret Manager Admin” in this project, and paste its JSON key here.",
	Account:   []Field{},
	Place:     []Field{{Key: "project", Label: "Google Cloud project ID", Example: "acme-prod", re: regexp.MustCompile(`^[a-z][a-z0-9-]{4,62}$`)}},
	Applies:   "Each change adds a new version. Cloud Run and GKE use it when a new revision or pod starts.", MaxValue: 64 << 10, NoEmpty: true, Batch: 1,
	base: "https://secretmanager.googleapis.com", open: func(c *conn) Place { return &googlePlace{conn: c} }}

type googlePlace struct {
	*conn
	access string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// login trades the service account's key for an access token. The address is fixed: the one in the key file could
// be anything.
func (g *googlePlace) login(ctx context.Context) error {
	if g.access != "" {
		return nil
	}
	var k struct {
		Type  string `json:"type"`
		Email string `json:"client_email"`
		Key   string `json:"private_key"`
		KeyID string `json:"private_key_id"`
	}
	bad := func(s string) error { return g.fail(400, s) }
	if json.Unmarshal([]byte(g.token), &k) != nil || k.Type != "service_account" {
		return bad("this is not the JSON key of a service account")
	}
	block, _ := pem.Decode([]byte(k.Key))
	if block == nil {
		return bad("the key file has no private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return bad("the private key in the file can't be read")
	}
	aud := "https://oauth2.googleapis.com/token"
	to := aud
	if g.base != g.p.base { // tests
		to = g.base + "/token"
	}
	t := time.Now().Unix()
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": k.Email, "scope": "https://www.googleapis.com/auth/cloud-platform", "aud": aud, "iat": t, "exp": t + 3600})
	msg := b64(head) + "." + b64(claims)
	sum := sha256.Sum256([]byte(msg))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return bad("the private key in the file can't be used")
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {msg + "." + b64(sig)}}
	req, err := http.NewRequestWithContext(ctx, "POST", to, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var d struct {
		AccessToken string `json:"access_token"`
	}
	if err := g.send(req, &d); err != nil {
		if status(err, 400) {
			return g.fail(401, "")
		}
		return err
	}
	g.access = d.AccessToken
	return nil
}

func (g *googlePlace) call(ctx context.Context, method, path string, in, out any) error {
	if err := g.login(ctx); err != nil {
		return err
	}
	return g.do(ctx, method, "/v1/projects/"+esc(g.f["project"])+"/secrets"+path, map[string]string{"Authorization": "Bearer " + g.access}, in, out)
}

func (g *googlePlace) Check(ctx context.Context) (string, error) {
	_, err := g.Names(ctx)
	return g.f["project"], err
}

func (g *googlePlace) Names(ctx context.Context) (map[string]bool, error) {
	out, next := map[string]bool{}, ""
	for {
		q := url.Values{"pageSize": {"250"}}
		if next != "" {
			q.Set("pageToken", next)
		}
		var d struct {
			Secrets       []struct{ Name string }
			NextPageToken string
		}
		if err := g.call(ctx, "GET", "?"+q.Encode(), nil, &d); err != nil {
			return nil, err
		}
		for _, x := range d.Secrets {
			out[x.Name[strings.LastIndexByte(x.Name, '/')+1:]] = true
		}
		if next = d.NextPageToken; next == "" {
			return out, nil
		}
	}
}

func (g *googlePlace) Set(ctx context.Context, vals map[string]string) error {
	for _, k := range sortedKeys(vals) {
		add := func() error {
			return g.call(ctx, "POST", "/"+esc(k)+":addVersion", map[string]any{"payload": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte(vals[k]))}}, nil)
		}
		err := add()
		if status(err, 404) {
			if err = g.call(ctx, "POST", "?secretId="+url.QueryEscape(k), map[string]any{"replication": map[string]any{"automatic": map[string]any{}}}, nil); err == nil || status(err, 409) {
				err = add()
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (g *googlePlace) Delete(ctx context.Context, names []string) error {
	for _, k := range names {
		if err := g.call(ctx, "DELETE", "/"+esc(k), nil, nil); err != nil && !status(err, 404) {
			return err
		}
	}
	return nil
}
