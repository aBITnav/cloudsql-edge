package multicloud

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// AWSCredentials holds AWS IAM credentials (static, STS temporary, or ECS/EC2 IMDSv2 role).
type AWSCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// ResolveAWSCredentials resolves credentials from explicit config -> env vars -> ECS container credentials endpoint.
func ResolveAWSCredentials(ctx context.Context, explicit AWSCredentials, client *http.Client) (AWSCredentials, error) {
	if explicit.AccessKeyID != "" && explicit.SecretAccessKey != "" {
		return explicit, nil
	}
	if ak, sk := os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"); ak != "" && sk != "" {
		return AWSCredentials{
			AccessKeyID:     ak,
			SecretAccessKey: sk,
			SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
		}, nil
	}
	// Support ECS / Fargate / EKS task IAM roles via AWS_CONTAINER_CREDENTIALS_RELATIVE_URI or FULL_URI.
	metaURL := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI")
	if metaURL == "" {
		if rel := os.Getenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"); rel != "" {
			metaURL = "http://169.254.170.2" + rel
		}
	}
	if metaURL != "" {
		if client == nil {
			client = &http.Client{Timeout: 5 * time.Second}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, metaURL, nil)
		if err != nil {
			return AWSCredentials{}, err
		}
		if tok := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN"); tok != "" {
			req.Header.Set("Authorization", tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			return AWSCredentials{}, fmt.Errorf("fetch AWS container credentials: %w", err)
		}
		defer resp.Body.Close()
		var body struct {
			AccessKeyID     string `json:"AccessKeyId"`
			SecretAccessKey string `json:"SecretAccessKey"`
			Token           string `json:"Token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			return AWSCredentials{}, err
		}
		if body.AccessKeyID != "" && body.SecretAccessKey != "" {
			return AWSCredentials{
				AccessKeyID:     body.AccessKeyID,
				SecretAccessKey: body.SecretAccessKey,
				SessionToken:    body.Token,
			}, nil
		}
	}
	return AWSCredentials{}, errors.New("AWS credentials not configured (set database.aws_access_key_id/aws_secret_access_key, AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, or IAM role)")
}

// BuildAWSRDSIAMToken generates a valid 15-minute AWS Signature V4 presigned RDS/Aurora IAM DB authentication token.
// Format returned: "<host>:<port>/?Action=connect&DBUser=<user>&X-Amz-Algorithm=AWS4-HMAC-SHA256&..."
// Compatible with AWS RDS PostgreSQL, Aurora PostgreSQL, RDS MySQL, and Aurora MySQL.
func BuildAWSRDSIAMToken(host string, port int, region, dbUser string, creds AWSCredentials, now time.Time) (string, error) {
	if host == "" || region == "" || dbUser == "" {
		return "", errors.New("host, region, and dbUser are required for AWS RDS IAM token generation")
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return "", errors.New("AWS access key and secret key are required")
	}
	if port <= 0 {
		port = 5432
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	hostPort := fmt.Sprintf("%s:%d", host, port)
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	credentialScope := fmt.Sprintf("%s/%s/rds-db/aws4_request", dateStamp, region)

	params := map[string]string{
		"Action":           "connect",
		"DBUser":           dbUser,
		"X-Amz-Algorithm":  "AWS4-HMAC-SHA256",
		"X-Amz-Credential": fmt.Sprintf("%s/%s", creds.AccessKeyID, credentialScope),
		"X-Amz-Date":       amzDate,
		"X-Amz-Expires":    "900",
		"X-Amz-SignedHeaders": "host",
	}
	if creds.SessionToken != "" {
		params["X-Amz-Security-Token"] = creds.SessionToken
	}

	canonicalQuery := encodeCanonicalQuery(params)
	canonicalHeaders := fmt.Sprintf("host:%s\n", hostPort)
	payloadHash := sha256Hex(nil)
	canonicalRequest := strings.Join([]string{
		"GET",
		"/",
		canonicalQuery,
		canonicalHeaders,
		"host",
		payloadHash,
	}, "\n")

	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := awsSigV4SigningKey(creds.SecretAccessKey, dateStamp, region, "rds-db")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	return fmt.Sprintf("%s/?%s&X-Amz-Signature=%s", hostPort, canonicalQuery, signature), nil
}

// SignAWSRequest signs an outbound AWS HTTP request using AWS Signature Version 4 (e.g. Secrets Manager, RDS API).
func SignAWSRequest(req *http.Request, payload []byte, service, region string, creds AWSCredentials, now time.Time) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}

	signedHeaderMap := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if ct := req.Header.Get("Content-Type"); ct != "" {
		signedHeaderMap["content-type"] = strings.TrimSpace(ct)
	}
	if tgt := req.Header.Get("X-Amz-Target"); tgt != "" {
		signedHeaderMap["x-amz-target"] = strings.TrimSpace(tgt)
	}
	if creds.SessionToken != "" {
		signedHeaderMap["x-amz-security-token"] = creds.SessionToken
	}

	keys := make([]string, 0, len(signedHeaderMap))
	for k := range signedHeaderMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHeaders strings.Builder
	for _, k := range keys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteString(":")
		canonHeaders.WriteString(signedHeaderMap[k])
		canonHeaders.WriteString("\n")
	}
	signedHeaders := strings.Join(keys, ";")

	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	qParams := map[string]string{}
	for k, vals := range req.URL.Query() {
		if len(vals) > 0 {
			qParams[k] = vals[0]
		}
	}
	canonicalRequest := strings.Join([]string{
		req.Method,
		path,
		encodeCanonicalQuery(qParams),
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	sigKey := awsSigV4SigningKey(creds.SecretAccessKey, dateStamp, region, service)
	sig := hex.EncodeToString(hmacSHA256(sigKey, []byte(stringToSign)))

	authz := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.AccessKeyID, credentialScope, signedHeaders, sig)
	req.Header.Set("Authorization", authz)
}

func awsSigV4SigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func encodeCanonicalQuery(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, awsURIEncode(k)+"="+awsURIEncode(params[k]))
	}
	return strings.Join(parts, "&")
}

func awsURIEncode(s string) string {
	escaped := url.QueryEscape(s)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	escaped = strings.ReplaceAll(escaped, "*", "%2A")
	escaped = strings.ReplaceAll(escaped, "%7E", "~")
	return escaped
}

func readLimitedBody(r io.Reader) []byte {
	b, _ := io.ReadAll(io.LimitReader(r, 1<<20))
	return bytes.TrimSpace(b)
}
