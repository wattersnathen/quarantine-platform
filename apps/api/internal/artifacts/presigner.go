package artifacts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultRegion   = "us-east-1"
	defaultPutTTL   = 10 * time.Minute
	defaultGetTTL   = 5 * time.Minute
	minPresignTTL   = 30 * time.Second
	maxPresignTTL   = 15 * time.Minute
	sigV4Algorithm  = "AWS4-HMAC-SHA256"
	sigV4Service    = "s3"
	sigV4Terminator = "aws4_request"
	unsignedPayload = "UNSIGNED-PAYLOAD"
)

// ErrStorageUnconfigured is returned when S3/R2 artifact storage credentials/bucket are not configured.
var ErrStorageUnconfigured = errors.New("artifact storage is not configured")

// PutObjectInput describes a presigned PUT request for an object.
type PutObjectInput struct {
	ObjectKey   string
	ContentType string
	SizeBytes   int64
}

// GetObjectInput describes a presigned GET request for an object.
type GetObjectInput struct {
	ObjectKey          string
	ContentType        string
	ContentDisposition string
}

// PresignedRequest represents a short-lived signed HTTP directive for direct S3/R2 upload or download.
type PresignedRequest struct {
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers,omitempty"`
	ExpiresAt time.Time         `json:"expires_at"`
}

// Presigner mints short-lived S3/R2 presigned upload and download URLs.
type Presigner interface {
	PresignPut(ctx context.Context, in PutObjectInput) (PresignedRequest, error)
	PresignGet(ctx context.Context, in GetObjectInput) (PresignedRequest, error)
	Bucket() string
}

// InternalGetPresigner is optionally implemented by presigners with distinct internal
// vs. public endpoints (e.g., Docker/MinIO or reverse-proxied S3) so server-side text
// previews fetch directly from the internal object store endpoint.
type InternalGetPresigner interface {
	PresignInternalGet(ctx context.Context, in GetObjectInput) (PresignedRequest, error)
}

// UnconfiguredPresigner fails closed with ErrStorageUnconfigured whenever storage is not configured.
type UnconfiguredPresigner struct{}

func (UnconfiguredPresigner) PresignPut(_ context.Context, _ PutObjectInput) (PresignedRequest, error) {
	return PresignedRequest{}, ErrStorageUnconfigured
}

func (UnconfiguredPresigner) PresignGet(_ context.Context, _ GetObjectInput) (PresignedRequest, error) {
	return PresignedRequest{}, ErrStorageUnconfigured
}

func (UnconfiguredPresigner) Bucket() string { return "" }

// IsUnconfigured reports whether p is nil or an UnconfiguredPresigner.
func IsUnconfigured(p Presigner) bool {
	if p == nil {
		return true
	}
	_, ok := p.(UnconfiguredPresigner)
	if ok {
		return true
	}
	_, okPtr := p.(*UnconfiguredPresigner)
	return okPtr
}

// S3Config configures the stdlib AWS SigV4 presigner (compatible with AWS S3, Cloudflare R2, and MinIO).
type S3Config struct {
	Endpoint              string
	PublicEndpoint        string
	Bucket                string
	Region                string
	AccessKeyID           string
	SecretAccessKey       string
	SessionToken          string
	ForcePathStyle        bool
	AllowInsecureLoopback bool
	PutTTL                time.Duration
	GetTTL                time.Duration
	Now                   func() time.Time
}

// S3Presigner generates AWS Signature Version 4 query-presigned URLs for S3/R2/MinIO.
type S3Presigner struct {
	endpoint        *url.URL
	publicEndpoint  *url.URL
	bucket          string
	region          string
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	forcePathStyle  bool
	putTTL          time.Duration
	getTTL          time.Duration
	now             func() time.Time
}

// ValidateEndpointURL enforces HTTPS transport security (CWE-319 / Invariant #23).
// Plain http:// is rejected unless allowInsecureLoopback is true AND the host is loopback.
// Normalizes scheme and host (lowercased hostname, default :443/:80 ports stripped) so
// AWS SigV4 Host signing matches browser/WHATWG URL canonicalization.
func ValidateEndpointURL(rawURL string, allowInsecureLoopback bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("artifact storage endpoint URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid artifact storage endpoint URL: %w", err)
	}
	if u.Host == "" {
		return nil, errors.New("artifact storage endpoint URL must include host")
	}
	if u.User != nil {
		return nil, errors.New("artifact storage endpoint URL must not contain embedded credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("artifact storage endpoint URL must not include query or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// allowed
	case "http":
		if !allowInsecureLoopback || !isLoopbackHost(u.Hostname()) {
			return nil, errors.New("artifact storage endpoint URL must use https:// (plain http:// is rejected outside explicit loopback dev/test config)")
		}
	default:
		return nil, fmt.Errorf("unsupported artifact storage endpoint scheme %q (expected https)", u.Scheme)
	}

	u.Scheme = scheme
	u.Host = canonicalHost(scheme, u.Hostname(), u.Port())
	return u, nil
}

func canonicalHost(scheme, hostname, port string) string {
	h := strings.ToLower(strings.TrimSpace(hostname))
	defaultPort := ""
	if scheme == "https" {
		defaultPort = "443"
	} else if scheme == "http" {
		defaultPort = "80"
	}
	if port != "" && port != defaultPort {
		return net.JoinHostPort(h, port)
	}
	if strings.Contains(h, ":") {
		return "[" + h + "]"
	}
	return h
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// NewS3Presigner constructs a validated SigV4 S3/R2 presigner.
func NewS3Presigner(cfg S3Config) (*S3Presigner, error) {
	ep, err := ValidateEndpointURL(cfg.Endpoint, cfg.AllowInsecureLoopback)
	if err != nil {
		return nil, err
	}
	pubEP := ep
	if strings.TrimSpace(cfg.PublicEndpoint) != "" {
		pubEP, err = ValidateEndpointURL(cfg.PublicEndpoint, cfg.AllowInsecureLoopback)
		if err != nil {
			return nil, fmt.Errorf("public endpoint: %w", err)
		}
	}

	if !cfg.ForcePathStyle {
		if net.ParseIP(ep.Hostname()) != nil || net.ParseIP(pubEP.Hostname()) != nil {
			return nil, errors.New("virtual-hosted style S3 URLs cannot be used with IP-literal endpoints; enable ForcePathStyle")
		}
	}

	bucket := strings.TrimSpace(cfg.Bucket)
	if !isValidBucketName(bucket) {
		return nil, fmt.Errorf("invalid artifact storage bucket name %q", bucket)
	}
	accessKey := strings.TrimSpace(cfg.AccessKeyID)
	secretKey := strings.TrimSpace(cfg.SecretAccessKey)
	if accessKey == "" || secretKey == "" {
		return nil, errors.New("artifact storage access key ID and secret access key are required")
	}

	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = defaultRegion
	}

	putTTL := clampTTL(cfg.PutTTL, defaultPutTTL)
	getTTL := clampTTL(cfg.GetTTL, defaultGetTTL)
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &S3Presigner{
		endpoint:        ep,
		publicEndpoint:  pubEP,
		bucket:          bucket,
		region:          region,
		accessKeyID:     accessKey,
		secretAccessKey: secretKey,
		sessionToken:    strings.TrimSpace(cfg.SessionToken),
		forcePathStyle:  cfg.ForcePathStyle,
		putTTL:          putTTL,
		getTTL:          getTTL,
		now:             nowFn,
	}, nil
}

func (p *S3Presigner) Bucket() string { return p.bucket }

// PresignPut signs a direct HTTP PUT URL binding Host, Content-Type, and Content-Length.
func (p *S3Presigner) PresignPut(_ context.Context, in PutObjectInput) (PresignedRequest, error) {
	if err := validateTenantObjectKey(in.ObjectKey); err != nil {
		return PresignedRequest{}, err
	}
	ct := strings.TrimSpace(in.ContentType)
	if ct == "" {
		return PresignedRequest{}, errors.New("content_type is required for presigned PUT")
	}
	if in.SizeBytes <= 0 {
		return PresignedRequest{}, errors.New("size_bytes must be positive for presigned PUT")
	}

	now := p.now().UTC()
	sizeStr := strconv.FormatInt(in.SizeBytes, 10)
	signedHeaders := map[string]string{
		"content-length": sizeStr,
		"content-type":   ct,
	}

	signedURL, err := p.presign(p.publicEndpoint, http.MethodPut, in.ObjectKey, signedHeaders, nil, p.putTTL, now)
	if err != nil {
		return PresignedRequest{}, err
	}
	return PresignedRequest{
		Method: http.MethodPut,
		URL:    signedURL,
		Headers: map[string]string{
			"Content-Type":   ct,
			"Content-Length": sizeStr,
		},
		ExpiresAt: now.Add(p.putTTL),
	}, nil
}

// PresignGet signs a short-lived HTTP GET URL with safe response header overrides.
func (p *S3Presigner) PresignGet(_ context.Context, in GetObjectInput) (PresignedRequest, error) {
	return p.presignGetForBase(p.publicEndpoint, in)
}

// PresignInternalGet signs a short-lived HTTP GET URL against the internal storage endpoint
// for server-side bounded artifact previews.
func (p *S3Presigner) PresignInternalGet(_ context.Context, in GetObjectInput) (PresignedRequest, error) {
	return p.presignGetForBase(p.endpoint, in)
}

func (p *S3Presigner) presignGetForBase(base *url.URL, in GetObjectInput) (PresignedRequest, error) {
	if err := validateTenantObjectKey(in.ObjectKey); err != nil {
		return PresignedRequest{}, err
	}

	now := p.now().UTC()
	extraQuery := make(map[string]string, 2)
	if ct := strings.TrimSpace(in.ContentType); ct != "" {
		extraQuery["response-content-type"] = ct
	}
	if disp := strings.TrimSpace(in.ContentDisposition); disp != "" {
		extraQuery["response-content-disposition"] = disp
	}

	signedURL, err := p.presign(base, http.MethodGet, in.ObjectKey, nil, extraQuery, p.getTTL, now)
	if err != nil {
		return PresignedRequest{}, err
	}
	return PresignedRequest{
		Method:    http.MethodGet,
		URL:       signedURL,
		ExpiresAt: now.Add(p.getTTL),
	}, nil
}

func (p *S3Presigner) presign(
	base *url.URL,
	method string,
	objectKey string,
	extraSignedHeaders map[string]string,
	extraQuery map[string]string,
	ttl time.Duration,
	now time.Time,
) (string, error) {
	targetHost, rawPath := p.buildHostAndPath(base, objectKey)
	canonicalURI := awsURIEncode(rawPath, false)

	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	credentialScope := fmt.Sprintf("%s/%s/%s/%s", dateStamp, p.region, sigV4Service, sigV4Terminator)
	expiresSec := strconv.FormatInt(int64(ttl.Seconds()), 10)

	// Assemble headers to sign (always includes host).
	hdrMap := make(map[string]string, len(extraSignedHeaders)+1)
	hdrMap["host"] = targetHost
	for k, v := range extraSignedHeaders {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "" {
			hdrMap[lk] = strings.TrimSpace(v)
		}
	}
	canonicalHeaders, signedHeadersList := buildCanonicalHeaders(hdrMap)

	// Assemble query parameters to sign.
	qParams := make(map[string]string, len(extraQuery)+6)
	for k, v := range extraQuery {
		qParams[k] = v
	}
	qParams["X-Amz-Algorithm"] = sigV4Algorithm
	qParams["X-Amz-Credential"] = p.accessKeyID + "/" + credentialScope
	qParams["X-Amz-Date"] = amzDate
	qParams["X-Amz-Expires"] = expiresSec
	qParams["X-Amz-SignedHeaders"] = signedHeadersList
	if p.sessionToken != "" {
		qParams["X-Amz-Security-Token"] = p.sessionToken
	}
	canonicalQuery := buildCanonicalQuery(qParams)

	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeadersList,
		unsignedPayload,
	}, "\n")

	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveSigningKey(p.secretAccessKey, dateStamp, p.region, sigV4Service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	finalURL := fmt.Sprintf("%s://%s%s?%s&X-Amz-Signature=%s",
		base.Scheme,
		targetHost,
		canonicalURI,
		canonicalQuery,
		signature,
	)
	return finalURL, nil
}

func (p *S3Presigner) buildHostAndPath(base *url.URL, objectKey string) (host string, rawPath string) {
	basePath := strings.TrimRight(base.Path, "/")
	cleanKey := strings.TrimLeft(objectKey, "/")
	if p.forcePathStyle {
		return base.Host, basePath + "/" + p.bucket + "/" + cleanKey
	}
	return p.bucket + "." + base.Host, basePath + "/" + cleanKey
}

// VerifyPresignedURL validates an incoming AWS SigV4 query-presigned URL against expected
// credentials, signed headers, and expiration window. Useful for unit tests and local stub S3 servers.
func VerifyPresignedURL(
	method string,
	rawURL string,
	headers http.Header,
	region string,
	accessKeyID string,
	secretAccessKey string,
	now time.Time,
) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse url: %w", err)
	}
	q := u.Query()
	if q.Get("X-Amz-Algorithm") != sigV4Algorithm {
		return errors.New("missing or invalid X-Amz-Algorithm")
	}
	providedSig := q.Get("X-Amz-Signature")
	if providedSig == "" {
		return errors.New("missing X-Amz-Signature")
	}
	amzDateStr := q.Get("X-Amz-Date")
	amzDate, err := time.Parse("20060102T150405Z", amzDateStr)
	if err != nil {
		return fmt.Errorf("invalid X-Amz-Date: %w", err)
	}
	expiresSec, err := strconv.ParseInt(q.Get("X-Amz-Expires"), 10, 64)
	if err != nil || expiresSec <= 0 {
		return errors.New("invalid X-Amz-Expires")
	}
	nowUTC := now.UTC()
	if nowUTC.Before(amzDate.Add(-5*time.Minute)) || nowUTC.After(amzDate.Add(time.Duration(expiresSec)*time.Second)) {
		return errors.New("presigned URL expired or not yet valid")
	}

	cred := q.Get("X-Amz-Credential")
	credParts := strings.Split(cred, "/")
	if len(credParts) != 5 {
		return errors.New("malformed X-Amz-Credential")
	}
	if credParts[0] != accessKeyID || credParts[2] != region || credParts[3] != sigV4Service || credParts[4] != sigV4Terminator {
		return errors.New("credential mismatch")
	}
	dateStamp := credParts[1]
	if dateStamp != amzDate.Format("20060102") {
		return errors.New("date stamp mismatch")
	}

	signedHeadersStr := q.Get("X-Amz-SignedHeaders")
	if signedHeadersStr == "" {
		return errors.New("missing X-Amz-SignedHeaders")
	}
	signedHeaderNames := strings.Split(signedHeadersStr, ";")
	hdrMap := make(map[string]string, len(signedHeaderNames))
	for _, name := range signedHeaderNames {
		ln := strings.ToLower(strings.TrimSpace(name))
		if ln == "host" {
			hdrMap["host"] = u.Host
			continue
		}
		val := strings.TrimSpace(headers.Get(ln))
		if val == "" {
			return fmt.Errorf("missing signed header %q", ln)
		}
		hdrMap[ln] = val
	}
	canonicalHeaders, recomputedSignedHeaders := buildCanonicalHeaders(hdrMap)
	if recomputedSignedHeaders != signedHeadersStr {
		return errors.New("X-Amz-SignedHeaders not canonically sorted")
	}

	qParams := make(map[string]string, len(q))
	for k, vals := range q {
		if k == "X-Amz-Signature" {
			continue
		}
		if len(vals) > 0 {
			qParams[k] = vals[0]
		}
	}
	canonicalQuery := buildCanonicalQuery(qParams)
	canonicalURI := awsURIEncode(u.Path, false)
	credentialScope := fmt.Sprintf("%s/%s/%s/%s", dateStamp, region, sigV4Service, sigV4Terminator)

	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeadersStr,
		unsignedPayload,
	}, "\n")
	stringToSign := strings.Join([]string{
		sigV4Algorithm,
		amzDateStr,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveSigningKey(secretAccessKey, dateStamp, region, sigV4Service)
	expectedSig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	if !hmac.Equal([]byte(strings.ToLower(providedSig)), []byte(expectedSig)) {
		return errors.New("signature mismatch")
	}
	return nil
}

func validateTenantObjectKey(key string) error {
	if !strings.HasPrefix(key, "orgs/") {
		return errors.New("object key must be prefixed with orgs/{org_id}/")
	}
	if strings.Contains(key, "..") || strings.Contains(key, `\`) || strings.HasSuffix(key, "/") {
		return errors.New("object key contains forbidden path characters")
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x20 || key[i] == 0x7f {
			return errors.New("object key contains control characters")
		}
	}
	return nil
}

func isValidBucketName(bucket string) bool {
	if len(bucket) < 3 || len(bucket) > 63 {
		return false
	}
	if strings.Contains(bucket, "..") {
		return false
	}
	isAlnum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
	}
	if !isAlnum(bucket[0]) || !isAlnum(bucket[len(bucket)-1]) {
		return false
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		ok := isAlnum(c) || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func clampTTL(v, fallback time.Duration) time.Duration {
	if v <= 0 {
		return fallback
	}
	if v < minPresignTTL {
		return minPresignTTL
	}
	if v > maxPresignTTL {
		return maxPresignTTL
	}
	return v
}

func buildCanonicalHeaders(hdrs map[string]string) (string, string) {
	keys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(collapseSpaces(hdrs[k]))
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(keys, ";")
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func buildCanonicalQuery(params map[string]string) string {
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(params))
	for k, v := range params {
		pairs = append(pairs, kv{k: awsURIEncode(k, true), v: awsURIEncode(v, true)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, p.k+"="+p.v)
	}
	return strings.Join(parts, "&")
}

func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (!encodeSlash && c == '/') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte(sigV4Terminator))
}

func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
