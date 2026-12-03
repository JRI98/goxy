package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/JRI98/goxy/internal/argon2id"
	"github.com/caddyserver/certmagic"
	"github.com/libdns/cloudflare"
	"golang.org/x/net/quic"
)

const tunnelALPN = "goxy-tunnel"

var (
	errInvalidSecret = errors.New("invalid secret for subdomain")
	errNoOrigin      = errors.New("no connection for subdomain")
)

type SubdomainInfo struct {
	secretHash        []byte
	secretSalt        []byte
	originConnections []*quic.Conn
	timeWhenNoOrigin  time.Time
}

func (i *SubdomainInfo) isExpired() bool {
	return len(i.originConnections) == 0 && !i.timeWhenNoOrigin.IsZero() && time.Since(i.timeWhenNoOrigin) > 7*24*time.Hour
}

// TODO: persist in a database (SQLite)
type SubdomainsStore struct {
	mu sync.RWMutex

	subdomainNameToInfo map[string]*SubdomainInfo
}

func subdomainGetRandomConnection(subdomainsStore *SubdomainsStore, subdomainName string) *quic.Conn {
	subdomainsStore.mu.RLock()
	defer subdomainsStore.mu.RUnlock()

	info := subdomainsStore.subdomainNameToInfo[subdomainName]
	if info == nil || len(info.originConnections) == 0 {
		return nil
	}

	// TODO: allow configuring the distribution: random, round robin, least connections
	return info.originConnections[rand.Intn(len(info.originConnections))]
}

func subdomainAddConnectionIfSecret(subdomainsStore *SubdomainsStore, subdomainName string, secret string, conn *quic.Conn) error {
	if secret == "" {
		return errors.New("secret must not be empty")
	}

	subdomainsStore.mu.RLock()
	info := subdomainsStore.subdomainNameToInfo[subdomainName]
	var existingHash, existingSalt []byte
	if info != nil && !info.isExpired() {
		existingHash, existingSalt = info.secretHash, info.secretSalt
	}
	subdomainsStore.mu.RUnlock()

	var newHash, newSalt []byte
	if existingHash != nil {
		ok, err := argon2id.VerifyKDF32([]byte(secret), existingHash, existingSalt)
		if err != nil {
			return err
		}
		if !ok {
			return errInvalidSecret
		}
	} else {
		var err error
		newHash, newSalt, err = argon2id.HashKDF32([]byte(secret))
		if err != nil {
			return err
		}
	}

	subdomainsStore.mu.Lock()
	current := subdomainsStore.subdomainNameToInfo[subdomainName]
	if current == nil || current.isExpired() {
		if newHash == nil {
			// Expired between RUnlock and Lock, retry.
			subdomainsStore.mu.Unlock()
			return subdomainAddConnectionIfSecret(subdomainsStore, subdomainName, secret, conn)
		}
		subdomainsStore.subdomainNameToInfo[subdomainName] = &SubdomainInfo{
			secretHash:        newHash,
			secretSalt:        newSalt,
			originConnections: []*quic.Conn{conn},
		}
		subdomainsStore.mu.Unlock()
		return nil
	}

	if current != info {
		// Another goroutine registered this subdomain concurrently, retry.
		subdomainsStore.mu.Unlock()
		return subdomainAddConnectionIfSecret(subdomainsStore, subdomainName, secret, conn)
	}

	current.originConnections = append(current.originConnections, conn)
	current.timeWhenNoOrigin = time.Time{}
	subdomainsStore.mu.Unlock()
	return nil
}

func subdomainRemoveConnection(subdomainsStore *SubdomainsStore, subdomainName string, conn *quic.Conn) error {
	subdomainsStore.mu.Lock()
	defer subdomainsStore.mu.Unlock()

	info := subdomainsStore.subdomainNameToInfo[subdomainName]
	if info == nil {
		return errors.New("connection not found for subdomain")
	}

	for i, c := range info.originConnections {
		if c == conn {
			info.originConnections = slices.Delete(info.originConnections, i, i+1)
			break
		}
	}

	if len(info.originConnections) == 0 {
		info.timeWhenNoOrigin = time.Now()
	}

	return nil
}

var RESERVED_SUBDOMAINS = []string{"admin", "beta", "blog", "ftp", "imap", "mail", "pop", "pop3", "sftp", "smtp", "ssl", "www"}

func isValidSubdomainName(subdomainName string) bool {
	if slices.Contains(RESERVED_SUBDOMAINS, subdomainName) {
		return false
	}

	if len(subdomainName) < 3 || len(subdomainName) > 63 {
		return false
	}

	if subdomainName[0] == '-' || subdomainName[len(subdomainName)-1] == '-' {
		return false
	}

	for _, char := range subdomainName {
		if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
			return false
		}
	}

	return true
}

func doAuthentication(ctx context.Context, conn *quic.Conn) (string, string, error) {
	authStream, err := conn.AcceptStream(ctx)
	if err != nil {
		return "", "", fmt.Errorf("error in AcceptStream: %w", err)
	}
	defer authStream.Close()

	authInfo, err := io.ReadAll(authStream)
	if err != nil {
		return "", "", fmt.Errorf("error in ReadAll: %w", err)
	}

	rawSubdomain, secret, found := strings.Cut(string(authInfo), ":")
	if !found || secret == "" {
		return "", "", errors.New("malformed authentication payload")
	}

	subdomainName := strings.ToLower(strings.TrimSpace(rawSubdomain))
	if !isValidSubdomainName(subdomainName) {
		return "", "", fmt.Errorf("invalid subdomain name: %q", subdomainName)
	}

	return subdomainName, secret, nil
}

func handleOriginConnection(ctx context.Context, originConnection *quic.Conn, subdomainsStore *SubdomainsStore) {
	defer originConnection.Close()

	slog.Info("Accepted agent QUIC connection", slog.String("connection", originConnection.String()))

	subdomainName, secret, err := doAuthentication(ctx, originConnection)
	if err != nil {
		slog.Error("Failed to authenticate agent connection", slog.Any("error", err))
		return
	}

	err = subdomainAddConnectionIfSecret(subdomainsStore, subdomainName, secret, originConnection)
	if err != nil {
		slog.Error("Failed to register agent connection for subdomain", slog.String("subdomain", subdomainName), slog.Any("error", err))
		return
	}
	defer func() {
		err = subdomainRemoveConnection(subdomainsStore, subdomainName, originConnection)
		if err != nil {
			slog.Error("Failed to remove agent connection for subdomain", slog.String("subdomain", subdomainName), slog.Any("error", err))
		}
	}()

	err = originConnection.Wait(ctx)
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Error("Agent QUIC connection closed with error", slog.String("subdomain", subdomainName), slog.Any("error", err))
	}
}

func loadTLSConfig(domains []string, baseTLSConfig *tls.Config) (*tls.Config, error) {
	if baseTLSConfig != nil {
		return baseTLSConfig.Clone(), nil
	}
	return certmagic.TLS(domains)
}

func runOrigins(ctx context.Context, shutdownWaitGroup *sync.WaitGroup, cancelCtx context.CancelFunc, subdomainsStore *SubdomainsStore, domain string, port string, baseTLSConfig *tls.Config) {
	defer shutdownWaitGroup.Done()
	defer cancelCtx()
	defer slog.Warn("QUIC tunnel server shutting down")

	serverTLS, err := loadTLSConfig([]string{domain}, baseTLSConfig)
	if err != nil {
		slog.Error("Failed to load TLS configuration for QUIC tunnel", slog.Any("error", err))
		return
	}
	serverTLS.NextProtos = []string{tunnelALPN}
	serverTLS.MinVersion = tls.VersionTLS13

	serverEndpoint, err := quic.Listen("udp", fmt.Sprintf(":%s", port), &quic.Config{
		TLSConfig:       serverTLS,
		KeepAlivePeriod: 15 * time.Second,
	})
	if err != nil {
		slog.Error("Failed to start QUIC tunnel listener", slog.Any("error", err))
		return
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = serverEndpoint.Close(shutdownCtx)
	}()

	slog.Info("Listening for agent QUIC connections", slog.String("port", port))

	for {
		conn, err := serverEndpoint.Accept(ctx)
		if err != nil {
			slog.Error("Failed to accept agent QUIC connection", slog.Any("error", err))
			return
		}

		go handleOriginConnection(ctx, conn, subdomainsStore)
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type streamReadCloser struct {
	io.ReadCloser
	stream *quic.Stream
}

func (s *streamReadCloser) Close() error {
	err := s.ReadCloser.Close()
	_ = s.stream.Close()
	return err
}

type subdomainCtxKey struct{}

func runProxy(ctx context.Context, shutdownWaitGroup *sync.WaitGroup, cancelCtx context.CancelFunc, subdomainsStore *SubdomainsStore, domain string, baseTLSConfig *tls.Config) {
	defer shutdownWaitGroup.Done()
	defer cancelCtx()
	defer slog.Warn("HTTPS proxy server shutting down")

	tlsConfig, err := loadTLSConfig([]string{fmt.Sprintf("*.%s", domain)}, baseTLSConfig)
	if err != nil {
		slog.Error("Failed to load TLS configuration for HTTPS proxy", slog.Any("error", err))
		return
	}
	tlsConfig.NextProtos = []string{"h2", "http/1.1"}

	reverseProxy := &httputil.ReverseProxy{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			subdomain, _ := r.Context().Value(subdomainCtxKey{}).(string)
			originConnection := subdomainGetRandomConnection(subdomainsStore, subdomain)
			if originConnection == nil {
				return nil, errNoOrigin
			}

			stream, err := originConnection.NewStream(r.Context())
			if err != nil {
				_ = subdomainRemoveConnection(subdomainsStore, subdomain, originConnection)
				return nil, err
			}

			stream.SetWriteContext(r.Context())
			stream.SetReadContext(r.Context())

			if err := r.Write(stream); err != nil {
				_ = stream.Close()
				return nil, err
			}
			if err := stream.Flush(); err != nil {
				_ = stream.Close()
				return nil, err
			}

			resp, err := http.ReadResponse(bufio.NewReader(stream), r)
			if err != nil {
				_ = stream.Close()
				return nil, err
			}
			resp.Body = &streamReadCloser{ReadCloser: resp.Body, stream: stream}
			return resp, nil
		}),
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetXForwarded()
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = pr.In.Host
			pr.Out.Host = pr.In.Host
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, errNoOrigin) {
				slog.Warn("No active agent connection for subdomain", slog.String("host", r.Host))
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			slog.Error("Failed to forward request to agent", slog.String("host", r.Host), slog.Any("error", err))
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		},
	}

	normalizedDomain := strings.ToLower(strings.TrimSuffix(domain, "."))

	server := &http.Server{
		Addr: ":443",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := r.Host
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			host = strings.ToLower(strings.TrimSuffix(host, "."))

			sniValid := r.TLS == nil || r.TLS.ServerName == "" || strings.ToLower(strings.TrimSuffix(r.TLS.ServerName, ".")) == host
			subdomain, ok := strings.CutSuffix(host, "."+normalizedDomain)
			if host == "" || !sniValid || !ok || !isValidSubdomainName(subdomain) {
				slog.Error("Rejected request due to invalid host or SNI mismatch", slog.String("host", r.Host))
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
			reverseProxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), subdomainCtxKey{}, subdomain)))
		}),
		TLSConfig:      tlsConfig,
		MaxHeaderBytes: 1 << 20,
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	slog.Info("Listening for HTTPS requests on port 443")

	if err := server.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("HTTPS proxy server failed", slog.Any("error", err))
	}
}

func main() {
	var PORT string
	var DOMAIN string
	var EMAIL string
	var CLOUDFLARE_API_TOKEN string
	var TLS_CERT string
	var TLS_KEY string

	flag.StringVar(&PORT, "port", "", "port")
	flag.StringVar(&DOMAIN, "domain", "", "domain name")
	flag.StringVar(&EMAIL, "email", "", "email address")
	flag.StringVar(&CLOUDFLARE_API_TOKEN, "cloudflare-api-token", "", "cloudflare API token with Zone.DNS Edit permission")
	flag.StringVar(&TLS_CERT, "tls-cert", "", "path to TLS certificate file (skips ACME/Cloudflare)")
	flag.StringVar(&TLS_KEY, "tls-key", "", "path to TLS private key file (skips ACME/Cloudflare)")
	flag.Parse()

	if PORT == "" || DOMAIN == "" {
		flag.Usage()
		return
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	})))

	var baseTLSConfig *tls.Config
	if TLS_CERT != "" || TLS_KEY != "" {
		if TLS_CERT == "" || TLS_KEY == "" {
			slog.Error("Both -tls-cert and -tls-key must be provided")
			return
		}
		cert, err := tls.LoadX509KeyPair(TLS_CERT, TLS_KEY)
		if err != nil {
			slog.Error("Error loading TLS key pair", slog.Any("error", err))
			return
		}
		baseTLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}}
	} else {
		if EMAIL == "" {
			flag.Usage()
			return
		}

		// TODO: support more providers: https://github.com/orgs/libdns/repositories
		var dnsProvider certmagic.DNSProvider
		if CLOUDFLARE_API_TOKEN != "" {
			dnsProvider = &cloudflare.Provider{
				APIToken: CLOUDFLARE_API_TOKEN,
			}
		} else {
			slog.Error("No DNS provider specified")
			return
		}

		certmagic.DefaultACME.Email = EMAIL
		certmagic.DefaultACME.DNS01Solver = &certmagic.DNS01Solver{
			DNSProvider: dnsProvider,
		}
	}

	ctx, cancelCtx := context.WithCancel(context.Background())
	shutdownWaitGroup := &sync.WaitGroup{}

	subdomainsStore := &SubdomainsStore{
		subdomainNameToInfo: make(map[string]*SubdomainInfo),
	}

	shutdownWaitGroup.Add(1)
	go runOrigins(ctx, shutdownWaitGroup, cancelCtx, subdomainsStore, DOMAIN, PORT, baseTLSConfig)

	shutdownWaitGroup.Add(1)
	go runProxy(ctx, shutdownWaitGroup, cancelCtx, subdomainsStore, DOMAIN, baseTLSConfig)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)

	select {
	case <-ctx.Done():
	case <-quit:
		cancelCtx()
	}

	shutdownWaitGroup.Wait()
}
