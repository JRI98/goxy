package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/quic"
)

const tunnelALPN = "goxy-tunnel"

var originHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func doAuthentication(ctx context.Context, conn *quic.Conn, subdomain string, password string) error {
	authStream, err := conn.NewSendOnlyStream(ctx)
	if err != nil {
		return fmt.Errorf("error in NewSendOnlyStream: %w", err)
	}
	defer authStream.Close()

	if _, err := fmt.Fprintf(authStream, "%s:%s", subdomain, password); err != nil {
		return fmt.Errorf("error in Write: %w", err)
	}

	return nil
}

func handleStream(ctx context.Context, stream *quic.Stream, originAddress string) {
	defer stream.Close()

	slog.Info("Accepted proxied request stream")

	request, err := http.ReadRequest(bufio.NewReader(stream))
	if err != nil {
		slog.Error("Failed to read proxied HTTP request from stream", slog.Any("error", err))
		return
	}
	defer request.Body.Close()

	request = request.WithContext(ctx)
	request.RequestURI = ""
	request.URL.Scheme = "http"
	request.URL.Host = originAddress

	response, err := originHTTPClient.Do(request)
	if err != nil {
		slog.Error("Failed to send request to origin", slog.Any("error", err))
		body := http.StatusText(http.StatusBadGateway) + "\n"
		resp := &http.Response{
			StatusCode:    http.StatusBadGateway,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"text/plain; charset=utf-8"}},
			ContentLength: int64(len(body)),
			Close:         true,
			Body:          io.NopCloser(strings.NewReader(body)),
		}
		_ = resp.Write(stream)
		_ = stream.Flush()
		return
	}

	err = response.Write(stream) // Write closes the response body
	if err != nil {
		slog.Error("Failed to write origin response to stream", slog.Any("error", err))
		return
	}
	_ = stream.Flush()
}

func runAgent(ctx context.Context, shutdownWaitGroup *sync.WaitGroup, cancelCtx context.CancelFunc, proxyAddress string, originAddress string, subdomain string, password string) {
	defer shutdownWaitGroup.Done()
	defer cancelCtx()
	defer slog.Warn("Agent is shutting down")

	agentEndpoint, err := quic.Listen("udp", ":0", nil)
	if err != nil {
		slog.Error("Failed to start local QUIC endpoint", slog.Any("error", err))
		return
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = agentEndpoint.Close(shutdownCtx)
	}()

	conn, err := agentEndpoint.Dial(ctx, "udp", proxyAddress, &quic.Config{
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{tunnelALPN},
		},
		KeepAlivePeriod: 15 * time.Second,
		// QLogLogger: slog.Default(),
	})
	if err != nil {
		slog.Error("Failed to connect to proxy server", slog.Any("error", err))
		return
	}
	defer conn.Close()

	slog.Info("Connected to proxy server", slog.String("connection", conn.String()))

	err = doAuthentication(ctx, conn, subdomain, password)
	if err != nil {
		slog.Error("Failed to authenticate with proxy server", slog.Any("error", err))
		return
	}

	slog.Info("Authenticated with proxy server", slog.String("connection", conn.String()))

	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			slog.Error("Failed to accept stream from proxy server", slog.Any("error", err))
			return
		}

		go handleStream(ctx, stream, originAddress)
	}
}

func main() {
	var PROXY_ADDRESS string
	var ORIGIN_ADDRESS string
	var SUBDOMAIN string
	var PASSWORD string

	flag.StringVar(&PROXY_ADDRESS, "proxy-address", "", "proxy address with host and port")
	flag.StringVar(&ORIGIN_ADDRESS, "origin-address", "", "origin address")
	flag.StringVar(&SUBDOMAIN, "subdomain", "", "subdomain name")
	flag.StringVar(&PASSWORD, "password", "", "password")
	flag.Parse()

	if PROXY_ADDRESS == "" || ORIGIN_ADDRESS == "" || SUBDOMAIN == "" || PASSWORD == "" {
		flag.Usage()
		return
	}

	ctx, cancelCtx := context.WithCancel(context.Background())
	shutdownWaitGroup := &sync.WaitGroup{}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	})))

	shutdownWaitGroup.Add(1)
	go runAgent(ctx, shutdownWaitGroup, cancelCtx, PROXY_ADDRESS, ORIGIN_ADDRESS, SUBDOMAIN, PASSWORD)

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt)

	select {
	case <-ctx.Done():
	case <-quit:
		cancelCtx()
	}

	shutdownWaitGroup.Wait()
}
