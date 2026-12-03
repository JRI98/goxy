package main

import (
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
)

func main() {
	var PORT string

	flag.StringVar(&PORT, "port", "", "port")
	flag.Parse()

	if PORT == "" {
		flag.Usage()
		return
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelDebug,
	})))

	http.HandleFunc("/{statusCode}", func(w http.ResponseWriter, r *http.Request) {
		slog.Info("Received request", slog.String("client_ip", r.Header.Get("X-Forwarded-For")))

		statusCode, err := strconv.Atoi(r.PathValue("statusCode"))
		statusText := http.StatusText(statusCode)
		if err != nil || statusText == "" {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		w.WriteHeader(statusCode)
		if statusCode >= 200 && statusCode != http.StatusNoContent && statusCode != http.StatusNotModified {
			_, _ = w.Write([]byte(statusText))
		}
	})

	slog.Info("Listening for HTTP/1.1 requests", slog.String("port", PORT))

	err := http.ListenAndServe(fmt.Sprintf(":%s", PORT), nil)
	if err != nil {
		slog.Error("Origin HTTP server failed", slog.Any("error", err))
	}
}
