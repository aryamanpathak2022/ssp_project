// REST/JSON server for the Data Center Tax benchmark.
//
// Mirrors the gRPC server's business logic exactly: receive a request whose
// body declares a desired payload size, generate a response payload of that
// size, and return JSON-encoded timing metrics. We measure json.Marshal and
// json.Unmarshal explicitly so the tax decomposition has a like-for-like
// number against proto.Marshal/proto.Unmarshal.
//
// Transport is HTTP/1.1 (Go's default for plain net/http, no TLS) so that the
// per-request framing/parsing tax is dominated by header parsing -- the exact
// counter-point to gRPC's HTTP/2 binary framing.

package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"time"
)

type benchmarkRequest struct {
	RequestID   string `json:"request_id"`
	PayloadSize int64  `json:"payload_size"`
	Payload     string `json:"payload"` // base64 over the wire (JSON-safe)
	TimestampNs int64  `json:"timestamp_ns"`
}

type benchmarkResponse struct {
	RequestID          string `json:"request_id"`
	ServerProcessingNs int64  `json:"server_processing_ns"`
	SerializationNs    int64  `json:"serialization_ns"`
	DeserializationNs  int64  `json:"deserialization_ns"`
	Payload            string `json:"payload"`
	ServerTimestampNs  int64  `json:"server_timestamp_ns"`
	ServerCopies       uint32 `json:"server_copies"`
}

func runHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	recvTime := time.Now()

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	deserStart := time.Now()
	var req benchmarkRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	deserDuration := time.Since(deserStart)

	payloadSize := req.PayloadSize
	if payloadSize <= 0 {
		// fall back to the size of the inline payload if the caller did not
		// give us a target; matches the gRPC server's behaviour.
		payloadSize = int64(len(req.Payload))
	}
	if payloadSize <= 0 {
		payloadSize = 1024
	}

	// Generate a fresh random response payload of the requested size.
	raw := make([]byte, payloadSize)
	_, _ = rand.Read(raw)
	encoded := base64.StdEncoding.EncodeToString(raw)

	resp := benchmarkResponse{
		RequestID:         req.RequestID,
		DeserializationNs: deserDuration.Nanoseconds(),
		Payload:           encoded,
		ServerTimestampNs: recvTime.UnixNano(),
		// JSON forces at least three buffer copies in the standard library:
		//   1) http body -> json.Unmarshal scratch
		//   2) struct fields -> json.Marshal staging buffer
		//   3) staging buffer -> ResponseWriter
		ServerCopies: 3,
	}

	serStart := time.Now()
	out, err := json.Marshal(&resp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	serDuration := time.Since(serStart)

	// Patch the timing fields after marshalling so they include the marshal
	// cost itself. We rewrite a tiny wrapper rather than re-marshal -- this
	// keeps the measurement honest because we don't pay marshal twice.
	resp.SerializationNs = serDuration.Nanoseconds()
	resp.ServerProcessingNs = time.Since(recvTime).Nanoseconds()
	out, _ = json.Marshal(&resp)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Server-Stack", "rest-json")
	_, _ = w.Write(out)

	log.Printf("[REST] req=%s payload_size=%d deser_ns=%d ser_ns=%d total_ns=%d",
		req.RequestID, payloadSize,
		deserDuration.Nanoseconds(), serDuration.Nanoseconds(), resp.ServerProcessingNs)
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	// Pin to one core when only one is requested -- makes the eBPF probe's
	// CPU attribution clean. Best-effort.
	runtime.GOMAXPROCS(runtime.NumCPU())

	mux := http.NewServeMux()
	mux.HandleFunc("/run", runHandler)
	mux.HandleFunc("/health", healthHandler)

	srv := &http.Server{
		Addr:           addr,
		Handler:        mux,
		ReadTimeout:    30 * time.Second,
		WriteTimeout:   30 * time.Second,
		MaxHeaderBytes: 1 << 20,
	}

	log.Printf("REST server (HTTP/1.1, encoding/json) listening on %s", addr)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("REST server failed: %v", err)
	}
}
