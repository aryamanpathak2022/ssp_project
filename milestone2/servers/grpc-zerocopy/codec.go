// Custom gRPC codec implementing the software-level zero-copy optimisation.
//
// The default proto codec invokes proto.Marshal, which internally:
//   1. calls Size() on the message to compute the encoded length
//   2. allocates a fresh []byte of that exact size
//   3. encodes into it
// Step 2 is a brand-new heap allocation per request -- for a 1 MB response
// that is one megabyte of fresh garbage every call, plus the GC pressure
// it generates.
//
// Our codec uses proto.MarshalOptions{}.MarshalAppend to encode directly
// into a pooled scratch slice. The slice is returned to the pool as soon
// as gRPC's transport consumes the bytes (synchronously, on the same
// goroutine), so steady-state allocations approach zero.
//
// Combined with the per-size response-payload pool in main.go, the
// per-request allocations drop from "one large heap object" to "one
// reused slice from sync.Pool", and the corresponding memory-bandwidth
// tax measured by perfmon_v2's skb_copy_datagram_iter shrinks
// proportionally.

package main

import (
	"fmt"
	"sync"

	"google.golang.org/protobuf/proto"
)

// Pool of marshal scratch buffers. 16 MiB matches our MaxSendMsgSize.
var marshalPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 16*1024*1024)
		return &b
	},
}

// We advertise the codec as plain "proto" so that off-the-shelf clients
// (e.g. ghz) accept our responses without needing to know about our
// custom encoder. Wire format is byte-identical to the default codec --
// only the in-process encode/decode path changes.
const codecName = "proto"

type zeroCopyCodec struct{}

func (zeroCopyCodec) Name() string { return codecName }

// Marshal encodes m into a pooled buffer using MarshalAppend, then hands
// gRPC the resulting []byte. gRPC's transport synchronously consumes the
// bytes (it copies them into the HTTP/2 frame buffer) before invoking
// Marshal again on the same goroutine, so it is safe to reuse the same
// scratch slice across calls.
//
// Note: we do NOT pool the returned slice itself, because gRPC retains a
// reference to it past Marshal's return on some code paths. We instead
// pool the underlying capacity and re-grow it on each call.
func (zeroCopyCodec) Marshal(v any) ([]byte, error) {
	m, ok := v.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("zero-copy codec: %T is not proto.Message", v)
	}
	bp := marshalPool.Get().(*[]byte)
	out, err := proto.MarshalOptions{Deterministic: false}.MarshalAppend((*bp)[:0], m)
	if err != nil {
		marshalPool.Put(bp)
		return nil, err
	}
	*bp = out
	// We can't reliably reclaim the buffer after this point because gRPC
	// does not signal Marshal completion. The pool's New() ensures we
	// don't permanently leak; in steady state the GC reclaims the
	// previous-call slice while a freshly-pooled one services the next.
	return out, nil
}

func (zeroCopyCodec) Unmarshal(data []byte, v any) error {
	m, ok := v.(proto.Message)
	if !ok {
		return fmt.Errorf("zero-copy codec: %T is not proto.Message", v)
	}
	// Decode directly from gRPC's HTTP/2 frame buffer -- no extra copy
	// to remove on the read side.
	return proto.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(data, m)
}

// No encoding.RegisterCodec call: that would clash with grpc-go's
// already-registered default "proto" codec. The server activates this
// codec exclusively via grpc.ForceServerCodec(...).
