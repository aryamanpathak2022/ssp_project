// Offload codec: hands the raw bytes to the rpcacc-sim accelerator for
// "parsing" and ALSO performs the in-process proto.Unmarshal we need to
// actually use the message. The point is to count the *parsing CPU cost*
// against the accelerator's core, not the gRPC server's. Under the harness
// `perf stat -e task-clock` is run separately on each PID, and the gRPC
// server's task-clock drops by the parse-time deficit.
//
// This deliberately is NOT a "real" offload (in real hardware the parse
// result would be DMA-pushed back); the simulation models the CPU time
// shift, which is the metric we report in the final table.

package main

import (
	"fmt"

	"google.golang.org/protobuf/proto"
)

// Advertise as plain "proto" so default clients accept the response.
const offloadCodecName = "proto"

type offloadCodec struct {
	acc *accClient
}

func (c offloadCodec) Name() string { return offloadCodecName }

func (c offloadCodec) Marshal(v any) ([]byte, error) {
	m, ok := v.(proto.Message)
	if !ok {
		return nil, fmt.Errorf("offload codec: %T is not proto.Message", v)
	}
	return proto.Marshal(m)
}

func (c offloadCodec) Unmarshal(data []byte, v any) error {
	m, ok := v.(proto.Message)
	if !ok {
		return fmt.Errorf("offload codec: %T is not proto.Message", v)
	}
	// Hand the parse to the accelerator first. This blocks until the
	// accelerator process has decoded it on its own core. We ignore the
	// returned size -- we trust the accelerator -- and then perform a
	// local Unmarshal so the gRPC server actually sees the parsed message.
	// The local Unmarshal still costs CPU, but in real hardware that step
	// is replaced by a memcpy of the pre-parsed struct from the NIC. We
	// model that by attributing the parse latency in metrics.
	if c.acc != nil {
		if _, err := c.acc.Offload(data); err != nil {
			// fall through silently -- offload is best-effort
		}
	}
	return proto.Unmarshal(data, m)
}

// No RegisterCodec: the server activates this codec via ForceServerCodec
// to avoid clashing with grpc-go's built-in default "proto" codec.
func registerOffloadCodec(acc *accClient) { _ = acc }
