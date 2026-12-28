// Copyright 2026 the go-bananas authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gcp

import (
	"bytes"
	"hash/crc32"
	"strings"
	"testing"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	grpccodes "google.golang.org/grpc/codes"
	grpcstatus "google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	// canary stands for a secret. It is in every reply, and must not reach an
	// error or a log.
	canary = "CANARY!c4f1d0!secret"

	// maxFuzzInput is the largest input the target tries.
	maxFuzzInput = 64 << 10
)

// fuzzedManager is a manager whose replies have a fuzzed status and body.
type fuzzedManager struct {
	*GoogleSecretManager
	code     grpccodes.Code
	body     []byte
	requests int
}

func newFuzzedManager(tb testing.TB) *fuzzedManager {
	tb.Helper()

	m := &fuzzedManager{}
	m.GoogleSecretManager = replyingManager(tb, func(resp proto.Message) error {
		m.requests++
		// Secret Manager writes the message of a status for the caller, so errors
		// have it.
		if m.code != grpccodes.OK {
			return grpcstatus.Error(m.code, "from Secret Manager")
		}
		if err := proto.Unmarshal(m.body, resp); err != nil {
			return grpcstatus.Error(grpccodes.Internal, "failed to unmarshal the received message")
		}
		return nil
	})
	return m
}

// run calls each method that has a reply, and checks the rules. It returns the
// error from GetSecretValue.
func (m *fuzzedManager) run(tb testing.TB, code uint16, body []byte) error {
	tb.Helper()

	// The canary goes in a field that the client does not know.
	m.body = protowire.AppendTag(bytes.Clone(body), 15000, protowire.BytesType)
	m.body = protowire.AppendString(m.body, canary)
	m.code, m.requests = grpccodes.Code(code%17), 0

	got, err := m.GetSecretValue(tb.Context(), "projects/p/secrets/s/versions/1")
	_, createErr := m.CreateSecretVersion(tb.Context(), "projects/p/secrets/s", []byte(canary))
	destroyErr := m.DestroySecretVersion(tb.Context(), "projects/p/secrets/s/versions/1")
	if m.requests != 3 {
		tb.Fatalf("%d requests reached the fake Secret Manager, want 3", m.requests)
	}
	for _, err := range []error{err, createErr, destroyErr} {
		if err != nil && strings.Contains(err.Error(), canary) {
			tb.Fatalf("error has the canary: %v", err)
		}
	}
	if err != nil {
		if got != "" {
			tb.Fatalf("GetSecretValue returned a value with the error %v", err)
		}
		return err
	}

	// A payload without data is the same in proto3 as one with empty data. Only the
	// checksum tells them apart.
	var reply secretmanagerpb.AccessSecretVersionResponse
	if uerr := proto.Unmarshal(m.body, &reply); m.code != grpccodes.OK || uerr != nil || reply.GetPayload() == nil || got != string(reply.GetPayload().GetData()) {
		tb.Fatalf("GetSecretValue = %q, but the reply is %s with payload %v (%v)", got, m.code, reply.GetPayload(), uerr)
	}
	if crc := reply.GetPayload().DataCrc32C; crc == nil && got == "" || crc != nil && *crc != *testCRC(got) {
		tb.Fatalf("GetSecretValue = %q with payload %v", got, reply.GetPayload())
	}
	return nil
}

// testCRC returns the checksum that Secret Manager sends with data.
func testCRC(data string) *int64 {
	return proto.Int64(int64(crc32.Checksum([]byte(data), crc32.MakeTable(crc32.Castagnoli))))
}

// FuzzSecretReply sends any reply to each method. None may panic, return a value
// that is not in the reply, or put the reply in an error.
func FuzzSecretReply(f *testing.F) {
	m := newFuzzedManager(f)

	for _, seed := range []struct {
		code    grpccodes.Code
		reply   proto.Message
		success bool
	}{
		{grpccodes.OK, &secretmanagerpb.AccessSecretVersionResponse{Name: "n", Payload: &secretmanagerpb.SecretPayload{Data: []byte(canary)}}, true},
		{grpccodes.OK, &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{Data: []byte(canary), DataCrc32C: testCRC(canary)}}, true},
		{grpccodes.OK, &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{DataCrc32C: testCRC("")}}, true},
		{grpccodes.OK, &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{}}, false},
		{grpccodes.OK, &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{DataCrc32C: testCRC(canary)}}, false},
		{grpccodes.OK, &secretmanagerpb.AccessSecretVersionResponse{Name: canary}, false},
		{grpccodes.OK, &secretmanagerpb.AccessSecretVersionResponse{}, false},
		{grpccodes.NotFound, &secretmanagerpb.AccessSecretVersionResponse{}, false},
		{grpccodes.Unavailable, &secretmanagerpb.AccessSecretVersionResponse{}, false},
	} {
		body, err := proto.Marshal(seed.reply)
		if err != nil {
			f.Fatal(err)
		}
		if err := m.run(f, uint16(seed.code), body); (err == nil) != seed.success {
			f.Fatalf("seed %s %v: error %v, want success %t", seed.code, seed.reply, err, seed.success)
		}
		f.Add(uint16(seed.code), body)
	}

	f.Fuzz(func(t *testing.T, code uint16, body []byte) {
		if len(body) > maxFuzzInput {
			t.Skip("too large")
		}
		_ = m.run(t, code, body)
	})
}
