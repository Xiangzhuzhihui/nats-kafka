/*
 * Copyright 2019 The NATS Authors
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package core

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/stretchr/testify/require"
)

func TestBuildNatsEnvelope(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 123000000, time.UTC)
	msg := nats.NewMsg("1.device.report")
	msg.Reply = "_INBOX.reply"
	msg.Header.Add("X-Trace", "abc")
	msg.Data = []byte("hello world")

	var env map[string]any
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, true, now), &env))

	require.Equal(t, "1.device.report", env["subject"])
	require.Equal(t, "2026-12-04T10:00:00.123Z", env["time"])
	require.Equal(t, "_INBOX.reply", env["reply"])
	require.Equal(t, "hello world", env["data"])
	require.NotContains(t, env, "data_base64")
	require.NotContains(t, env, "jwt")
	require.Equal(t, map[string]any{"X-Trace": []any{"abc"}}, env["headers"])
}

func TestBuildNatsEnvelopeOmitsReply(t *testing.T) {
	msg := nats.NewMsg("1.device.report")
	msg.Reply = "$JS.ACK.stream.1"
	msg.Data = []byte("hello")

	var env map[string]any
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, false, time.Now()), &env))
	require.NotContains(t, env, "reply")
}

func TestBuildNatsEnvelopeBinaryPayloadAsString(t *testing.T) {
	payload := []byte{0xff, 0xfe, 0x00, 0x01}
	msg := nats.NewMsg("1.device.report")
	msg.Data = payload

	var env map[string]any
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, false, time.Now()), &env))
	require.NotContains(t, env, "data_base64")
	// Invalid UTF-8 bytes are replaced with U+FFFD by the JSON encoder.
	require.Equal(t, "\ufffd\ufffd\x00\x01", env["data"])
}

func TestBuildNatsEnvelopeTerminalSubjectFields(t *testing.T) {
	msg := nats.NewMsg("1.iot.local-gw.GW01.gw-01.shell.sess123.4452422.output")
	msg.Data = []byte("ls")

	var env map[string]any
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, false, time.Now()), &env))
	require.Equal(t, "GW01", env["productKey"])
	require.Equal(t, "gw-01", env["deviceName"])
	require.Equal(t, "sess123", env["sessionId"])
	require.Equal(t, "4452422", env["userId"])
	require.Equal(t, "output", env["event"])
}

func TestBuildNatsEnvelopeTerminalSubjectNoEvent(t *testing.T) {
	msg := nats.NewMsg("1.iot.local-gw.GW01.gw-01.shell.sess123.4452422")
	msg.Data = []byte("ls")

	var env map[string]any
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, false, time.Now()), &env))
	require.Equal(t, "sess123", env["sessionId"])
	require.NotContains(t, env, "event")
}

func TestBuildNatsEnvelopeSubjectFieldsOmittedForOtherSubjects(t *testing.T) {
	msg := nats.NewMsg("1.user.online.4452422")
	msg.Data = []byte("hi")

	var env map[string]any
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, false, time.Now()), &env))
	for _, field := range []string{"productKey", "deviceName", "sessionId", "userId", "event"} {
		require.NotContains(t, env, field)
	}
}

func TestBuildNatsEnvelopeJWTClaims(t *testing.T) {
	claims := `{"aud":"AABCDEFGHIJKLMNOP","name":"iot_local_gw_terminal_cmd_kafak","subType":1,"endUser":42,"mch":7,"pk":"p1","dn":"d1","iss":"login",` +
		`"accessToken":"secret-access","refreshToken":"secret-refresh","merchants":[{"id":1}]}`
	token := "eyJhbGciOiJIUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".signature"

	msg := nats.NewMsg("1.device.report")
	msg.Header.Add("Authorization", "Bearer "+token)
	msg.Header.Add("X-Trace", "abc")
	msg.Data = []byte("hello")

	var env struct {
		Headers map[string][]string `json:"headers"`
		JWT     map[string]any      `json:"jwt"`
	}
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, false, time.Now()), &env))

	require.Equal(t, redactedJWT, env.Headers["Authorization"][0])
	require.Equal(t, "abc", env.Headers["X-Trace"][0])
	require.Equal(t, "AABCDEFGHIJKLMNOP", env.JWT["aud"])
	require.Equal(t, "iot_local_gw_terminal_cmd_kafak", env.JWT["name"])
	require.Equal(t, "p1", env.JWT["pk"])
	require.Equal(t, "d1", env.JWT["dn"])
	require.Equal(t, float64(42), env.JWT["endUser"])
	require.NotContains(t, env.JWT, "accessToken")
	require.NotContains(t, env.JWT, "refreshToken")
	require.NotContains(t, env.JWT, "merchants")
}

func TestBuildNatsEnvelopeIgnoresNonJWTHeader(t *testing.T) {
	msg := nats.NewMsg("1.device.report")
	msg.Header.Add("Authorization", "not-a-token")
	msg.Data = []byte("hello")

	var env struct {
		Headers map[string][]string `json:"headers"`
		JWT     map[string]any      `json:"jwt"`
	}
	require.NoError(t, json.Unmarshal(buildNatsEnvelope(msg, false, time.Now()), &env))

	require.Nil(t, env.JWT)
	require.Equal(t, "not-a-token", env.Headers["Authorization"][0])
}
