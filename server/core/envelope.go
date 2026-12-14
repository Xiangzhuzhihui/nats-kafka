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
	"sort"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
)

// redactedJWT replaces a JWT found in message headers so the envelope carries
// the decoded claims but never the token itself.
const redactedJWT = "<redacted-jwt>"

// jwtEnvelopeClaims is the allow list of JWT payload claims copied into the
// envelope. Tokens and permission snapshots (accessToken, refreshToken,
// merchants, resources, ...) are deliberately dropped.
var jwtEnvelopeClaims = []string{
	"iss", "sub", "aud", "name", "subType", "userId", "developerId", "email",
	"endUser", "mch", "pk", "dn", "deviceProjectId", "deviceRoomId",
	"projectIds", "roomIds", "roleCodes", "superAdmin", "jti", "exp", "iat",
}

// natsEnvelope is the JSON value written to Kafka when a connector has
// envelope enabled. NATS metadata has no place in a plain NATS payload, and
// Kafka sinks such as the SLS Kafka endpoint only store the record value.
type natsEnvelope struct {
	Subject    string              `json:"subject"`
	ProductKey string              `json:"productKey,omitempty"`
	DeviceName string              `json:"deviceName,omitempty"`
	SessionID  string              `json:"sessionId,omitempty"`
	UserID     string              `json:"userId,omitempty"`
	Event      string              `json:"event,omitempty"`
	Time       string              `json:"time"`
	Reply      string              `json:"reply,omitempty"`
	Headers    map[string][]string `json:"headers,omitempty"`
	JWT        map[string]any      `json:"jwt,omitempty"`
	Data       string              `json:"data,omitempty"`
}

// buildNatsEnvelope serializes the message with its NATS metadata, falling
// back to the raw payload if serialization fails.
func buildNatsEnvelope(msg *nats.Msg, includeReply bool, now time.Time) []byte {
	attrs := parseTerminalSubject(msg.Subject)
	env := natsEnvelope{
		Subject:    msg.Subject,
		ProductKey: attrs.ProductKey,
		DeviceName: attrs.DeviceName,
		SessionID:  attrs.SessionID,
		UserID:     attrs.UserID,
		Event:      attrs.Event,
		Time:       now.UTC().Format(time.RFC3339Nano),
	}
	if includeReply {
		env.Reply = msg.Reply
	}

	if len(msg.Header) > 0 {
		env.Headers = make(map[string][]string, len(msg.Header))
		for k, v := range msg.Header {
			env.Headers[k] = append([]string(nil), v...)
		}
		env.JWT = extractJWTClaims(msg.Header, env.Headers)
	}

	env.Data = string(msg.Data)

	encoded, err := json.Marshal(env)
	if err != nil {
		return msg.Data
	}
	return encoded
}

// subjectAttrs are the identity tokens carried by terminal session subjects.
type subjectAttrs struct {
	ProductKey string
	DeviceName string
	SessionID  string
	UserID     string
	Event      string
}

// parseTerminalSubject extracts the tokens of terminal session subjects laid
// out as 1.iot.local-gw.{productKey}.{deviceName}.shell.{sessionId}.{userId}.{event}.
// Event is the last subject token and stays empty when the subject ends at the
// userId segment.
func parseTerminalSubject(subject string) subjectAttrs {
	tokens := strings.Split(subject, ".")
	if len(tokens) < 8 || tokens[1] != "iot" || tokens[2] != "local-gw" || tokens[5] != "shell" {
		return subjectAttrs{}
	}
	attrs := subjectAttrs{
		ProductKey: tokens[3],
		DeviceName: tokens[4],
		SessionID:  tokens[6],
		UserID:     tokens[7],
	}
	if len(tokens) > 8 {
		attrs.Event = tokens[len(tokens)-1]
	}
	return attrs
}

// extractJWTClaims decodes the payload of the first JWT found in headers and
// redacts that header value in the copied headers. The signature is not
// verified, NATS connection authentication has already validated the token.
func extractJWTClaims(hdr nats.Header, copied map[string][]string) map[string]any {
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		for i, v := range hdr[k] {
			claims, ok := decodeJWTPayload(v)
			if !ok {
				continue
			}
			copied[k][i] = redactedJWT
			return filterJWTClaims(claims)
		}
	}
	return nil
}

func filterJWTClaims(claims map[string]any) map[string]any {
	filtered := make(map[string]any, len(jwtEnvelopeClaims))
	for _, k := range jwtEnvelopeClaims {
		if v, ok := claims[k]; ok {
			filtered[k] = v
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	return filtered
}

func decodeJWTPayload(raw string) (map[string]any, bool) {
	token := strings.TrimSpace(raw)
	if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, false
	}
	return claims, true
}
