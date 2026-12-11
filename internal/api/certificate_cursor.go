package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

type cursorPayload struct {
	CreatedAt string `json:"created_at"`
	RequestID string `json:"request_id"`
}

func encodeCursor(c domain.RequestCursor) string {
	raw, _ := json.Marshal(cursorPayload{CreatedAt: c.CreatedAt.UTC().Format(time.RFC3339Nano), RequestID: c.RequestID})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeCursor(raw string) (*domain.RequestCursor, error) {
	if raw == "" {
		return nil, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	var payload cursorPayload
	if err := json.Unmarshal(decoded, &payload); err != nil {
		return nil, err
	}
	createdAt, err := time.Parse(time.RFC3339Nano, payload.CreatedAt)
	if err != nil || !domain.IsUUID(payload.RequestID) {
		return nil, errors.New("invalid cursor")
	}
	return &domain.RequestCursor{CreatedAt: createdAt, RequestID: payload.RequestID}, nil
}
