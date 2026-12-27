package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/cloudtools/ssh-cert-authority/internal/domain"
)

func TestStorageErrorClassification(t *testing.T) {
	outage := wrapStorageError(errors.New("dial tcp db:5432 password=supersecret"))
	if !errors.Is(outage, domain.ErrStorageUnavailable) {
		t.Fatalf("outage error = %v, want ErrStorageUnavailable", outage)
	}
	if !strings.Contains(outage.Error(), "storage unavailable") || strings.Contains(outage.Error(), "supersecret") {
		t.Fatalf("outage message = %q, want stable sanitized text", outage.Error())
	}

	noRows := wrapStorageError(fmt.Errorf("get row: %w", pgx.ErrNoRows))
	if !errors.Is(noRows, pgx.ErrNoRows) || errors.Is(noRows, domain.ErrStorageUnavailable) {
		t.Fatalf("ErrNoRows classification = %v (noRows=%v, storage=%v)", noRows,
			errors.Is(noRows, pgx.ErrNoRows), errors.Is(noRows, domain.ErrStorageUnavailable))
	}

	unique := wrapStorageError(fmt.Errorf("insert: %w", &pgconn.PgError{Code: "23505", ConstraintName: "devices_pkey"}))
	var pgErr *pgconn.PgError
	if !errors.As(unique, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "devices_pkey" {
		t.Fatalf("unique violation lost pgconn.PgError identity: %v", unique)
	}

	for name, ctxErr := range map[string]error{
		"canceled": context.Canceled,
		"deadline": context.DeadlineExceeded,
	} {
		t.Run(name, func(t *testing.T) {
			wrapped := wrapStorageError(fmt.Errorf("query: %w", ctxErr))
			if !errors.Is(wrapped, ctxErr) {
				t.Fatalf("wrapped error = %v, want context error preserved", wrapped)
			}
			if errors.Is(wrapped, domain.ErrStorageUnavailable) {
				t.Fatalf("context outcome %v must not be classified as ErrStorageUnavailable", ctxErr)
			}
		})
	}
}
