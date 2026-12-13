package audit_test

import (
	"strings"
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// T67: one batch is one UUID value. The same batch id must not be exportable
// twice just because one header kept the signed uppercase text and another came
// from a Postgres uuid column read back lowercase.
func TestVerifyExportChainDeduplicatesBatchIDByUUIDValue(t *testing.T) {
	const (
		upperBatch = "B7000000-0000-4000-8000-000000000001"
		lowerBatch = "b7000000-0000-4000-8000-000000000001"
		otherBatch = "b7000000-0000-4000-8000-000000000002"
	)
	head1 := strings.Repeat("1", 64)
	head2 := strings.Repeat("2", 64)

	files := func(second string) []*audit.ExportFile {
		return []*audit.ExportFile{
			{Header: audit.ExportHeader{
				BatchID:        upperBatch,
				StartSeq:       1,
				EndSeq:         1,
				PrevRecordHash: audit.GenesisHash,
				HeadHash:       head1,
				EventCount:     1,
			}},
			{Header: audit.ExportHeader{
				BatchID:        second,
				StartSeq:       2,
				EndSeq:         2,
				PrevRecordHash: head1,
				HeadHash:       head2,
				EventCount:     1,
			}},
		}
	}

	issue := audit.VerifyExportChain(files(lowerBatch), audit.GenesisAnchor())
	if issue == nil {
		t.Fatalf("VerifyExportChain accepted batch %s twice with different UUID casing", upperBatch)
	}
	if issue.Kind != audit.BreakBatchCanonical {
		t.Fatalf("duplicate batch issue kind = %q, want %q", issue.Kind, audit.BreakBatchCanonical)
	}

	if issue := audit.VerifyExportChain(files(otherBatch), audit.GenesisAnchor()); issue != nil {
		t.Fatalf("VerifyExportChain rejected two genuinely different batches: %v", issue)
	}
}
