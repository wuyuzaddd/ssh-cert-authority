// Command ca-audit-verify verifies an exported S7 audit JSONL stream offline.
//
// Each line is one audit.Envelope: the projected contract event plus the stored
// chain_seq/prev_record_hash/record_hash and, when the row came from a T58
// batch upload, the canonical batch bytes and device signature. The command
// checks chain contiguity from -start-seq/-start-hash (the persisted purge
// anchor), predecessor links, every record hash, and (with -device-public-key)
// every batch hash and signature. It prints the first break and exits non-zero.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ca-audit-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputPath := flags.String("input", "-", "JSONL envelope file, or - for stdin")
	publicKeyPath := flags.String("device-public-key", "", "PEM public key used to re-verify batch signatures")
	startSeq := flags.Int64("start-seq", 1, "first chain_seq present in the stream (audit_chain.start_seq)")
	startHash := flags.String("start-hash", audit.GenesisHash, "predecessor hash of -start-seq (audit_chain.start_hash)")
	expectHeadSeq := flags.Int64("expect-head-seq", -1, "expected audit_chain.last_seq (requires -expect-head-hash)")
	expectHeadHash := flags.String("expect-head-hash", "", "expected audit_chain.last_hash (requires -expect-head-seq)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	anchor := audit.ChainAnchor{StartSeq: *startSeq, StartHash: *startHash}
	if anchor.Normalize() != anchor {
		fmt.Fprintln(stderr, "ca-audit-verify: -start-seq and -start-hash must both be set")
		return 2
	}

	var reader io.Reader = os.Stdin
	if *inputPath != "-" {
		file, err := os.Open(*inputPath)
		if err != nil {
			fmt.Fprintf(stderr, "ca-audit-verify: open %s: %v\n", *inputPath, err)
			return 2
		}
		defer file.Close()
		reader = file
	}

	var publicKeyPEM string
	if *publicKeyPath != "" {
		keyBytes, err := os.ReadFile(*publicKeyPath)
		if err != nil {
			fmt.Fprintf(stderr, "ca-audit-verify: read device public key: %v\n", err)
			return 2
		}
		publicKeyPEM = string(keyBytes)
	}

	envelopes, err := audit.DecodeEnvelopeJSONL(reader)
	if err != nil {
		fmt.Fprintf(stderr, "ca-audit-verify: %v\n", err)
		return 2
	}
	if issue := audit.VerifyEnvelopes(envelopes, anchor, publicKeyPEM); issue != nil {
		fmt.Fprintf(stderr, "ca-audit-verify: %v\n", issue)
		return 1
	}

	head := anchor.Head()
	if len(envelopes) > 0 {
		last := envelopes[len(envelopes)-1]
		head = audit.ChainHead{LastSeq: last.ChainSeq, LastHash: last.RecordHash}
	}
	if *expectHeadSeq >= 0 || strings.TrimSpace(*expectHeadHash) != "" {
		if *expectHeadSeq < 0 || strings.TrimSpace(*expectHeadHash) == "" {
			fmt.Fprintln(stderr, "ca-audit-verify: -expect-head-seq and -expect-head-hash must be supplied together")
			return 2
		}
		expected := audit.ChainHead{LastSeq: *expectHeadSeq, LastHash: *expectHeadHash}
		if head != expected {
			fmt.Fprintf(stderr, "ca-audit-verify: %v\n", &audit.Issue{
				Index:    len(envelopes),
				ChainSeq: expected.LastSeq,
				EventID:  "chain-head",
				Kind:     audit.BreakHead,
				Reason: fmt.Sprintf("chain head is seq=%d hash=%s, want seq=%d hash=%s",
					head.LastSeq, head.LastHash, expected.LastSeq, expected.LastHash),
			})
			return 1
		}
	}

	fmt.Fprintf(stdout, "verified %d audit records; head_seq=%d head_hash=%s\n",
		len(envelopes), head.LastSeq, head.LastHash)
	return 0
}
