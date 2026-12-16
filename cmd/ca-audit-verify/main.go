// Command ca-audit-verify verifies an exported S7 audit JSONL stream offline.
//
// Two formats are accepted. The T61 per-batch export file starts with a header
// line (format_version=1) that carries the batch metadata once and the file's
// chain anchor, followed by one projected event line per record; the header
// anchor is what the verifier starts from. A legacy single-record T57/T58
// envelope stream (one event per line, no header) is still accepted when it is
// chain-only; a legacy envelope that embeds a "batch" object is rejected as
// unverifiable because that format cannot prove the stream contains exactly the
// signed batch members. In both accepted cases the command checks chain
// contiguity, predecessor links, every record hash and (with -device-public-key
// or -device-key-dir) every batch hash and detached signature. For a T61 batch
// file it also proves every signed event appears exactly once with the same
// normalized content, so a valid signature cannot be attached to an unrelated
// event. It prints the first break and exits non-zero.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
	"github.com/cloudtools/ssh-cert-authority/internal/worm"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("ca-audit-verify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputPath := flags.String("input", "-", "JSONL envelope file, or - for stdin")
	publicKeyPath := flags.String("device-public-key", "", "PEM public key used to re-verify batch signatures")
	keyDir := flags.String("device-key-dir", "", "directory of per-device PEM public keys (multiple keys per device support rotation)")
	startSeq := flags.Int64("start-seq", 1, "first chain_seq present in the stream (audit_chain.start_seq)")
	startHash := flags.String("start-hash", audit.GenesisHash, "predecessor hash of -start-seq (audit_chain.start_hash)")
	expectHeadSeq := flags.Int64("expect-head-seq", -1, "expected audit_chain.last_seq (requires -expect-head-hash)")
	expectHeadHash := flags.String("expect-head-hash", "", "expected audit_chain.last_hash (requires -expect-head-seq)")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	startSeqSet, startHashSet := false, false
	flags.Visit(func(flag *flag.Flag) {
		switch flag.Name {
		case "start-seq":
			startSeqSet = true
		case "start-hash":
			startHashSet = true
		}
	})
	if startSeqSet != startHashSet {
		fmt.Fprintln(stderr, "ca-audit-verify: -start-seq and -start-hash must both be set")
		return 2
	}
	anchor := audit.ChainAnchor{StartSeq: *startSeq, StartHash: *startHash}
	if anchor.Normalize() != anchor {
		fmt.Fprintln(stderr, "ca-audit-verify: -start-seq and -start-hash must both be set")
		return 2
	}
	explicitAnchor := startSeqSet && startHashSet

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
	var keyring *worm.DeviceKeyring
	if *keyDir != "" {
		loaded, err := worm.LoadDeviceKeyDirectory(*keyDir)
		if err != nil {
			fmt.Fprintf(stderr, "ca-audit-verify: load device key directory: %v\n", err)
			return 2
		}
		keyring = loaded
	}
	lookup := keyLookup(keyring, publicKeyPEM)

	firstLine, stream, err := worm.FirstLine(reader)
	if err != nil {
		fmt.Fprintf(stderr, "ca-audit-verify: %v\n", err)
		return 2
	}
	if worm.IsExportFileStream(firstLine) {
		return verifyExportFile(stream, lookup, anchor, explicitAnchor, *expectHeadSeq, *expectHeadHash, stdout, stderr)
	}

	envelopes, err := audit.DecodeEnvelopeJSONL(stream)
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

// verifyExportFile verifies a T61 per-batch export file. When the operator
// supplies an explicit -start-seq/-start-hash anchor it must match the file
// header; without those flags the self-describing header anchor is used.
func verifyExportFile(reader io.Reader, lookup audit.DeviceKeyLookup, anchor audit.ChainAnchor, explicitAnchor bool, expectSeq int64, expectHash string, stdout, stderr io.Writer) int {
	file, err := worm.VerifyStreamWithKeys(reader, lookup)
	if err != nil {
		fmt.Fprintf(stderr, "ca-audit-verify: %v\n", err)
		return 1
	}
	if explicitAnchor {
		if file.Header.StartSeq != anchor.StartSeq {
			fmt.Fprintf(stderr, "ca-audit-verify: %v\n", &audit.Issue{
				Index:    0,
				ChainSeq: file.Header.StartSeq,
				EventID:  "export-anchor",
				Kind:     audit.BreakSequence,
				Reason:   fmt.Sprintf("export file starts at chain_seq %d, want the explicit anchor %d", file.Header.StartSeq, anchor.StartSeq),
			})
			return 1
		}
		if file.Header.PrevRecordHash != anchor.StartHash {
			fmt.Fprintf(stderr, "ca-audit-verify: %v\n", &audit.Issue{
				Index:    0,
				ChainSeq: file.Header.StartSeq,
				EventID:  "export-anchor",
				Kind:     audit.BreakPrevHash,
				Reason:   fmt.Sprintf("export file prev_record_hash %s, want the explicit anchor %s", file.Header.PrevRecordHash, anchor.StartHash),
			})
			return 1
		}
	}
	head := file.Head()
	if expectSeq >= 0 || strings.TrimSpace(expectHash) != "" {
		if expectSeq < 0 || strings.TrimSpace(expectHash) == "" {
			fmt.Fprintln(stderr, "ca-audit-verify: -expect-head-seq and -expect-head-hash must be supplied together")
			return 2
		}
		if head.LastSeq != expectSeq || head.LastHash != expectHash {
			fmt.Fprintf(stderr, "ca-audit-verify: %v\n", &audit.Issue{
				Index:    len(file.Records),
				ChainSeq: expectSeq,
				EventID:  "chain-head",
				Kind:     audit.BreakHead,
				Reason: fmt.Sprintf("chain head is seq=%d hash=%s, want seq=%d hash=%s",
					head.LastSeq, head.LastHash, expectSeq, expectHash),
			})
			return 1
		}
	}
	fmt.Fprintf(stdout, "verified %d audit records in format_version=%d file; head_seq=%d head_hash=%s\n",
		len(file.Records), file.Header.FormatVersion, head.LastSeq, head.LastHash)
	return 0
}

// keyLookup resolves a device UUID through the key directory, falling back to
// the legacy single -device-public-key when it cannot find that device.
func keyLookup(keyring *worm.DeviceKeyring, publicKeyPEM string) audit.DeviceKeyLookup {
	if keyring == nil {
		return audit.SingleDeviceKey(publicKeyPEM)
	}
	return func(deviceUUID string) ([]string, error) {
		keys, err := keyring.Lookup(deviceUUID)
		if err == nil {
			return keys, nil
		}
		if strings.TrimSpace(publicKeyPEM) != "" {
			return []string{publicKeyPEM}, nil
		}
		return nil, err
	}
}
