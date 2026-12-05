// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package selfupdate

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// testdata: checksums.txt, .pem e .sig reais da v0.2.0.
func fixture(t *testing.T) (sums, cert, sig []byte) {
	t.Helper()
	read := func(n string) []byte {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return read("checksums.txt"), read("checksums.txt.pem"), read("checksums.txt.sig")
}

func TestVerifyRealRelease(t *testing.T) {
	sums, cert, sig := fixture(t)
	if err := VerifyChecksums(sums, cert, sig, "0.2.0"); err != nil {
		t.Fatalf("v0.2.0 real deveria passar: %v", err)
	}
	if err := VerifyChecksums(sums, cert, sig, "v0.2.0"); err != nil {
		t.Errorf("com v: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	sums, cert, sig := fixture(t)
	if err := VerifyChecksums(sums, cert, sig, "0.3.0"); err == nil || !strings.Contains(err.Error(), "identidade") {
		t.Errorf("tag diferente deveria falhar pela identidade: %v", err)
	}
	tampered := bytes.Replace(sums, []byte("heimdalldns_0.2.0_amd64.deb"), []byte("heimdalldns_0.2.0_amd64.dex"), 1)
	if err := VerifyChecksums(tampered, cert, sig, "0.2.0"); err == nil {
		t.Error("checksums.txt alterado passou")
	}
	if err := VerifyChecksums(sums, []byte("lixo"), sig, "0.2.0"); err == nil {
		t.Error("certificado inválido passou")
	}
	badSig := []byte("MEUCIQ" + strings.Repeat("A", 90))
	if err := VerifyChecksums(sums, cert, badSig, "0.2.0"); err == nil {
		t.Error("assinatura inválida passou")
	}
}

func TestChecksumOf(t *testing.T) {
	sums, _, _ := fixture(t)
	h, err := ChecksumOf(sums, "heimdalldns_0.2.0_amd64.deb")
	if err != nil || len(h) != 64 {
		t.Fatalf("checksum = %q %v", h, err)
	}
	if _, err := ChecksumOf(sums, "nao-existe.deb"); err == nil {
		t.Error("arquivo ausente deveria falhar")
	}
}
