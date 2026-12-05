// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

// Package selfupdate atualiza o HeimdallDNS pelo painel. O painel (sem root)
// só registra um pedido; a unidade heimdalldns-update.service (root), disparada
// pelo systemd, busca a última versão publicada, confere a assinatura Sigstore
// e o SHA-256 e instala o pacote pelo gerenciador do sistema.
package selfupdate

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Repositório e identidade de quem assina as versões (o workflow de release
// do GitHub Actions, pelo OIDC). Fixos no código: a atualização automática
// nunca instala nada de outra origem.
const (
	Repo         = "ugoneiva/HeimdallDNS"
	identityBase = "https://github.com/" + Repo + "/.github/workflows/release.yml@refs/tags/v"
	oidcIssuer   = "https://token.actions.githubusercontent.com"
)

// sigstorePEM é a cadeia do Fulcio (sigstore-intermediate e raiz sigstore),
// conferida com o trusted_root.json do sigstore/root-signing.
//
//go:embed sigstore.pem
var sigstorePEM []byte

var (
	oidIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1} // texto puro
	oidIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8} // UTF8String em DER
)

func pool() (roots, inter *x509.CertPool, err error) {
	roots, inter = x509.NewCertPool(), x509.NewCertPool()
	rest := sigstorePEM
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, nil, err
		}
		if bytes.Equal(c.RawIssuer, c.RawSubject) {
			roots.AddCert(c)
		} else {
			inter.AddCert(c)
		}
	}
	return roots, inter, nil
}

// VerifyChecksums confere a assinatura keyless (cosign sign-blob) do
// checksums.txt da versão: o certificado tem que ter sido emitido pelo Fulcio
// para o workflow de release deste repositório, na tag da versão, e a
// assinatura tem que bater com o conteúdo.
//
// Limite conhecido: sem consultar o log de transparência (Rekor), não se
// prova que a assinatura foi feita dentro dos 10 minutos de validade do
// certificado; a cadeia é conferida na data de emissão dele.
func VerifyChecksums(checksums, certB64, sigB64 []byte, version string) error {
	certPEM, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(certB64)))
	if err != nil {
		return fmt.Errorf("certificado: %w", err)
	}
	b, _ := pem.Decode(certPEM)
	if b == nil {
		return errors.New("certificado: PEM inválido")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return fmt.Errorf("certificado: %w", err)
	}
	roots, inter, err := pool()
	if err != nil {
		return err
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: cert.NotBefore,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}); err != nil {
		return fmt.Errorf("certificado não foi emitido pelo Sigstore: %w", err)
	}
	want := identityBase + strings.TrimPrefix(version, "v")
	ok := false
	for _, u := range cert.URIs {
		if u.String() == want {
			ok = true
		}
	}
	if !ok {
		return fmt.Errorf("certificado de outra identidade (esperado %s)", want)
	}
	if iss := issuer(cert); iss != oidcIssuer {
		return fmt.Errorf("emissor OIDC inesperado: %q", iss)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("chave do certificado não é ECDSA")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigB64)))
	if err != nil {
		return fmt.Errorf("assinatura: %w", err)
	}
	sum := sha256.Sum256(checksums)
	if !ecdsa.VerifyASN1(pub, sum[:], sig) {
		return errors.New("assinatura do checksums.txt não confere")
	}
	return nil
}

func issuer(c *x509.Certificate) string {
	for _, e := range c.Extensions {
		switch {
		case e.Id.Equal(oidIssuerV2):
			var s string
			if _, err := asn1.UnmarshalWithParams(e.Value, &s, "utf8"); err == nil {
				return s
			}
		case e.Id.Equal(oidIssuerV1):
			return string(e.Value)
		}
	}
	return ""
}

// ChecksumOf devolve o SHA-256 esperado de um arquivo no checksums.txt.
func ChecksumOf(checksums []byte, file string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(checksums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == file {
			if _, err := hex.DecodeString(f[0]); err != nil || len(f[0]) != 64 {
				return "", fmt.Errorf("checksum inválido para %s", file)
			}
			return strings.ToLower(f[0]), nil
		}
	}
	return "", fmt.Errorf("%s não está no checksums.txt", file)
}
