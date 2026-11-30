// Test-only extraction of Git's SSH signature; no production verifier changes.
package github

import (
	"bytes"
	"fmt"
	"testing"
)

func preflightSignatureParts(raw []byte) ([]byte, []byte, error) {
	header, body, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return nil, nil, fmt.Errorf("missing commit header boundary")
	}
	var payload, signature bytes.Buffer
	seen, folding := false, false
	for _, line := range bytes.Split(header, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("gpgsig-sha256 ")) {
			return nil, nil, fmt.Errorf("unsupported signature header")
		}
		if bytes.HasPrefix(line, []byte("gpgsig ")) {
			if seen {
				return nil, nil, fmt.Errorf("duplicate signature")
			}
			seen, folding = true, true
			signature.Write(line[len("gpgsig "):])
			signature.WriteByte('\n')
		} else if folding && bytes.HasPrefix(line, []byte(" ")) {
			signature.Write(line[1:])
			signature.WriteByte('\n')
		} else {
			folding = false
			payload.Write(line)
			payload.WriteByte('\n')
		}
	}
	if !seen || !bytes.HasPrefix(signature.Bytes(), []byte("-----BEGIN SSH SIGNATURE-----\n")) ||
		!bytes.HasSuffix(signature.Bytes(), []byte("-----END SSH SIGNATURE-----\n")) {
		return nil, nil, fmt.Errorf("missing SSH signature armor")
	}
	payload.WriteByte('\n')
	payload.Write(body)
	return payload.Bytes(), signature.Bytes(), nil
}

func TestPreflightSignatureParts(t *testing.T) {
	raw := []byte("tree abc\nauthor fixture\ngpgsig -----BEGIN SSH SIGNATURE-----\n Zml4dHVyZQ==\n -----END SSH SIGNATURE-----\ncommitter fixture\n\nmessage\n\n")
	payload, sig, err := preflightSignatureParts(raw)
	if err != nil || string(payload) != "tree abc\nauthor fixture\ncommitter fixture\n\nmessage\n\n" ||
		string(sig) != "-----BEGIN SSH SIGNATURE-----\nZml4dHVyZQ==\n-----END SSH SIGNATURE-----\n" {
		t.Fatal("signature/payload reconstruction", err)
	}
	for _, malformed := range [][]byte{
		[]byte("tree abc"), []byte("tree abc\n\nmessage"),
		bytes.Replace(raw, []byte("committer fixture"), []byte("gpgsig duplicate"), 1),
		bytes.Replace(raw, []byte("gpgsig "), []byte("gpgsig-sha256 "), 1),
		bytes.Replace(raw, []byte("-----END SSH SIGNATURE-----"), []byte("invalid armor"), 1),
	} {
		if _, _, err := preflightSignatureParts(malformed); err == nil {
			t.Fatal("malformed signature accepted")
		}
	}
}
