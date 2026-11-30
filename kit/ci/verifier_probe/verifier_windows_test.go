//go:build windows

// Diagnostic test only: compiled beside the pinned verifier, never into its binary.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/keeldock-platform/ci-kit/internal/config"
	"github.com/keeldock-platform/ci-kit/internal/process"
	"github.com/keeldock-platform/ci-kit/internal/protocol"
	"golang.org/x/sys/windows"
)

var preflightKitSHA = flag.String("platform-preflight-kit-sha", "", "exact independently pinned kit commit")

var preflightState = flag.String("platform-preflight-state", "", "owned synthetic preflight directory")

func TestPlatformVerifierPreflight(t *testing.T) {
	state := *preflightState
	if !filepath.IsAbs(state) {
		t.Fatal("absolute preflight state required")
	}
	kit, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	kit = filepath.Clean(filepath.Join(kit, "../.."))
	pin := *preflightKitSHA
	if !protocol.SHA(pin) {
		t.Fatal("exact kit commit required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	sink := filepath.Join(state, "capture/preflight-retained")
	if process.MakePrivateDir(sink) != nil {
		t.Fatal("retained capture directory")
	}
	ctx = process.WithCaptureSink(ctx, sink)
	type step struct {
		Pass    bool `json:"pass"`
		Details any  `json:"details"`
	}
	steps := map[string]step{}
	note := func(name string, pass bool, details any) {
		steps[name] = step{pass, details}
		data, e := json.MarshalIndent(map[string]any{"kit_sha": pin, "steps": steps}, "", "  ")
		if e != nil || os.WriteFile(filepath.Join(state, "capture/preflight-details.json"), data, 0600) != nil {
			t.Fatal("diagnostic write")
		}
	}
	raw := func(program string, arguments ...string) ([]byte, error) {
		child, stop := context.WithTimeout(ctx, 60*time.Second)
		defer stop()
		command := exec.CommandContext(child, program, arguments...)
		command.Dir = state
		output, e := command.CombinedOutput()
		if e != nil {
			return output, fmt.Errorf("%w: %s", e, output)
		}
		return output, nil
	}
	fixture := filepath.Join(state, "private-fixture")
	keyRoot := filepath.Join(state, "private-key")
	if process.MakePrivateDir(fixture) != nil || process.MakePrivateDir(keyRoot) != nil {
		t.Fatal("fixture directories")
	}
	kitEval, kitErr := filepath.EvalSymlinks(kit)
	sourceEval, sourceErr := filepath.EvalSymlinks(fixture)
	note("kit-eval", kitErr == nil, map[string]any{"path": kit, "evaluated": kitEval, "error": fmt.Sprint(kitErr)})
	note("source-eval", sourceErr == nil, map[string]any{"path": fixture, "evaluated": sourceEval, "error": fmt.Sprint(sourceErr)})
	note("roots-outside", kitErr == nil && sourceErr == nil && outsideRoot(sourceEval, kitEval), map[string]any{"source": sourceEval, "kit": kitEval})
	for _, name := range []string{"git", "ssh-keygen"} {
		found, lookupErr := exec.LookPath(name)
		fixed := signatureTool(name)
		evaluated, evalErr := filepath.EvalSymlinks(fixed)
		prefix := "git"
		if name == "ssh-keygen" {
			prefix = "ssh"
		}
		note(prefix+"-lookup", lookupErr == nil, map[string]any{"path": found, "error": fmt.Sprint(lookupErr)})
		_, statErr := os.Stat(fixed)
		note(prefix+"-fixed", statErr == nil, map[string]any{"path": fixed, "error": fmt.Sprint(statErr)})
		note(prefix+"-eval", evalErr == nil, map[string]any{"path": evaluated, "error": fmt.Sprint(evalErr)})
		note(prefix+"-outside", evalErr == nil && outsideRoot(sourceEval, evaluated) && outsideRoot(kitEval, evaluated), map[string]any{"path": evaluated})
		note(prefix+"-links", evalErr == nil && config.NoLinks(evaluated), map[string]any{"path": evaluated})
		trusted, phase := trustedPathAssessment(evaluated)
		note(prefix+"-acl", trusted, map[string]any{"phase": phase, "components": preflightACL(evaluated)})
		resolved, resolveErr := TrustedExecutable(name, kit)
		note(prefix+"-trusted", resolveErr == nil, map[string]any{"path": resolved, "error": fmt.Sprint(resolveErr)})
	}
	head, headErr := Git(ctx, kit, 1024, "rev-parse", "HEAD")
	note("kit-head", headErr == nil && strings.TrimSpace(string(head)) == pin, map[string]any{"output": string(head), "error": fmt.Sprint(headErr)})
	ledger, ledgerErr := Git(ctx, kit, 64<<10, "show", pin+":docs/revoked-signer-fingerprints")
	ledgerPath, pathErr := config.SafePath(kit, "docs/revoked-signer-fingerprints")
	live, readErr := os.ReadFile(ledgerPath)
	note("kit-ledger", ledgerErr == nil && pathErr == nil && readErr == nil && bytes.Equal(live, ledger), map[string]any{"blob_bytes": len(ledger), "disk_bytes": len(live), "git_error": fmt.Sprint(ledgerErr), "path_error": fmt.Sprint(pathErr), "read_error": fmt.Sprint(readErr)})
	git, gitErr := exec.LookPath("git")
	keygen, keyErr := exec.LookPath("ssh-keygen")
	if keyErr != nil {
		keygen = signatureTool("ssh-keygen")
	}
	key := filepath.Join(keyRoot, "identity")
	_, generateErr := raw(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "preflight", "-f", key)
	note("fixture-key", generateErr == nil, map[string]any{"tool": keygen, "error": fmt.Sprint(generateErr)})
	pub, pubErr := os.ReadFile(key + ".pub")
	if gitErr != nil || generateErr != nil || pubErr != nil {
		return
	}
	gitRun := func(arguments ...string) ([]byte, error) {
		return raw(git, append([]string{"-C", fixture, "-c", "core.hooksPath=" + os.DevNull, "-c", "core.autocrlf=false"}, arguments...)...)
	}
	_, initErr := gitRun("init", "--quiet")
	for _, pair := range [][2]string{{"user.name", "Preflight Person"}, {"user.email", "preflight@example.invalid"}, {"gpg.format", "ssh"}, {"gpg.ssh.program", keygen}, {"user.signingkey", key}} {
		if _, e := gitRun("config", pair[0], pair[1]); e != nil {
			initErr = e
		}
	}
	if os.Mkdir(filepath.Join(fixture, "docs"), 0700) != nil {
		t.Fatal("fixture docs")
	}
	if os.WriteFile(filepath.Join(fixture, "docs/commit-signers"), []byte("preflight-person "+strings.TrimSpace(string(pub))+"\n"), 0600) != nil {
		t.Fatal("fixture signers")
	}
	_, addErr := gitRun("add", ".")
	_, commitErr := gitRun("commit", "--quiet", "-S", "-m", "synthetic base")
	base, baseErr := gitRun("rev-parse", "HEAD")
	if os.WriteFile(filepath.Join(fixture, "fixture.txt"), []byte("source-free fixture\n"), 0600) != nil {
		t.Fatal("fixture data")
	}
	_, addNextErr := gitRun("add", ".")
	_, nextErr := gitRun("commit", "--quiet", "-S", "-m", "synthetic candidate")
	candidate, candidateErr := gitRun("rev-parse", "HEAD")
	fixtureOK := initErr == nil && addErr == nil && commitErr == nil && baseErr == nil && addNextErr == nil && nextErr == nil && candidateErr == nil
	note("fixture-signed", fixtureOK, map[string]any{"git": git, "init_error": fmt.Sprint(initErr), "base_error": fmt.Sprint(commitErr), "candidate_error": fmt.Sprint(nextErr)})
	if !fixtureOK {
		return
	}
	verify := func() error {
		return VerifySignaturesWithAuthority(ctx, fixture, strings.TrimSpace(string(candidate)), strings.TrimSpace(string(base)), SignerAuthority{kit, pin})
	}
	originalTemp := os.TempDir()
	defaultErr := verify()
	note("verify-default", defaultErr == nil, map[string]any{"temp": originalTemp, "error": fmt.Sprint(defaultErr)})
	longTemp := filepath.Join(state, "long-temp")
	if process.MakePrivateDir(longTemp) != nil {
		t.Fatal("long temp")
	}
	t.Setenv("TMP", longTemp)
	t.Setenv("TEMP", longTemp)
	longHead, longHeadErr := Git(ctx, kit, 1024, "rev-parse", "HEAD")
	note("kit-head-long-temp", longHeadErr == nil && strings.TrimSpace(string(longHead)) == pin, map[string]any{"temp": os.TempDir(), "error": fmt.Sprint(longHeadErr)})
	longErr := verify()
	note("verify-long-temp", longErr == nil, map[string]any{"temp": os.TempDir(), "error": fmt.Sprint(longErr)})
	preflightSSHDiagnostics(t, ctx, state, fixture, keyRoot, strings.TrimSpace(string(candidate)), pub)
}

func preflightACL(path string) []map[string]any {
	result := []map[string]any{}
	for p := path; ; p = filepath.Dir(p) {
		row := map[string]any{"path": p}
		sd, e := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if e != nil {
			row["error"] = e.Error()
			result = append(result, row)
			break
		}
		owner, _, e := sd.Owner()
		if e == nil && owner != nil {
			row["owner"] = owner.String()
		}
		acl, _, e := sd.DACL()
		aces := []map[string]any{}
		if e == nil && acl != nil {
			for i := uint32(0); i < uint32(acl.AceCount); i++ {
				var ace *windows.ACCESS_ALLOWED_ACE
				if windows.GetAce(acl, i, &ace) == nil && ace != nil {
					row := map[string]any{"type": ace.Header.AceType, "flags": ace.Header.AceFlags, "mask": uint32(ace.Mask)}
					if ace.Header.AceType == 0 || ace.Header.AceType == 1 {
						row["sid"] = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
					}
					aces = append(aces, row)
				}
			}
		}
		row["aces"] = aces
		result = append(result, row)
		if filepath.Dir(p) == p {
			break
		}
	}
	return result
}
