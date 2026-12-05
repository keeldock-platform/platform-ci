// This source-free bridge is built inside the pinned maintained ci-kit module.
// It holds Acquire's checkout until the parent closes stdin, then calls Close.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/keeldock-platform/ci-kit/internal/acquire"
	"github.com/keeldock-platform/ci-kit/internal/config"
	provider "github.com/keeldock-platform/ci-kit/internal/github"
	"github.com/keeldock-platform/ci-kit/internal/process"
)

const kitSHA = "7c1b0351ca49e6ec7a371ba65b75095edcfb5f72"

// Unit-only composition installs this hook; the legacy bridge has no extra authority.
var unitSourcePolicy func(context.Context, string, string, string) error
var unitKitSHA string

func route(get func(string) string) (string, string) {
	const owner = "keeldock-platform/platform-ci/.github/workflows/"
	reference, workflow := get("GITHUB_REF"), get("GITHUB_WORKFLOW_REF")
	if reference == "refs/heads/main" && workflow == owner+"core-three-platform.yml@"+reference {
		return "core", kitSHA
	}
	if unitSourcePolicy != nil && len(unitKitSHA) == 40 {
		if reference == "refs/heads/main" && workflow == owner+"source-ci.yml@"+reference {
			return "core", unitKitSHA
		}
		if reference == "refs/heads/experiment/ci-unit-l9-1203" &&
			workflow == owner+"source-ci.yml@"+reference {
			return "canary", unitKitSHA
		}
	}
	return "", ""
}

// These fixed codes are printed only into the parent's already redirected stderr.
// Dynamic errors and input values must never be interpolated into that message.
type refusal struct {
	code  string
	cause error
}

func (r *refusal) Error() string { return r.code }
func (r *refusal) Unwrap() error { return r.cause }
func failed(code string, cause error) error {
	if cause == nil {
		cause = acquire.ErrRefused
	}
	return &refusal{code, cause}
}
func diagnostic(err error) string {
	var r *refusal
	if errors.As(err, &r) {
		return "FAIL " + r.code
	}
	return "FAIL INTERNAL"
}

func admission(get func(string) string) (acquire.SourceMap, string, string, error) {
	var empty acquire.SourceMap
	concern, _ := route(get)
	wantRef := "refs/heads/main"
	wantWorkflow := "keeldock-platform/platform-ci/.github/workflows/core-three-platform.yml@" + wantRef
	if concern != "" && get("GITHUB_WORKFLOW_REF") != wantWorkflow {
		wantRef, wantWorkflow = get("GITHUB_REF"), get("GITHUB_WORKFLOW_REF")
	}
	wantEvent := "workflow_dispatch"
	unitMain := "keeldock-platform/platform-ci/.github/workflows/source-ci.yml@refs/heads/main"
	if unitSourcePolicy != nil && concern == "core" &&
		get("GITHUB_REF") == "refs/heads/main" &&
		get("GITHUB_WORKFLOW_REF") == unitMain &&
		get("GITHUB_EVENT_NAME") == "schedule" {
		wantEvent = "schedule"
	}
	for _, guard := range []struct{ key, want, code string }{
		{"GITHUB_REPOSITORY", "keeldock-platform/platform-ci", "REPOSITORY"},
		{"GITHUB_EVENT_NAME", wantEvent, "EVENT"},
		{"GITHUB_REF", wantRef, "REF"},
		{"GITHUB_WORKFLOW_REF", wantWorkflow, "WORKFLOW_REF"},
		{"GITHUB_SHA", get("REVIEWED_CONTROL_SHA"), "CONTROL_SHA"},
		{"SOURCE_SHA", get("REVIEWED_SOURCE_SHA"), "SOURCE_SHA"},
		{"BASE_SHA", get("REVIEWED_BASE_SHA"), "BASE_SHA"},
	} {
		if get(guard.key) != guard.want {
			return empty, "", "", failed(guard.code, nil)
		}
	}
	raw := []byte(get("SOURCE_MAP"))
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != get("REVIEWED_SOURCE_MAP_SHA256") {
		return empty, "", "", failed("MAP_DIGEST", nil)
	}
	sourceMap, err := acquire.ParseMap(raw, concern)
	if err != nil {
		return empty, "", "", failed("MAP_PARSE", err)
	}
	if len(sourceMap.Sources) != 1 {
		return empty, "", "", failed("MAP_SOURCE_COUNT", nil)
	}
	state, kit := get("ACQUISITION_STATE"), get("TRUSTED_KIT_ROOT")
	if !filepath.IsAbs(state) {
		return empty, "", "", failed("STATE_PATH", nil)
	}
	if !filepath.IsAbs(kit) {
		return empty, "", "", failed("KIT_PATH", nil)
	}
	return sourceMap, state, kit, nil
}

func readComposition(ctx context.Context, root, source, base string) ([]acquire.LockedSource, error) {
	cfg, err := config.Load(root, "")
	concern, _ := route(os.Getenv)
	if err != nil || cfg.Concern != concern || cfg.KitAPI != 1 || cfg.CompositionLock != "" {
		return nil, acquire.ErrRefused
	}
	if strings.Contains(os.Getenv("GITHUB_WORKFLOW_REF"), "/source-ci.yml@") {
		if unitSourcePolicy == nil || unitSourcePolicy(ctx, root, source, base) != nil {
			return nil, acquire.ErrRefused
		}
	}
	return nil, nil
}

func acquisitionError(err, callbackError error) error {
	if err == nil {
		return nil
	}
	// Acquire intentionally reduces callback failures to ErrRefused. Preserve the
	// callback's reason and original cause without changing its admission decision.
	if callbackError != nil {
		return errors.Join(callbackError, err)
	}
	return failed("ACQUIRE", err)
}

func verifySourceSignatures(ctx context.Context, root, sha, base, kit string) error {
	_, revision := route(os.Getenv)
	return provider.VerifySignaturesWithAuthority(ctx, root, sha, base,
		provider.SignerAuthority{KitRoot: kit, KitSHA: revision})
}

func run() error {
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "get":
			if err := acquire.ServeCredential(os.Stdin, os.Stdout, os.Getenv); err != nil {
				return failed("HELPER_CREDENTIALS", err)
			}
			return nil
		case "store", "erase":
			return nil
		default:
			return failed("HELPER_OPERATION", nil)
		}
	}
	if len(os.Args) != 1 {
		return failed("ARGUMENTS", nil)
	}
	sourceMap, state, kit, err := admission(os.Getenv)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Minute)
	defer cancel()
	sink := filepath.Join(state, "capture", "trusted-acquisition")
	if err := process.MakePrivateDir(sink); err != nil {
		return failed("CAPTURE_CREATE", err)
	}
	ctx = process.WithCaptureSink(ctx, sink)
	git, err := exec.LookPath("git")
	if err != nil {
		return failed("GIT_RESOLVE", err)
	}
	helper, err := os.Executable()
	if err != nil {
		return failed("SELF_RESOLVE", err)
	}
	var callbackError error
	callbackFailed := func(code string, err error) error {
		callbackError = failed(code, err)
		return callbackError
	}
	request := acquire.Request{Map: sourceMap, RootSHA: os.Getenv("SOURCE_SHA"), BaseSHA: os.Getenv("BASE_SHA"), Workspace: filepath.Join(state, "owned-source"), Git: git, CredentialHelper: helper}
	request.VerifyRepository = func(ctx context.Context, s acquire.Source) error {
		client, err := provider.New(os.Getenv(s.SecretSlot), 30*time.Second, nil)
		if err != nil {
			return callbackFailed("REPOSITORY_CLIENT", err)
		}
		var metadata struct {
			ID       int64  `json:"id"`
			FullName string `json:"full_name"`
			Fork     bool   `json:"fork"`
		}
		status, err := client.Request(ctx, "GET", "repos/"+s.Owner+"/"+s.Repository, nil, &metadata)
		if err != nil || status != 200 || metadata.ID != s.RepositoryID || metadata.FullName != s.Owner+"/"+s.Repository || metadata.Fork {
			process.RetainAttempt(ctx, process.Spec{Argv: []string{"github-api", "repository-identity"}, Root: state, Cwd: "."}, fmt.Errorf("repository identity refused: HTTP %d", status))
			return callbackFailed("REPOSITORY_IDENTITY", err)
		}
		return nil
	}
	request.VerifySignatures = func(ctx context.Context, root, sha, base string) error {
		if err := verifySourceSignatures(ctx, root, sha, base, kit); err != nil {
			return callbackFailed("SIGNATURE_POLICY", err)
		}
		return nil
	}
	request.ReadComposition = func(ctx context.Context, root string) ([]acquire.LockedSource, error) {
		value, err := readComposition(ctx, root, request.RootSHA, request.BaseSHA)
		if err != nil {
			return nil, callbackFailed("COMPOSITION_POLICY", err)
		}
		return value, nil
	}
	checkout, err := acquire.Acquire(ctx, request)
	if err != nil {
		return acquisitionError(err, callbackError)
	}
	defer checkout.Close()
	_ = os.Unsetenv("SOURCE_READ_01")
	_ = os.Unsetenv("SOURCE_MAP")
	ready := struct {
		Root string `json:"root"`
		SHA  string `json:"sha"`
	}{checkout.Sources[sourceMap.Root], request.RootSHA}
	data, err := json.Marshal(ready)
	if err != nil {
		return failed("READY_ENCODE", err)
	}
	file, err := process.CreatePrivateFile(filepath.Join(state, "acquired.pending"))
	if err != nil {
		return failed("READY_CREATE", err)
	}
	if _, err = file.Write(data); err != nil {
		file.Close()
		return failed("READY_WRITE", err)
	}
	if err = file.Close(); err != nil {
		return failed("READY_CLOSE", err)
	}
	if err = os.Rename(filepath.Join(state, "acquired.pending"), filepath.Join(state, "acquired.json")); err != nil {
		return failed("READY_RENAME", err)
	}
	return release(ctx, os.Stdin, func() error { return closeWithEvidence(checkout, os.Stderr) }, os.Stderr)
}

func closeWithEvidence(checkout *acquire.Checkout, evidence io.Writer) error {
	released := false
	var writeErr error
	encoder := json.NewEncoder(evidence)
	err := checkout.CloseWithMetrics(func(metrics acquire.CleanupMetrics) {
		released = metrics.Phase == "RELEASE_COMPLETE"
		// Only the owner's fixed schema enters the already redirected sealed stream.
		if err := encoder.Encode(metrics); err != nil {
			writeErr = err
		}
	})
	if err != nil || writeErr != nil {
		return failed("CHECKOUT_CLEANUP", errors.Join(err, writeErr))
	}
	if !released || checkout.Root != "" || checkout.Sources != nil {
		return failed("CHECKOUT_RELEASE", nil)
	}
	return nil
}

func release(
	ctx context.Context, input io.Reader, closeCheckout func() error, evidence io.Writer,
) error {
	started := time.Now()
	phase := func(code string) {
		fmt.Fprintf(evidence, "LEASE %s %dms\n", code, time.Since(started).Milliseconds())
	}
	phase("WAIT_START")
	done := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, input); done <- err }()
	var err error
	select {
	case err = <-done:
		if err == nil {
			phase("EOF_OBSERVED")
		} else {
			phase("INPUT_FAILED")
		}
	case <-ctx.Done():
		err = ctx.Err()
		phase("WAIT_CONTEXT")
	}
	phase("CLOSE_START")
	closeErr := closeCheckout()
	if closeErr == nil {
		phase("CLOSE_COMPLETE")
	} else {
		phase("CLOSE_FAILED")
	}
	if err != nil {
		return failed("LEASE_WAIT", err)
	}
	if closeErr != nil {
		return failed("CHECKOUT_CLEANUP", closeErr)
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, diagnostic(err))
		os.Exit(1)
	}
}
