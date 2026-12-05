package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/keeldock-platform/ci-kit/internal/acquire"
)

func TestReleaseRecordsEOFAndSingleCloseWithoutDynamicValues(t *testing.T) {
	for _, closeErr := range []error{nil, errors.New("private-fixture-value")} {
		var evidence bytes.Buffer
		calls := 0
		err := release(context.Background(), strings.NewReader("private-fixture-value"),
			func() error { calls++; return closeErr }, &evidence)
		if calls != 1 || (err != nil) != (closeErr != nil) {
			t.Fatal("release did not preserve terminal close")
		}
		codes := []string{"WAIT_START", "EOF_OBSERVED", "CLOSE_START", "CLOSE_COMPLETE"}
		if closeErr != nil {
			codes[3] = "CLOSE_FAILED"
		}
		lines := strings.Split(strings.TrimSpace(evidence.String()), "\n")
		if len(lines) != len(codes) || strings.Contains(evidence.String(), "private") {
			t.Fatal("invalid evidence")
		}
		for index, code := range codes {
			if !strings.HasPrefix(lines[index], "LEASE "+code+" ") {
				t.Fatal("phase missing or out of order")
			}
		}
	}
}

func TestReleaseHeldInputReportsContextAndStillCloses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reader, writer := io.Pipe()
	defer reader.Close()
	defer writer.Close()
	var evidence bytes.Buffer
	calls := 0
	err := release(ctx, reader, func() error { calls++; return nil }, &evidence)
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatal("context failure lost")
	}
	if !strings.Contains(evidence.String(), "LEASE WAIT_CONTEXT ") ||
		!strings.Contains(evidence.String(), "LEASE CLOSE_COMPLETE ") ||
		strings.Contains(evidence.String(), "EOF_OBSERVED") {
		t.Fatal("held input misreported")
	}
}

func fixtureEnvironment(t *testing.T) map[string]string {
	t.Helper()
	root := t.TempDir()
	env := map[string]string{
		"GITHUB_REPOSITORY": "keeldock-platform/platform-ci", "GITHUB_EVENT_NAME": "workflow_dispatch",
		"GITHUB_REF": "refs/heads/main", "GITHUB_WORKFLOW_REF": "keeldock-platform/platform-ci/.github/workflows/core-three-platform.yml@refs/heads/main",
		"GITHUB_SHA": strings.Repeat("a", 40), "REVIEWED_CONTROL_SHA": strings.Repeat("a", 40),
		"SOURCE_SHA": strings.Repeat("b", 40), "REVIEWED_SOURCE_SHA": strings.Repeat("b", 40),
		"BASE_SHA": strings.Repeat("c", 40), "REVIEWED_BASE_SHA": strings.Repeat("c", 40),
		"ACQUISITION_STATE": root, "TRUSTED_KIT_ROOT": filepath.Join(root, "kit"),
		"SOURCE_MAP": `{"schema_version":1,"concern":"core","root":"core","sources":[{"alias":"core","owner":"fixture","repository":"fixture","repository_id":1,"branch":"main","secret_slot":"SOURCE_READ_01"}]}`,
	}
	bindMap(env)
	return env
}

func bindMap(env map[string]string) {
	digest := sha256.Sum256([]byte(env["SOURCE_MAP"]))
	env["REVIEWED_SOURCE_MAP_SHA256"] = hex.EncodeToString(digest[:])
}

func TestUnitRouteRequiresExactPathRefAndInstalledOwner(t *testing.T) {
	previous, revision := unitSourcePolicy, unitKitSHA
	t.Cleanup(func() { unitSourcePolicy, unitKitSHA = previous, revision })
	unitSourcePolicy = func(context.Context, string, string, string) error { return nil }
	unitKitSHA = strings.Repeat("d", 40)
	for _, ref := range []string{"main", "experiment/ci-unit-l9-1203"} {
		env := fixtureEnvironment(t)
		env["GITHUB_REF"] = "refs/heads/" + ref
		env["GITHUB_WORKFLOW_REF"] = "keeldock-platform/platform-ci/.github/workflows/" +
			"source-ci.yml@" + env["GITHUB_REF"]
		if ref != "main" {
			env["SOURCE_MAP"] = strings.ReplaceAll(env["SOURCE_MAP"], "core", "canary")
			bindMap(env)
		}
		get := func(key string) string { return env[key] }
		if _, _, _, err := admission(get); err != nil {
			t.Fatal("reviewed exact unit route refused")
		}
		for _, path := range []string{"source-ci-other.yml", "source-ci.yml.bak"} {
			env["GITHUB_WORKFLOW_REF"] = "keeldock-platform/platform-ci/.github/workflows/" +
				path + "@" + env["GITHUB_REF"]
			if _, _, _, err := admission(get); err == nil {
				t.Fatal("other path accepted")
			}
		}
	}
	env := fixtureEnvironment(t)
	for _, ref := range []string{"experiment/ci-other", "main-extra"} {
		env["GITHUB_REF"] = "refs/heads/" + ref
		env["GITHUB_WORKFLOW_REF"] = "keeldock-platform/platform-ci/.github/workflows/" +
			"source-ci.yml@" + env["GITHUB_REF"]
		if _, _, _, err := admission(func(key string) string { return env[key] }); err == nil {
			t.Fatal("other ref accepted")
		}
	}
}

func TestUnitScheduleAcceptedOnlyOnMainCoreUnitRoute(t *testing.T) {
	previous, revision := unitSourcePolicy, unitKitSHA
	t.Cleanup(func() { unitSourcePolicy, unitKitSHA = previous, revision })
	unitSourcePolicy = func(context.Context, string, string, string) error { return nil }
	unitKitSHA = strings.Repeat("d", 40)
	env := fixtureEnvironment(t)
	env["GITHUB_EVENT_NAME"] = "schedule"
	env["GITHUB_REF"] = "refs/heads/main"
	env["GITHUB_WORKFLOW_REF"] = "keeldock-platform/platform-ci/.github/workflows/" +
		"source-ci.yml@refs/heads/main"
	if _, _, _, err := admission(func(k string) string { return env[k] }); err != nil {
		t.Fatal("scheduled main unit route refused")
	}
	canary := fixtureEnvironment(t)
	canary["GITHUB_EVENT_NAME"] = "schedule"
	canary["GITHUB_REF"] = "refs/heads/experiment/ci-unit-l9-1203"
	canary["GITHUB_WORKFLOW_REF"] = "keeldock-platform/platform-ci/.github/workflows/" +
		"source-ci.yml@" + canary["GITHUB_REF"]
	canary["SOURCE_MAP"] = strings.ReplaceAll(canary["SOURCE_MAP"], "core", "canary")
	bindMap(canary)
	if _, _, _, err := admission(func(k string) string { return canary[k] }); err == nil {
		t.Fatal("scheduled canary route accepted")
	}
	legacy := fixtureEnvironment(t)
	legacy["GITHUB_EVENT_NAME"] = "schedule"
	if _, _, _, err := admission(func(k string) string { return legacy[k] }); err == nil {
		t.Fatal("scheduled legacy route accepted")
	}
}

func TestAdmissionAcceptsCompleteFixtureWithoutNetworkOrCredentials(t *testing.T) {
	env := fixtureEnvironment(t)
	m, state, kit, err := admission(func(k string) string { return env[k] })
	if err != nil || len(m.Sources) != 1 || state != env["ACQUISITION_STATE"] || kit != env["TRUSTED_KIT_ROOT"] {
		t.Fatal("complete fixture refused")
	}
}

func TestEachAdmissionRefusalHasDistinctFixedDiagnostic(t *testing.T) {
	cases := []struct{ key, code string }{
		{"GITHUB_REPOSITORY", "REPOSITORY"}, {"GITHUB_EVENT_NAME", "EVENT"}, {"GITHUB_REF", "REF"},
		{"GITHUB_WORKFLOW_REF", "WORKFLOW_REF"}, {"GITHUB_SHA", "CONTROL_SHA"},
		{"SOURCE_SHA", "SOURCE_SHA"}, {"BASE_SHA", "BASE_SHA"},
		{"REVIEWED_SOURCE_MAP_SHA256", "MAP_DIGEST"}, {"ACQUISITION_STATE", "STATE_PATH"}, {"TRUSTED_KIT_ROOT", "KIT_PATH"},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			env := fixtureEnvironment(t)
			env[tc.key] = "private-fixture-value"
			_, _, _, err := admission(func(k string) string { return env[k] })
			if err == nil || diagnostic(err) != "FAIL "+tc.code || !errors.Is(err, acquire.ErrRefused) {
				t.Fatal("wrong refusal")
			}
		})
	}
	for _, code := range []string{"MAP_PARSE", "MAP_SOURCE_COUNT"} {
		t.Run(code, func(t *testing.T) {
			env := fixtureEnvironment(t)
			if code == "MAP_PARSE" {
				env["SOURCE_MAP"] = "malformed-private-fixture"
			} else {
				m, err := acquire.ParseMap([]byte(env["SOURCE_MAP"]), "core")
				if err != nil {
					t.Fatal(err)
				}
				m.Sources = append(m.Sources, acquire.Source{Alias: "other", Owner: "fixture", Repository: "other", RepositoryID: 2, Branch: "main", SecretSlot: "SOURCE_READ_02"})
				raw, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				env["SOURCE_MAP"] = string(raw)
			}
			bindMap(env)
			_, _, _, err := admission(func(k string) string { return env[k] })
			if err == nil || diagnostic(err) != "FAIL "+code {
				t.Fatal("wrong map refusal")
			}
		})
	}
}

func TestCallbackReasonAndOriginalFailureSurviveAcquireReduction(t *testing.T) {
	private := errors.New("private-fixture-value")
	for _, code := range []string{"REPOSITORY_CLIENT", "REPOSITORY_IDENTITY", "SIGNATURE_POLICY", "COMPOSITION_POLICY"} {
		err := acquisitionError(acquire.ErrRefused, failed(code, private))
		if diagnostic(err) != "FAIL "+code || !errors.Is(err, private) || !errors.Is(err, acquire.ErrRefused) {
			t.Fatal("callback reason or cause lost")
		}
	}
	if diagnostic(acquisitionError(private, nil)) != "FAIL ACQUIRE" {
		t.Fatal("unclassified acquisition failure lost")
	}
	if acquisitionError(nil, failed("SIGNATURE_POLICY", private)) != nil {
		t.Fatal("success replaced")
	}
	if diagnostic(private) != "FAIL INTERNAL" {
		t.Fatal("dynamic error leaked")
	}
}

func TestArgumentAndHelperOperationRefusals(t *testing.T) {
	original := os.Args
	defer func() { os.Args = original }()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"fixture", "private-operation"}, "FAIL HELPER_OPERATION"},
		{[]string{"fixture", "extra", "private-argument"}, "FAIL ARGUMENTS"},
	} {
		os.Args = tc.args
		if diagnostic(run()) != tc.want {
			t.Fatal("wrong argument refusal")
		}
	}
	for _, operation := range []string{"store", "erase"} {
		os.Args = []string{"fixture", operation}
		if run() != nil {
			t.Fatal("helper compatibility lost")
		}
	}
}

func TestCleanupEvidenceRefusesUnownedTreeAndIncompleteRelease(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "keep")
	if err := os.WriteFile(marker, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, checkout := range []*acquire.Checkout{nil, {}, {Root: root}} {
		var evidence bytes.Buffer
		if closeWithEvidence(checkout, &evidence) == nil {
			t.Fatal("incomplete release accepted")
		}
		if strings.Contains(evidence.String(), root) ||
			strings.Contains(evidence.String(), "RELEASE_COMPLETE") {
			t.Fatal("invalid cleanup evidence")
		}
		var first acquire.CleanupMetrics
		if err := json.NewDecoder(&evidence).Decode(&first); err != nil ||
			first.Phase != "VALIDATE_START" {
			t.Fatal("owner phase not wired")
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("unowned data removed")
	}
}
