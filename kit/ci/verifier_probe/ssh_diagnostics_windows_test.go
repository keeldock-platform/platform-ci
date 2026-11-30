//go:build windows

package github

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/keeldock-platform/ci-kit/internal/process"
)

// Synthetic-only diagnostics. Raw output is written solely under sealed capture.
func preflightSSHDiagnostics(t *testing.T, ctx context.Context, state, fixture, keyRoot, candidate string, pub []byte) {
	t.Helper()
	dir := filepath.Join(state, "capture", "ssh-diagnostics")
	if err := process.MakePrivateDir(dir); err != nil {
		t.Fatal("SSH diagnostic directory")
	}
	report := map[string]any{"fixture_only": true, "commands": []map[string]any{}, "tools": map[string]any{}}
	records := []map[string]any{}
	save := func() {
		report["commands"] = records
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil || len(data) > 2<<20 || os.WriteFile(filepath.Join(state, "capture", "ssh-diagnostics.json"), data, 0600) != nil {
			t.Fatal("SSH diagnostic write")
		}
	}
	git := signatureTool("git")
	env, err := process.Environment(map[string]string{"PATH": filepath.Dir(git)})
	if err != nil {
		t.Fatal("SSH diagnostic environment")
	}
	run := func(label, program string, args []string, input []byte, trace bool) ([]byte, error) {
		child, stop := context.WithTimeout(ctx, 30*time.Second)
		defer stop()
		cmd := exec.CommandContext(child, program, args...)
		cmd.Dir = fixture
		cmd.Env = append([]string{}, env...)
		if trace {
			cmd.Env = append(cmd.Env, "GIT_TRACE=1")
		}
		cmd.Stdin = bytes.NewReader(input)
		out, stderr := &capped{limit: 1 << 20}, &capped{limit: 1 << 20}
		cmd.Stdout = out
		cmd.Stderr = stderr
		started := time.Now()
		e := cmd.Run()
		exit := 0
		if e != nil {
			exit = -1
			if ee, ok := e.(*exec.ExitError); ok {
				exit = ee.ExitCode()
			}
		}
		index := len(records)
		base := fmt.Sprintf("%02d", index)
		if os.WriteFile(filepath.Join(dir, base+".stdout"), out.Bytes(), 0600) != nil || os.WriteFile(filepath.Join(dir, base+".stderr"), stderr.Bytes(), 0600) != nil {
			t.Fatal("SSH diagnostic streams")
		}
		records = append(records, map[string]any{"label": label, "program": program, "argv": args, "exit": exit, "error": fmt.Sprint(e), "timeout": child.Err() != nil, "seconds": time.Since(started).Seconds(), "stdout": "ssh-diagnostics/" + base + ".stdout", "stderr": "ssh-diagnostics/" + base + ".stderr", "overflow": out.over || stderr.over, "trace": trace})
		save()
		return out.Bytes(), e
	}
	raw, rawErr := run("commit-object", git, []string{"--no-replace-objects", "-C", fixture, "cat-file", "commit", candidate}, nil, false)
	if rawErr != nil {
		return
	}
	payload, sig, splitErr := preflightSignatureParts(raw)
	if splitErr != nil {
		report["signature_error"] = splitErr.Error()
		save()
		return
	}
	sigPath := filepath.Join(keyRoot, "signature")
	if os.WriteFile(sigPath, sig, 0600) != nil {
		t.Fatal("SSH fixture signature")
	}
	exact, readErr := os.ReadFile(filepath.Join(fixture, "docs", "commit-signers"))
	if readErr != nil {
		t.Fatal("SSH fixture signers")
	}
	sum := sha256.Sum256(exact)
	report["original_allowed"] = map[string]any{"bytes": len(exact), "sha256": hex.EncodeToString(sum[:]), "has_cr": bytes.ContainsRune(exact, '\r'), "has_bom": bytes.HasPrefix(exact, []byte{0xef, 0xbb, 0xbf}), "text": string(exact)}
	allowed := map[string][]byte{
		"exact":      exact,
		"plain-lf":   []byte("preflight-person " + strings.TrimSpace(string(pub)) + "\n"),
		"bounded-lf": []byte("preflight-person namespaces=\"git\",valid-after=\"20200101\",valid-before=\"20990101\" " + strings.TrimSpace(string(pub)) + "\n"),
	}
	paths := map[string]string{}
	for _, name := range []string{"exact", "plain-lf", "bounded-lf"} {
		path := filepath.Join(keyRoot, "allowed-"+name)
		if os.WriteFile(path, allowed[name], 0600) != nil {
			t.Fatal("SSH fixture allowed")
		}
		paths[name] = path
	}
	tools := []struct{ name, path string }{
		{"native", signatureTool("ssh-keygen")},
		{"git-bundled", filepath.Join(filepath.Dir(filepath.Dir(git)), "usr", "bin", "ssh-keygen.exe")},
	}
	for _, tool := range tools {
		data, e := os.ReadFile(tool.path)
		if e != nil {
			report["tools"].(map[string]any)[tool.name] = map[string]any{"path": tool.path, "error": e.Error()}
			save()
			continue
		}
		digest := sha256.Sum256(data)
		report["tools"].(map[string]any)[tool.name] = map[string]any{"path": tool.path, "bytes": len(data), "sha256": hex.EncodeToString(digest[:]), "version": preflightFileVersion(tool.path)}
		run(tool.name+"-keygen-V", tool.path, []string{"-V"}, nil, false) // -V is intentionally recorded even if it prints usage.
		run(tool.name+"-ssh-version", filepath.Join(filepath.Dir(tool.path), "ssh.exe"), []string{"-V"}, nil, false)
		for _, name := range []string{"exact", "plain-lf", "bounded-lf"} {
			run(tool.name+"-"+name+"-find", tool.path, []string{"-Y", "find-principals", "-f", paths[name], "-s", sigPath}, nil, false)
			run(tool.name+"-"+name+"-verify", tool.path, []string{"-Y", "verify", "-f", paths[name], "-I", "preflight-person", "-n", "git", "-s", sigPath}, payload, false)
			run(tool.name+"-"+name+"-find-time", tool.path, []string{"-Y", "find-principals", "-O", "verify-time=20261130150000Z", "-f", paths[name], "-s", sigPath}, nil, false)
			run(tool.name+"-"+name+"-verify-time", tool.path, []string{"-Y", "verify", "-O", "verify-time=20261130150000Z", "-f", paths[name], "-I", "preflight-person", "-n", "git", "-s", sigPath}, payload, false)
		}
	}
	emptyRevocation := filepath.Join(keyRoot, "empty-revocation")
	if os.WriteFile(emptyRevocation, nil, 0600) != nil {
		t.Fatal("SSH fixture revocation")
	}
	variants := []struct {
		name, program, allowed string
		revocation             bool
		revocationFile         string
	}{
		{"native-original", signatureTool("ssh-keygen"), paths["exact"], true, ""},
		{"native-slash-program", filepath.ToSlash(signatureTool("ssh-keygen")), paths["exact"], true, ""},
		{"native-slash-paths", filepath.ToSlash(signatureTool("ssh-keygen")), filepath.ToSlash(paths["exact"]), true, ""},
		{"native-no-empty-revocation", filepath.ToSlash(signatureTool("ssh-keygen")), filepath.ToSlash(paths["exact"]), false, ""},
		{"native-real-empty-revocation", filepath.ToSlash(signatureTool("ssh-keygen")), filepath.ToSlash(paths["exact"]), true, filepath.ToSlash(emptyRevocation)},
		{"native-quoted-program", "'" + filepath.ToSlash(signatureTool("ssh-keygen")) + "'", filepath.ToSlash(paths["exact"]), true, ""},
		{"bundled-slash-paths", filepath.ToSlash(tools[1].path), filepath.ToSlash(paths["exact"]), true, ""},
		{"bundled-quoted-program", "'" + filepath.ToSlash(tools[1].path) + "'", filepath.ToSlash(paths["exact"]), true, ""},
	}
	for _, v := range variants {
		args := []string{"--no-replace-objects", "-c", "core.hooksPath=" + os.DevNull, "-c", "core.fsmonitor=false", "-c", "credential.helper=", "-c", "diff.external=", "-C", fixture,
			"-c", "gpg.format=ssh", "-c", "gpg.ssh.program=" + v.program, "-c", "gpg.program=false", "-c", "gpg.x509.program=false", "-c", "gpg.ssh.allowedSignersFile=" + v.allowed, "-c", "gpg.minTrustLevel=fully"}
		if v.revocation {
			args = append(args, "-c", "gpg.ssh.revocationFile="+v.revocationFile)
		}
		args = append(args, "verify-commit", candidate)
		run("git-trace-"+v.name, git, args, nil, true)
	}
	report["complete"] = true
	save()
}

func preflightFileVersion(path string) map[string]any {
	var handle windows.Handle
	size, err := windows.GetFileVersionInfoSize(path, &handle)
	if err != nil || size == 0 || size > 1<<20 {
		return map[string]any{"error": fmt.Sprint(err), "size": size}
	}
	block := make([]byte, size)
	if err = windows.GetFileVersionInfo(path, 0, size, unsafe.Pointer(&block[0])); err != nil {
		return map[string]any{"error": err.Error()}
	}
	var info *windows.VS_FIXEDFILEINFO
	var count uint32
	if err = windows.VerQueryValue(unsafe.Pointer(&block[0]), "\\", unsafe.Pointer(&info), &count); err != nil || info == nil || count < uint32(unsafe.Sizeof(windows.VS_FIXEDFILEINFO{})) {
		return map[string]any{"error": fmt.Sprint(err), "bytes": count}
	}
	if info.Signature != 0xfeef04bd {
		return map[string]any{"error": "invalid version signature"}
	}
	format := func(ms, ls uint32) string { return fmt.Sprintf("%d.%d.%d.%d", ms>>16, ms&0xffff, ls>>16, ls&0xffff) }
	return map[string]any{"file": format(info.FileVersionMS, info.FileVersionLS), "product": format(info.ProductVersionMS, info.ProductVersionLS)}
}
