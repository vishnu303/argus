package setup_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/vishnu303/argus/pkg/setup"
)

func TestReadLocalGitHEAD_LooseAndPacked(t *testing.T) {
	looseRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(looseRepo, ".git", "refs", "heads"), 0755)
	_ = os.WriteFile(filepath.Join(looseRepo, ".git", "HEAD"), []byte("ref: refs/heads/master\n"), 0644)
	_ = os.WriteFile(filepath.Join(looseRepo, ".git", "refs", "heads", "master"), []byte("deadbeef1234567890\n"), 0644)

	if got := setup.ReadLocalGitHEAD(looseRepo); got != "deadbeef1234567890" {
		t.Errorf("loose HEAD = %q, want deadbeef1234567890", got)
	}

	packedRepo := t.TempDir()
	_ = os.MkdirAll(filepath.Join(packedRepo, ".git"), 0755)
	_ = os.WriteFile(filepath.Join(packedRepo, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0644)
	_ = os.WriteFile(filepath.Join(packedRepo, ".git", "packed-refs"), []byte("# pack\ncafebabe0987654321 refs/heads/main\n"), 0644)

	if got := setup.ReadLocalGitHEAD(packedRepo); got != "cafebabe0987654321" {
		t.Errorf("packed HEAD = %q, want cafebabe0987654321", got)
	}
}

func TestAtomicCopyExecutable(t *testing.T) {
	tmpDir := t.TempDir()
	src := filepath.Join(tmpDir, "src_bin")
	dst := filepath.Join(tmpDir, "bin", "massdns")
	_ = os.MkdirAll(filepath.Dir(dst), 0755)
	_ = os.WriteFile(dst, []byte("old-binary"), 0755)
	_ = os.WriteFile(src, []byte("new-binary"), 0644)

	if err := setup.AtomicCopyExecutable(src, dst); err != nil {
		t.Fatalf("AtomicCopyExecutable: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != "new-binary" {
		t.Fatalf("expected overwritten binary, got %q (err=%v)", string(got), err)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(dst)
		if statErr != nil || info.Mode()&0111 == 0 {
			t.Errorf("expected executable permissions on %s, got %v (err=%v)", dst, info.Mode(), statErr)
		}
	}
	tmpMatches, _ := filepath.Glob(filepath.Join(filepath.Dir(dst), "*.tmp.*"))
	if len(tmpMatches) != 0 {
		t.Errorf("expected staging temp files removed, found %v", tmpMatches)
	}
}
