package wildcard_flow_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishnu303/argus/pkg/config"
	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/pkg/paths"
	"github.com/vishnu303/argus/pkg/runner"
	"github.com/vishnu303/argus/pkg/scan"
	"github.com/vishnu303/argus/pkg/tools"
	"github.com/vishnu303/argus/pkg/wildcard_flow"
)

// nucleiFakeRunner simulates a Nuclei run that emits a finding to the -o
// output file and then cancels the scan context — as if the user cancelled
// the scan after Nuclei finished but before takeover validation completed.
type nucleiFakeRunner struct {
	finding string
	cancel  context.CancelFunc
}

func (n *nucleiFakeRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	for i, a := range args {
		if a == "-o" && i+1 < len(args) {
			_ = os.WriteFile(args[i+1], []byte(n.finding), 0644)
		}
	}
	if n.cancel != nil {
		n.cancel()
	}
	return "", nil
}

// TestStepTakeover_FailedValidationPersistsNothing pins the takeover
// guarantee: when validation cannot complete (cancelled mid-validation),
// the unvalidated Nuclei output must never be parsed into the database —
// persisting it would record false-positive takeovers.
func TestStepTakeover_FailedValidationPersistsNothing(t *testing.T) {
	paths.ResetForTest()
	tempDir := t.TempDir()
	t.Setenv("ARGUS_HOME", tempDir)
	_ = paths.Init()

	dbPath := filepath.Join(tempDir, "test.db")
	if err := database.Initialize(dbPath); err != nil {
		t.Fatalf("failed to init db: %v", err)
	}
	defer database.Close()

	scanRecord, err := database.CreateScan("example.com", "wildcard", tempDir, "{}")
	if err != nil {
		t.Fatalf("failed to create scan: %v", err)
	}

	stateMgr := scan.NewManager(paths.StateDir())
	state, err := stateMgr.CreateState(scanRecord.ID, "example.com", "wildcard", tempDir, len(scan.WildcardSteps), nil)
	if err != nil {
		t.Fatalf("failed to create state: %v", err)
	}

	// dnsx JSONL with one CNAME record so the takeover scan proceeds.
	dnsxOut := filepath.Join(tempDir, "dnsx_resolved.json")
	if err := os.WriteFile(dnsxOut, []byte(`{"host":"dangling.example.com","cname":["dead.herokuapp.com"]}`+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	goCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fr := &nucleiFakeRunner{
		finding: `{"template-id":"subdomain-takeover","host":"dangling.example.com","type":"http"}` + "\n",
		cancel:  cancel,
	}

	c := &wildcard_flow.Ctx{
		RunConfig: wildcard_flow.RunConfig{Domain: "example.com"},
		GoCtx:     goCtx,
		Cancel:    cancel,
		ScanID:    scanRecord.ID,
		Tb:        tools.New(fr),
		StateMgr:  stateMgr,
		State:     state,
		F: wildcard_flow.Files{
			DnsxOut:            dnsxOut,
			TakeoverCandidates: filepath.Join(tempDir, "takeover_candidates.txt"),
			SubjackOut:         filepath.Join(tempDir, "subjack_out.json"),
			// Absent on purpose: skip the CNAME refresh dnsx run.
			ConsolidatedSubs: filepath.Join(tempDir, "no_consolidated.txt"),
			CnameRefreshOut:  filepath.Join(tempDir, "no_cname_refresh.json"),
		},
	}

	wildcard_flow.StepTakeoverDetection(c)

	vulns, err := database.GetVulnerabilities(scanRecord.ID)
	if err != nil {
		t.Fatalf("failed to query vulnerabilities: %v", err)
	}
	if len(vulns) != 0 {
		t.Errorf("expected zero persisted vulnerabilities when validation failed, got %d", len(vulns))
	}

	// The unvalidated findings file must be left untouched (validation
	// aborted before its atomic rewrite) — proof parsing was skipped.
	content, err := os.ReadFile(c.F.SubjackOut)
	if err != nil {
		t.Fatalf("failed to read subjack output: %v", err)
	}
	if !strings.Contains(string(content), "subdomain-takeover") {
		t.Errorf("expected unvalidated findings file to remain intact, got %q", string(content))
	}

	if state.IsStepCompleted("takeover_detection") {
		t.Error("expected takeover_detection NOT to be marked complete after failed validation")
	}
}

func TestValidateTakeoverCandidate_NXDOMAINWithClaimableCNAME(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()

	encodeDNSName := func(name string) []byte {
		var b []byte
		for _, part := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if part == "" {
				continue
			}
			b = append(b, byte(len(part)))
			b = append(b, part...)
		}
		return append(b, 0)
	}

	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil || n < 12 {
				return
			}
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			qEnd += 5
			if qEnd > n {
				continue
			}

			resp := make([]byte, 0, 128)
			qType := uint16(buf[qEnd-4])<<8 | uint16(buf[qEnd-3])
			if qType == 5 { // TypeCNAME exists in zone (NOERROR) pointing to claimable SaaS target
				cnameWire := encodeDNSName("deadapp.azurewebsites.net")
				resp = append(resp, buf[0], buf[1], 0x81, 0x80)
				resp = append(resp, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c)
				resp = append(resp, byte(len(cnameWire)>>8), byte(len(cnameWire)))
				resp = append(resp, cnameWire...)
			} else { // A/AAAA lookup for deadapp.azurewebsites.net returns NXDOMAIN
				resp = append(resp, buf[0], buf[1], 0x81, 0x83)
				resp = append(resp, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "udp", pc.LocalAddr().String())
		},
	}

	if !wildcard_flow.ValidateTakeoverCandidate(context.Background(), resolver, "dangling.example.com", "") {
		t.Error("expected dangling NXDOMAIN + claimable CNAME (.azurewebsites.net) to validate as takeover")
	}
}

type takeoverErrRunner struct {
	finding string
	err     error
}

func (r *takeoverErrRunner) Run(ctx context.Context, cmd string, args []string, opts ...runner.Option) (string, error) {
	if cmd == "nuclei" {
		for i, a := range args {
			if a == "-o" && i+1 < len(args) {
				_ = os.WriteFile(args[i+1], []byte(r.finding), 0644)
			}
		}
		return "", r.err
	}
	return "", nil
}

func TestStepTakeover_TimeoutValidatesPartialResultsAndHardFailureClearsRaw(t *testing.T) {
	encodeDNSName := func(name string) []byte {
		var b []byte
		for _, part := range strings.Split(strings.TrimSuffix(name, "."), ".") {
			if part == "" {
				continue
			}
			b = append(b, byte(len(part)))
			b = append(b, part...)
		}
		return append(b, 0)
	}

	// Local mock UDP DNS answering TypeCNAME -> deadapp.azurewebsites.net and
	// TypeA/AAAA -> NXDOMAIN so ValidateTakeoversFile succeeds deterministically.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, rErr := pc.ReadFrom(buf)
			if rErr != nil || n < 12 {
				return
			}
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			qEnd += 5
			if qEnd > n {
				continue
			}
			resp := make([]byte, 0, 128)
			qType := uint16(buf[qEnd-4])<<8 | uint16(buf[qEnd-3])
			if qType == 5 {
				cnameWire := encodeDNSName("deadapp.azurewebsites.net")
				resp = append(resp, buf[0], buf[1], 0x81, 0x80)
				resp = append(resp, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
				resp = append(resp, 0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c)
				resp = append(resp, byte(len(cnameWire)>>8), byte(len(cnameWire)))
				resp = append(resp, cnameWire...)
			} else {
				resp = append(resp, buf[0], buf[1], 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, buf[12:qEnd]...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	rawFinding := `{"template-id":"subdomain-takeover","host":"dangling.example.com","type":"http"}` + "\n"

	for _, tc := range []struct {
		name        string
		err         error
		wantFailed  bool
		wantRawLeft bool
	}{
		{name: "deadline exceeded preserves partial validation without failing step", err: context.DeadlineExceeded, wantFailed: false, wantRawLeft: true},
		{name: "hard error fails step and clears unvalidated SubjackOut", err: errors.New("nuclei crashed"), wantFailed: true, wantRawLeft: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			paths.ResetForTest()
			tempDir := t.TempDir()
			t.Setenv("ARGUS_HOME", tempDir)
			_ = paths.Init()

			resolversPath := filepath.Join(tempDir, "resolvers.txt")
			_ = os.WriteFile(resolversPath, []byte(pc.LocalAddr().String()+"\n"), 0644)

			stateMgr := scan.NewManager(paths.StateDir())
			state, sErr := stateMgr.CreateState(91, "example.com", "wildcard", tempDir, len(scan.WildcardSteps), nil)
			if sErr != nil {
				t.Fatal(sErr)
			}

			files := wildcard_flow.NewFiles(tempDir)
			_ = os.MkdirAll(filepath.Dir(files.DnsxOut), 0755)
			_ = os.WriteFile(files.DnsxOut, []byte(`{"host":"dangling.example.com","cname":["deadapp.azurewebsites.net"]}`+"\n"), 0644)

			cfg := config.DefaultConfig()
			c := &wildcard_flow.Ctx{
				RunConfig: wildcard_flow.RunConfig{
					Domain:        "example.com",
					ResolversPath: resolversPath,
					Cfg:           cfg,
				},
				GoCtx:    context.Background(),
				Tb:       tools.New(&takeoverErrRunner{finding: rawFinding, err: tc.err}, &cfg.Tools),
				StateMgr: stateMgr,
				State:    state,
				F:        files,
			}

			wildcard_flow.StepTakeoverDetection(c)

			if state.IsStepFailed("takeover_detection") != tc.wantFailed {
				t.Errorf("IsStepFailed=%v, want %v", state.IsStepFailed("takeover_detection"), tc.wantFailed)
			}
			data, _ := os.ReadFile(files.SubjackOut)
			hasFinding := strings.Contains(string(data), "subdomain-takeover")
			if hasFinding != tc.wantRawLeft {
				t.Errorf("SubjackOut hasFinding=%v, want %v (content=%q)", hasFinding, tc.wantRawLeft, string(data))
			}
		})
	}
}
