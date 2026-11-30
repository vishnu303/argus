package setup

import (
	"io"
	"time"
)

var GoArchSuffix = goArchSuffix
var ParseGoVersion = parseGoVersion
var PathListContains = pathListContains
var ContainsWord = containsWord
var AppendLinesToFile = appendLinesToFile
var IsValidPythonModule = isValidPythonModule
var Sublist3rPinArgs = &sublist3rPinArgs
var ResolveGOPATH = resolveGOPATH
var InstallGoToolsSection = installGoToolsSection
var InstallSecListsSection = installSecListsSection
var HasCompleteSecLists = hasCompleteSecLists
var ExtractTarStripTopDir = extractTarStripTopDir
var SetupHTTPGetWithIdleTimeout = setupHTTPGetWithIdleTimeout

// SetSecListsConfigForTest overrides SecLists download URLs, retry timings, and repo URL
// for deterministic testing and returns a restore function.
func SetSecListsConfigForTest(repoURL string, archiveURLs []string, timeout, idleTimeout, retryDelay time.Duration) func() {
	origRepo := secListsRepoURL
	origArchives := secListsArchiveURLs
	origTimeout := secListsTimeout
	origIdle := secListsIdleTimeout
	origDelay := secListsRetryDelay

	secListsRepoURL = repoURL
	secListsArchiveURLs = archiveURLs
	secListsTimeout = timeout
	secListsIdleTimeout = idleTimeout
	secListsRetryDelay = retryDelay

	return func() {
		secListsRepoURL = origRepo
		secListsArchiveURLs = origArchives
		secListsTimeout = origTimeout
		secListsIdleTimeout = origIdle
		secListsRetryDelay = origDelay
	}
}

// RunPythonToolsWithModuleForTest runs installPythonToolsSection with a single synthetic pyTools entry.
func RunPythonToolsWithModuleForTest(name, pkg, cmdName, module string) (int, int, int) {
	orig := pyTools
	pyTools = []struct {
		name    string
		pkg     string
		cmdName string
		module  string
	}{{name, pkg, cmdName, module}}
	defer func() { pyTools = orig }()
	return installPythonToolsSection(&SetupContext{})
}

// VerifySHA256Func exports verifySHA256 for tests.
func VerifySHA256Func(r io.Reader, expectedHex string) error {
	return verifySHA256(r, expectedHex)
}
