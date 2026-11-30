package setup

import "io"

var GoArchSuffix = goArchSuffix
var ParseGoVersion = parseGoVersion
var PathListContains = pathListContains
var ContainsWord = containsWord
var AppendLinesToFile = appendLinesToFile
var IsValidPythonModule = isValidPythonModule
var Sublist3rPinArgs = &sublist3rPinArgs
var ResolveGOPATH = resolveGOPATH
var InstallGoToolsSection = installGoToolsSection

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
