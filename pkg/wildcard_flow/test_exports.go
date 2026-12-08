package wildcard_flow

import (
	"context"
	"net/http"
	"net/url"
	"sync"
)

// Exported variables and methods for testing purposes only
var PathKey = pathKey
var URLROIScore = urlROIScore
var ConvertX8ToURLs = convertX8ToURLs
var ShannonEntropy = shannonEntropy
var IsLikelySecret = isLikelySecret
var ExtractSecretContext = extractSecretContext
var RankJSURLs = rankJSURLs
var ExtractSubdomainsFromJS = extractSubdomainsFromJS
var NucleiMaxTimeout = nucleiMaxTimeout
var DalfoxMaxTimeout = dalfoxMaxTimeout
var CollectLiveHostTargetsFromHttpx = collectLiveHostTargetsFromHttpx
var DedupeHostURLsFile = dedupeHostURLsFile
var CollectX8Targets = collectX8Targets
var CollectLiveX8Targets = collectLiveX8Targets
var IsHighSignalURL = isHighSignalURL
var GatherJSURLs = gatherJSURLs
var GatherAndRankJSURLs = gatherAndRankJSURLs
var WriteJSOutputFiles = writeJSOutputFiles
var FilterNewConsolidatedSubs = filterNewConsolidatedSubs
var ReprobeJSSubdomains = reprobeJSSubdomains
var ValidateJWT = validateJWT
var ValidateAWSKey = validateAWSKey
var ValidateSlackWebhook = validateSlackWebhook
var ValidateGoogleAPIKey = validateGoogleAPIKey
var ExtractAWSSecretFromContext = extractAWSSecretFromContext
var AWSErrorCode = awsErrorCode
var SourceMapCandidates = sourceMapCandidates
var NewJSSecretValidationClient = newJSSecretValidationClient
var LiveCheckConsolidatedURLs = liveCheckConsolidatedURLs
var PersistLiveURLs = persistLiveURLs
var NewFiles = newFiles
var ParseX8Results = parseX8Results
var ScanSourceMapContent = scanSourceMapContent
var PrepareNaabuInput = prepareNaabuInput
var ExpandNaabuIPsToHosts = expandNaabuIPsToHosts
var PrepareHttpxInput = prepareHttpxInput
var RunTechFingerprinting = runTechFingerprinting
var FfufRateForHost = ffufRateForHost
var URLSignatureKey = urlSignatureKey
var BuildDNSPermutations = buildDNSPermutations
var ExtractInlineSourceMap = extractInlineSourceMap
var RunJsluiceSecretsOnContent = runJsluiceSecretsOnContent
var IsUsefulJSURL = isUsefulJSURL
var CollectDiscoveredBaseDirs = collectDiscoveredBaseDirs
var CollectX8BodyTargets = collectX8BodyTargets
var CollectPreRedirectOpenRedirectCandidates = collectPreRedirectOpenRedirectCandidates
var CollectHighValuePathTargets = collectHighValuePathTargets
var CollectNonHTTPNaabuTargets = collectNonHTTPNaabuTargets
var HarvestHttpxFQDNsAndHeaders = harvestHttpxFQDNsAndHeaders
var PrepareTlsxInput = prepareTlsxInput
var MergeX8JSONFiles = mergeX8JSONFiles
var ExtractUncoverURLs = extractUncoverURLs
var ExtractUncoverNaabuTargets = extractUncoverNaabuTargets
var StepDirFuzzing = stepDirFuzzing
var MatchesTakeoverResponse = matchesTakeoverResponse
var NewJSHTTPClientForTest = newJSHTTPClient
var ExtractEndpointsFromSourceMapForTest = extractEndpointsFromSourceMap
var FetchJSFileForTest = fetchJSFile
var IsHighValueURL = isHighValueURL
var CollectScopedROIMetadataTargetsFromFile = collectScopedROIMetadataTargetsFromFile
var ExtractDnsxIPsAndEmbeddedSubs = extractDnsxIPsAndEmbeddedSubs
var CollectScopedURLsFromFiles = collectScopedURLsFromFiles

func ValidateJSSecretsForTest(c *Ctx, client *http.Client, skipValidation bool, validateLimit int, findings []SecretFinding) {
	validateJSSecrets(c, client, jsAnalysisDefaults{
		SkipValidation: skipValidation,
		ValidateLimit:  validateLimit,
	}, findings)
}

func (c *Ctx) URLInScope(u *url.URL) bool {
	return c.urlInScope(u)
}

func (c *Ctx) TargetHostOrIPInScope(target string) bool {
	return c.targetHostOrIPInScope(target)
}

func (c *Ctx) FilterUncoverFileToScope(src string) (string, func(), error) {
	return c.filterUncoverFileToScope(src)
}

func (c *Ctx) FilterNaabuFileInPlace(filePath string) {
	c.filterNaabuFileInPlace(filePath)
}

func (c *Ctx) EnsureFreshProxy() {
	c.ensureFreshProxy()
}

func StepDNSConsolidation(c *Ctx) bool {
	return stepDNSConsolidation(c).Cancelled
}

func StepDNSBruteforce(c *Ctx) bool {
	return stepDNSBruteforce(c).Cancelled
}

func StepPortScanning(c *Ctx) bool {
	return stepPortScanning(c).Cancelled
}

func StepHTTPProbing(c *Ctx) bool {
	return stepHTTPProbing(c).Cancelled
}

func StepWebCrawling(c *Ctx) bool {
	return stepWebCrawling(c).Cancelled
}

func StepVulnScanningInfra(c *Ctx) bool {
	return stepVulnScanningInfra(c).Cancelled
}

func StepVulnScanningURLs(c *Ctx) bool {
	return stepVulnScanningURLs(c).Cancelled
}

func StepFingerprinting(c *Ctx) bool {
	return stepFingerprinting(c).Cancelled
}

type X8Result = x8Result
type X8FoundParameter = x8FoundParameter
type SecretFinding = secretFinding
type LocalFfufResult = localFfufResult

func FuzzAllHostsWithFfufForTest(c *Ctx, sCtx context.Context, liveHosts []string) ([]LocalFfufResult, error) {
	var all []localFfufResult
	var mu sync.Mutex
	err := fuzzAllHostsWithFfuf(c, sCtx, liveHosts, &all, &mu)
	return all, err
}

func (c *Ctx) RefreshPassiveWAFMap() {
	c.refreshPassiveWAFMap()
}

func (c *Ctx) HasPendingStepsAfter(stepName string) bool {
	return c.hasPendingStepsAfter(stepName)
}

func (c *Ctx) ResumeOrSkip(stepName, stepHeader string) (bool, bool) {
	return c.resumeOrSkip(stepName, stepHeader)
}

func (c *Ctx) MarkStepFailedSafe(stepName string, stepErr error) {
	c.markStepFailedSafe(stepName, stepErr)
}

func (c *Ctx) MarkStepCompleteSafe(stepName string) {
	c.markStepCompleteSafe(stepName)
}

func (c *Ctx) MarkStepCompleteIfNoFailure(stepName string) {
	c.markStepCompleteIfNoFailure(stepName)
}

func (c *Ctx) FilterSubsToScope(filePath string) {
	c.filterSubsToScope(filePath)
}

func (c *Ctx) HostInScope(host string) bool {
	return c.hostInScope(host)
}

func StepTakeoverDetection(c *Ctx) bool {
	return stepTakeoverDetection(c).Cancelled
}

var ReprobeSubdomainsWithHttpx = reprobeSubdomainsWithHttpx

func StepSearchEngineRecon(c *Ctx) bool {
	return stepSearchEngineRecon(c).Cancelled
}

func StepActiveEnum(c *Ctx) bool {
	return stepActiveEnum(c).Cancelled
}

func StepGitHubRecon(c *Ctx) bool {
	return stepGitHubRecon(c).Cancelled
}

func StepParamDiscovery(c *Ctx) bool {
	return stepParamDiscovery(c).Cancelled
}

func StepTLSAnalysis(c *Ctx) bool {
	return stepTLSAnalysis(c).Cancelled
}

func StepProxyScraping(c *Ctx) bool {
	return stepProxyScraping(c).Cancelled
}

func (c *Ctx) RestoreProxyRotatorOnResumeForTest() {
	c.restoreProxyRotatorOnResume()
}
