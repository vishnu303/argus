package wildcard_flow

import (
	"cmp"
	"container/heap"
	"fmt"
	neturl "net/url"
	"os"
	"slices"
	"strings"

	"github.com/vishnu303/argus/pkg/database"
	"github.com/vishnu303/argus/utils"
)

// collectScopedROIMetadataTargetsFromFile selects high-value URLs from inputFile,
// ranked by ROI score, capped at perHostLimit per host and totalLimit
// overall. Highest-scoring URLs win regardless of their position in the file.
func collectScopedROIMetadataTargetsFromFile(c *Ctx, inputFile, outputFile string, perHostLimit, totalLimit int) int {
	removeFileIfExists(outputFile)
	file, err := os.Open(inputFile)
	if err != nil {
		return 0
	}
	defer file.Close()

	type candidate struct {
		url   string
		host  string
		score int
	}
	seen := make(map[string]bool)
	var candidates []candidate
	scanner := utils.NewLargeScanner(file)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || seen[line] || !isHighValueURL(line) {
			continue
		}
		host := hostFromRawURL(line)
		if host == "" || (c != nil && !c.hostInScope(host)) {
			continue
		}
		seen[line] = true
		candidates = append(candidates, candidate{url: line, host: host, score: urlROIScore(line)})
	}
	if scanner.Err() != nil {
		return 0
	}
	if len(candidates) == 0 {
		return 0
	}

	slices.SortStableFunc(candidates, func(a, b candidate) int {
		return cmp.Compare(b.score, a.score)
	})

	f, err := os.Create(outputFile)
	if err != nil {
		return 0
	}
	defer f.Close()

	perHost := make(map[string]int)
	count := 0
	for _, cd := range candidates {
		if perHostLimit > 0 && perHost[cd.host] >= perHostLimit {
			continue
		}
		perHost[cd.host]++
		fmt.Fprintln(f, cd.url)
		count++
		if totalLimit > 0 && count >= totalLimit {
			break
		}
	}
	return count
}

// isHighValueURL returns true for parameterised URLs or those containing
// known sensitive path markers (admin panels, APIs, auth endpoints, etc.),
// excluding URLs whose path ends with a static asset extension.
func isHighValueURL(raw string) bool {
	if hasStaticExtension(raw) {
		return false
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "?") && strings.Contains(lower, "=") {
		return true
	}
	for _, marker := range getHighValueMarkers() {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// hostFromRawURL extracts the lowercase hostname from a raw URL string.
func hostFromRawURL(raw string) string {
	parsed, err := neturl.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

// junkDomainSuffixes are 3rd-party domains that should never be scanned.
func getJunkDomains() []string {
	return utils.JunkDomains()
}

// cachedStaticExtensions caches the lowercase set of static extensions once.
var cachedStaticExtensions = func() map[string]bool {
	exts := utils.StaticExtensions()
	res := make(map[string]bool, len(exts))
	for _, ext := range exts {
		res[strings.ToLower(ext)] = true
	}
	return res
}()

// staticExtensions are file extensions that can't have injection points.
func getStaticExtensions() map[string]bool {
	return cachedStaticExtensions
}

// getHighValueMarkers returns path markers that identify high-value/sensitive components.
func getHighValueMarkers() []string {
	return utils.HighValueMarkers()
}

// getInterestingParameters returns parameters names that often contain security vulnerabilities.
func getInterestingParameters() []string {
	return utils.InterestingParameters()
}

// isJunkDomain returns true if the host belongs to a known 3rd-party service.
func isJunkDomain(host string) bool {
	host = strings.ToLower(host)
	for _, suffix := range getJunkDomains() {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// hasStaticExtension returns true if the URL path ends with a static file extension.
func hasStaticExtension(rawURL string) bool {
	parsed, err := neturl.Parse(rawURL)
	if err != nil {
		return false
	}
	path := strings.ToLower(parsed.Path)
	for ext := range getStaticExtensions() {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

// pathKey extracts a deduplication key from a URL — the scheme+host+path
// without query parameters, so /api/user?id=1 and /api/user?id=2 map
// to the same key. Only scheme+host are lowercased: paths can be
// case-sensitive on the server, so /Admin and /admin stay distinct.
func pathKey(rawURL string) string {
	parsed, err := neturl.Parse(rawURL)
	if err != nil || (parsed.Scheme == "" && parsed.Host == "") {
		return rawURL
	}
	return strings.ToLower(parsed.Scheme+"://"+parsed.Host) + parsed.Path
}

// urlItem represents a tracked, evaluated URL target candidate.
type urlItem struct {
	raw   string
	path  string
	score int
	index int // Index inside heap
}

// urlHeap implements a min-heap structure on urlItems for top-N ranking.
type urlHeap []*urlItem

func (h urlHeap) Len() int { return len(h) }

func (h urlHeap) Less(i, j int) bool { return h[i].score < h[j].score } // Min-heap: lowest score first

func (h urlHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *urlHeap) Push(x any) {
	n := len(*h)
	item, ok := x.(*urlItem)
	if !ok {
		panic(fmt.Sprintf("urlHeap.Push: expected *urlItem, got %T", x))
	}
	item.index = n
	*h = append(*h, item)
}

func (h *urlHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	item.index = -1
	*h = old[0 : n-1]
	return item
}

// CollectScopedURLs filters all_urls_live.txt for DAST-suitable URLs using O(1) heap pipelines.
func CollectScopedURLs(c *Ctx, inputFile, outputFile string, maxURLs int) int {
	written, _ := collectScopedURLsFromFiles(c, []string{inputFile}, outputFile, maxURLs)
	return written
}

// collectScopedURLsFromFiles streams multiple input URL files directly through
// the bounded ROI heap without loading an unbounded merged dedup map in RAM.
func collectScopedURLsFromFiles(c *Ctx, inputFiles []string, outputFile string, maxURLs int) (written, totalInputLines int) {
	filterJunk := shouldFilterJunkDomains(c)
	boostFn := buildDBURLBoostFn(c)

	var pq urlHeap
	var pathIndex map[string]*urlItem
	var bestPerPath map[string]*urlItem
	if maxURLs > 0 {
		pq = make(urlHeap, 0, maxURLs)
		heap.Init(&pq)
		pathIndex = make(map[string]*urlItem)
	} else {
		bestPerPath = make(map[string]*urlItem)
	}

	for _, path := range inputFiles {
		if path == "" {
			continue
		}
		totalInputLines += streamURLFileIntoCollection(c, path, filterJunk, maxURLs, &pq, pathIndex, bestPerPath, boostFn)
	}

	if maxURLs > 0 {
		if pq.Len() == 0 {
			return 0, totalInputLines
		}
		return writeScopedURLResults(outputFile, drainURLHeap(&pq)), totalInputLines
	}

	if len(bestPerPath) == 0 {
		return 0, totalInputLines
	}
	results := make([]*urlItem, 0, len(bestPerPath))
	for _, item := range bestPerPath {
		results = append(results, item)
	}
	return writeScopedURLResults(outputFile, results), totalInputLines
}

func streamURLFileIntoCollection(
	c *Ctx,
	inputFile string,
	filterJunk bool,
	maxURLs int,
	pq *urlHeap,
	pathIndex map[string]*urlItem,
	bestPerPath map[string]*urlItem,
	boostFn func(string) int,
) int {
	file, err := os.Open(inputFile)
	if err != nil {
		return 0
	}
	defer file.Close()

	lines := 0
	scanner := utils.NewLargeScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		lines++
		if scopedURLCandidate(c, line, filterJunk) == "" {
			continue
		}
		if maxURLs > 0 {
			trackBoundedScopedURL(pq, pathIndex, line, maxURLs, boostFn)
		} else {
			trackUnboundedScopedURL(bestPerPath, line, boostFn)
		}
	}
	return lines
}

func buildDBURLBoostFn(c *Ctx) func(string) int {
	if c == nil || c.ScanID <= 0 {
		return nil
	}
	hostBoost := make(map[string]int)
	if metas, err := database.GetHostMetadata(c.ScanID); err == nil {
		for _, m := range metas {
			b := 0
			if m.HasJSSecrets {
				b += 10
			}
			if m.LoginSurface {
				b += 5
			}
			if m.HasDangerousMethods {
				b += 5
			}
			if b > 0 {
				hostBoost[strings.ToLower(m.Host)] = b
			}
		}
	}
	urlBoost := make(map[string]int)
	if urlMetas, err := database.GetURLMetadata(c.ScanID); err == nil {
		for _, um := range urlMetas {
			b := 0
			if um.FormCount > 0 {
				b += 6
			}
			if um.HasFileUpload {
				b += 8
			}
			if um.ParamCount > 0 {
				b += min(10, um.ParamCount*2)
			}
			if b > 0 {
				urlBoost[strings.ToLower(um.URL)] = b
			}
		}
	}
	if len(hostBoost) == 0 && len(urlBoost) == 0 {
		return nil
	}
	return func(raw string) int {
		b := urlBoost[strings.ToLower(raw)]
		if h := hostFromRawURL(raw); h != "" {
			b += hostBoost[h]
		}
		return b
	}
}

// shouldFilterJunkDomains reports whether 3rd-party junk domains should be
// filtered out of the DAST URL set.
func shouldFilterJunkDomains(c *Ctx) bool {
	if c != nil && c.Cfg != nil && c.Cfg.Tools.Dalfox.SkipThirdParty != nil && !*c.Cfg.Tools.Dalfox.SkipThirdParty {
		return false
	}
	return true
}

// scopedURLCandidate returns the lowercase host when line is a parameterized,
// non-static URL that passes scope and junk-domain filtering, otherwise "".
func scopedURLCandidate(c *Ctx, line string, filterJunk bool) string {
	if line == "" {
		return ""
	}
	// Must have parameters
	if !strings.Contains(line, "?") || !strings.Contains(line, "=") {
		return ""
	}
	// Skip static extensions
	if hasStaticExtension(line) {
		return ""
	}
	// Extract host for scope and junk checks
	parsed, err := neturl.Parse(line)
	if err != nil {
		return ""
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" {
		return ""
	}
	if c != nil && !c.urlInScope(parsed) {
		return ""
	}
	// Skip 3rd-party domains (when enabled)
	if filterJunk && isJunkDomain(host) {
		return ""
	}
	return host
}

// urlSignatureKey returns scheme+host+path PLUS sorted lowercase query parameter
// names so distinct parameter sets on the same path (/search?q=1 vs /search?redirect=...)
// stay distinct while differing values (?id=1 vs ?id=2) collapse together.
func urlSignatureKey(rawURL string) string {
	parsed, err := neturl.Parse(rawURL)
	if err != nil || (parsed.Scheme == "" && parsed.Host == "") {
		return rawURL
	}
	base := strings.ToLower(parsed.Scheme+"://"+parsed.Host) + parsed.Path
	q := parsed.Query()
	if len(q) == 0 {
		return base
	}
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, strings.ToLower(k))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	return base + "?" + strings.Join(names, "&")
}

// trackBoundedScopedURL maintains a size-capped min-heap of the best URL per
// path+parameter signature.
func trackBoundedScopedURL(pq *urlHeap, pathIndex map[string]*urlItem, line string, maxURLs int, boostFn func(string) int) {
	// Score this URL for ROI ordering
	score := urlROIScore(line)
	if boostFn != nil {
		score += boostFn(line)
	}
	pk := urlSignatureKey(line)

	if existing, exists := pathIndex[pk]; exists {
		if score > existing.score {
			existing.raw = line
			existing.score = score
			heap.Fix(pq, existing.index)
		}
		return
	}

	if pq.Len() < maxURLs {
		item := &urlItem{raw: line, path: pk, score: score}
		heap.Push(pq, item)
		pathIndex[pk] = item
	} else if score > (*pq)[0].score {
		minItem, _ := heap.Pop(pq).(*urlItem)
		delete(pathIndex, minItem.path)

		item := &urlItem{raw: line, path: pk, score: score}
		heap.Push(pq, item)
		pathIndex[pk] = item
	}
}

// trackUnboundedScopedURL keeps the highest-scoring raw URL per signature key.
func trackUnboundedScopedURL(bestPerPath map[string]*urlItem, line string, boostFn func(string) int) {
	score := urlROIScore(line)
	if boostFn != nil {
		score += boostFn(line)
	}
	pk := urlSignatureKey(line)

	if existing, ok := bestPerPath[pk]; ok {
		if score > existing.score {
			existing.raw = line
			existing.score = score
		}
		return
	}
	bestPerPath[pk] = &urlItem{raw: line, path: pk, score: score}
}

// drainURLHeap pops every item from the heap and returns them.
func drainURLHeap(pq *urlHeap) []*urlItem {
	results := make([]*urlItem, 0, pq.Len())
	for pq.Len() > 0 {
		item, _ := heap.Pop(pq).(*urlItem)
		results = append(results, item)
	}
	return results
}

// writeScopedURLResults sorts results by score (descending) and writes their
// raw URLs to outputFile, returning the number written.
func writeScopedURLResults(outputFile string, results []*urlItem) int {
	slices.SortFunc(results, func(a, b *urlItem) int {
		return cmp.Compare(b.score, a.score)
	})

	f, err := os.Create(outputFile)
	if err != nil {
		return 0
	}
	defer f.Close()

	count := 0
	for _, su := range results {
		fmt.Fprintln(f, su.raw)
		count++
	}
	return count
}

// urlROIScore assigns a priority score to a URL for DAST/XSS scanning.
// Higher score = more likely to contain exploitable vulnerabilities.
func urlROIScore(rawURL string) int {
	score := 0
	lower := strings.ToLower(rawURL)

	// More parameters = more injection surface (+2 per param)
	parsed, err := neturl.Parse(rawURL)
	if err == nil {
		score += len(parsed.Query()) * 2
	}

	// High-value path markers (auth, API, debug, etc.)
	for _, marker := range getHighValueMarkers() {
		if strings.Contains(lower, marker) {
			score += 5
			break // one marker match is enough
		}
	}

	// Interesting parameter names (+3 each). Match case-insensitively because
	// ASP.NET/Java endpoints frequently use CamelCase query params (?RedirectURL=).
	if parsed != nil {
		query := parsed.Query()
		lowerKeys := make(map[string]bool, len(query))
		for k := range query {
			lowerKeys[strings.ToLower(k)] = true
		}
		for _, key := range getInterestingParameters() {
			if lowerKeys[strings.ToLower(key)] {
				score += 3
			}
		}
	}

	return score
}

// collectScopedParamURLsFromFiles filters URLs from multiple source files for Dalfox XSS scanning.
func collectScopedParamURLsFromFiles(c *Ctx, inputFiles []string, outputFile string) int {
	maxURLs := 500
	if c != nil && c.Cfg != nil && c.Cfg.Tools.Dalfox.MaxURLs > 0 {
		maxURLs = c.Cfg.Tools.Dalfox.MaxURLs
	}
	written, _ := collectScopedURLsFromFiles(c, inputFiles, outputFile, maxURLs)
	return written
}
