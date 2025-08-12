package core

import (
	"crypto/sha256"
	_ "embed" // Required for embedding
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/dop251/goja"
	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/js"
)

//go:embed lib/obfuscator.min.js
var jsObfuscatorLib string

// JSObfuscator handles JavaScript minification and obfuscation
type JSObfuscator struct {
	vm       *goja.Runtime
	cache    map[string]cachedScript
	mutex    sync.RWMutex
	minifier *minify.M
	level    string
	cacheTTL time.Duration // Add this field
}

type cachedScript struct {
	code      string
	expiresAt time.Time
}

// NewJSObfuscator creates a new JavaScript obfuscator instance
func NewJSObfuscator(cacheTTL time.Duration) (*JSObfuscator, error) {
	// Verify the embedded library loaded correctly
	if len(jsObfuscatorLib) == 0 {
		return nil, fmt.Errorf("embedded obfuscator library is empty")
	}
	if !strings.Contains(jsObfuscatorLib, "JavaScriptObfuscator") {
		return nil, fmt.Errorf("invalid obfuscator library content")
	}

	vm := goja.New()

	// Load the embedded obfuscator
	if _, err := vm.RunString(jsObfuscatorLib); err != nil {
		return nil, fmt.Errorf("failed to load obfuscator: %v", err)
	}

	// Initialize minifier with aggressive settings
	m := minify.New()
	m.Add("text/javascript", &js.Minifier{
		KeepVarNames: false,
		Precision:    0,
	})

	obf := &JSObfuscator{
		vm:       vm,
		cache:    make(map[string]cachedScript),
		minifier: m,
		cacheTTL: cacheTTL,
	}

	// Start background cache cleaner
	go obf.cleanupCache(5 * time.Minute)

	log.Printf("JavaScript obfuscator initialized (library size: %d bytes)", len(jsObfuscatorLib))
	return obf, nil
}

// Obfuscate takes raw JavaScript and returns obfuscated code
func (o *JSObfuscator) Obfuscate(script string) (string, error) {
	if script == "" {
		return "", fmt.Errorf("empty script provided")
	}

	startTime := time.Now()
	log.Printf("[OBF] Starting obfuscation (level: %s, script length: %d)", o.GetLevel(), len(script))

	// Generate cache key
	hash := sha256.Sum256([]byte(script))
	cacheKey := fmt.Sprintf("%x", hash[:8])

	// Check cache first
	if cached, exists := o.getFromCache(cacheKey); exists {
		log.Printf("[OBF] Cache hit for key: %s", cacheKey)
		return cached, nil
	}
	log.Printf("[OBF] Cache miss for key: %s", cacheKey)

	// Minify first
	minified, err := o.minifier.String("text/javascript", script)
	if err != nil {
		log.Printf("[OBF] Minification failed: %v", err)
		minified = script // Fallback to original
	} else {
		log.Printf("[OBF] Minification reduced script from %d to %d bytes (%.1f%%)",
			len(script), len(minified), 100*float64(len(minified))/float64(len(script)))
	}

	// Obfuscation
	obfuscated, err := o.runObfuscation(minified)
	if err != nil {
		log.Printf("[OBF] Obfuscation failed after %s: %v", time.Since(startTime), err)
		return "", fmt.Errorf("obfuscation failed: %v", err)
	}

	// Cache the result
	o.storeInCache(cacheKey, obfuscated)
	log.Printf("[OBF] Completed in %s (final size: %d bytes)", time.Since(startTime), len(obfuscated))

	return obfuscated, nil
}

func (o *JSObfuscator) runObfuscation(script string) (string, error) {
	level := o.GetLevel()
	if level == "off" {
		return script, nil
	}

	// Base options for all levels
	options := map[string]interface{}{
		"compact":                 true,
		"selfDefending":           true,
		"disableConsoleOutput":    true,
		"debugProtection":         false,
		"debugProtectionInterval": false,
		"stringArray":             true,
		"stringArrayEncoding":     []interface{}{},
		"rotateStringArray":       true,
		"unicodeEscapeSequence":   false,
	}

	// Adjust options based on level
	switch level {
	case "low":
		options["controlFlowFlattening"] = false
		options["deadCodeInjection"] = false
		options["numbersToExpressions"] = false
		options["shuffleStringArray"] = true
		options["splitStrings"] = false
		options["stringArrayThreshold"] = 0.5
		options["transformObjectKeys"] = false

	case "medium":
		options["controlFlowFlattening"] = true
		options["controlFlowFlatteningThreshold"] = 0.5
		options["deadCodeInjection"] = false
		options["numbersToExpressions"] = true
		options["shuffleStringArray"] = true
		options["splitStrings"] = true
		options["stringArrayThreshold"] = 0.75
		options["transformObjectKeys"] = true

	case "high":
		options["controlFlowFlattening"] = true
		options["controlFlowFlatteningThreshold"] = 0.75
		options["deadCodeInjection"] = true
		options["deadCodeInjectionThreshold"] = 0.3
		options["numbersToExpressions"] = true
		options["shuffleStringArray"] = true
		options["splitStrings"] = true
		options["stringArrayThreshold"] = 0.75
		options["transformObjectKeys"] = true
		options["unicodeEscapeSequence"] = true
		options["stringArrayEncoding"] = []interface{}{"base64"}

	case "ultra":
		options["controlFlowFlattening"] = true
		options["controlFlowFlatteningThreshold"] = 1.0
		options["deadCodeInjection"] = true
		options["deadCodeInjectionThreshold"] = 0.5
		options["numbersToExpressions"] = true
		options["shuffleStringArray"] = true
		options["splitStrings"] = true
		options["stringArrayThreshold"] = 1.0
		options["transformObjectKeys"] = true
		options["unicodeEscapeSequence"] = true
		options["stringArrayEncoding"] = []interface{}{"rc4"}
		options["identifierNamesGenerator"] = "hexadecimal"
		options["renameGlobals"] = true
	}

	// Convert options to JSON for passing to JS
	optionsJSON, err := json.Marshal(options)
	if err != nil {
		return "", fmt.Errorf("failed to marshal options: %v", err)
	}

	_, err = o.vm.RunString(fmt.Sprintf(`
        const options = %s;
        const result = JavaScriptObfuscator.obfuscate(%q, options);
        result.getObfuscatedCode();
    `, optionsJSON, script))

	if err != nil {
		return "", fmt.Errorf("obfuscation failed: %v", err)
	}

	result := o.vm.Get("result")
	if result == nil || goja.IsUndefined(result) {
		return "", fmt.Errorf("obfuscator returned no result")
	}

	fn, ok := goja.AssertFunction(result.ToObject(o.vm).Get("getObfuscatedCode"))
	if !ok {
		return "", fmt.Errorf("getObfuscatedCode is not a function")
	}

	ret, err := fn(result)
	if err != nil {
		return "", fmt.Errorf("failed to call getObfuscatedCode: %v", err)
	}

	return ret.String(), nil
}

// Cache management
func (o *JSObfuscator) getFromCache(key string) (string, bool) {
	o.mutex.RLock()
	defer o.mutex.RUnlock()

	if cached, exists := o.cache[key]; exists && time.Now().Before(cached.expiresAt) {
		return cached.code, true
	}
	return "", false
}

func (o *JSObfuscator) storeInCache(key string, code string) {
	o.mutex.Lock()
	defer o.mutex.Unlock()

	o.cache[key] = cachedScript{
		code:      code,
		expiresAt: time.Now().Add(o.cacheTTL),
	}
}

func (o *JSObfuscator) cleanupCache(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		o.mutex.Lock()
		now := time.Now()
		for key, entry := range o.cache {
			if now.After(entry.expiresAt) {
				delete(o.cache, key)
			}
		}
		o.mutex.Unlock()
	}
}

func (o *JSObfuscator) SetLevel(level string) error {
	o.mutex.Lock()
	defer o.mutex.Unlock()

	levels := map[string]struct{}{
		"off":    {},
		"low":    {},
		"medium": {},
		"high":   {},
		"ultra":  {},
	}

	if _, exists := levels[level]; !exists {
		return fmt.Errorf("invalid obfuscation level: %s", level)
	}

	o.level = level
	return nil
}

func (o *JSObfuscator) GetLevel() string {
	o.mutex.RLock()
	defer o.mutex.RUnlock()
	return o.level
}

func (o *JSObfuscator) SetCacheTTL(ttl time.Duration) {
	o.mutex.Lock()
	defer o.mutex.Unlock()
	o.cacheTTL = ttl
}
