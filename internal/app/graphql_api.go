package app

// GraphQL WebChannel 传输层（2026-12-25 逆向新版 Gemini 网页客户端得到）。
//
// 新版网页端不再走 StreamGenerate，而是走 WebChannel + GraphQL subscription：
//   端点：https://geminiweb-pa.clients6.google.com/v1/executeGraphqlStream
//   流程：握手(count=0，带 $httpHeaders) 拿 SID + gsessionid → GET 长轮询下行（带 AID 续连）
//        → POST ofs=0 sessionRequest.initialRequest（建会话，带 requestedModeId/Category/ThinkingLevel）
//        → 收到 initialResponse 后 POST ofs=1 start（graphqlSubscriptionChatTransportSubscription）
//        → 下行事件 payloadJson.data.generate：phase ROUTED → STREAMING → COMPLETED（或 {"complete":{}}）
//
// 为什么比老 StreamGenerate 快且稳：实测老协议现在对部分号 mode=1 请求直接回空帧或静默换成
// 3.5 Flash-Lite（strict_model 把 Helium High 误判/降级成几十秒起步）；新协议模型选择明确，
// 同账号同出口 Helium 首字 2~8s、总长 4~15s，不需要 inner[49]=40 这类防挂补丁。
//
// 输出把 GraphQL 帧重组为老 wrb.fr 行（正文 inner[4][0][1]、思考 inner[4][0][37][0][0]、
// 模型名 inner[4][0][45] = [hex,null,null,name]），因此 strict_model、流式 diff、工具解析、
// hasContentFrame 等下游逻辑零改动复用。

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const gqEndpoint = "https://geminiweb-pa.clients6.google.com/v1/executeGraphqlStream"

type gqTokens struct {
	serverToken string
	apiKey      string
	fetched     time.Time
}

var (
	gqTokMu      sync.Mutex
	gqTokMap     = map[string]*gqTokens{}
	gqConvMu     sync.Mutex
	gqKnownConvs = map[string]time.Time{}
)

func gqPageTokens(cookie string, authuser int, proxyURL string) (*gqTokens, error) {
	key := xsrfKey(cookie, authuser)
	gqTokMu.Lock()
	if t, ok := gqTokMap[key]; ok && time.Since(t.fetched) < xsrfTTL {
		gqTokMu.Unlock()
		return t, nil
	}
	gqTokMu.Unlock()

	// 优先用 XSRF 缓存里同一份 /app 抓到的 serverToken/apiKey；没有再抓页面（跟 getXSRF 共用一个 flight）。
	xsrfMu.Lock()
	if e, ok := xsrfCache[key]; ok && e.serverToken != "" && e.apiKey != "" && time.Since(e.fetched) < xsrfTTL {
		t := &gqTokens{serverToken: e.serverToken, apiKey: e.apiKey, fetched: e.fetched}
		xsrfMu.Unlock()
		gqTokMu.Lock()
		gqTokMap[key] = t
		gqTokMu.Unlock()
		return t, nil
	}
	xsrfMu.Unlock()

	e, err := doXSRFFlight("xsrf:"+key, func() (xsrfEntry, error) {
		return fetchAppTokensFn(cookie, authuser, proxyURL)
	})
	if err != nil {
		return nil, err
	}
	if e.token != "" {
		xsrfMu.Lock()
		xsrfCache[key] = e
		xsrfMu.Unlock()
	}
	t := &gqTokens{serverToken: e.serverToken, apiKey: e.apiKey, fetched: time.Now()}
	if t.serverToken == "" || t.apiKey == "" {
		return nil, errors.New("graphql: /app 缺 serverToken/apiKey")
	}
	gqTokMu.Lock()
	gqTokMap[key] = t
	gqTokMu.Unlock()
	return t, nil
}

// gqIsKnownConv 判断 conv.cid 是不是本进程内经 GraphQL 建起来的会话（避免拿老协议 cid 去续）。
func gqIsKnownConv(id string) bool {
	if id == "" {
		return false
	}
	gqConvMu.Lock()
	defer gqConvMu.Unlock()
	t, ok := gqKnownConvs[id]
	return ok && time.Since(t) <= 60*time.Minute
}

func gqRememberConv(id string) {
	if id == "" {
		return
	}
	gqConvMu.Lock()
	gqKnownConvs[id] = time.Now()
	gqConvMu.Unlock()
}

func gqSAPISIDHash(sapisid string) string {
	ts := time.Now().Unix()
	h := sha1.Sum([]byte(fmt.Sprintf("%d %s https://gemini.google.com", ts, sapisid)))
	hs := hex.EncodeToString(h[:])
	return fmt.Sprintf("SAPISIDHASH %d_%s SAPISID1PHASH %d_%s_u SAPISID3PHASH %d_%s_u", ts, hs, ts, hs, ts, hs)
}

func gqZX() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 12)
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}

// gqHTTPClient 走代理用 stdlib（跟 getStdlibClient 同理），但不设 Client.Timeout：
// WebChannel 下行 GET 是长轮询，总长由 context 控制；SetTimeout 会按整段 body 读时长掐断。
var gqClientCache sync.Map // proxyURL -> *http.Client

func gqHTTPClient(proxyURL string) *http.Client {
	if proxyURL == "" {
		return &http.Client{}
	}
	if v, ok := gqClientCache.Load(proxyURL); ok {
		return v.(*http.Client)
	}
	u, err := url.Parse(proxyURL)
	if err != nil {
		return &http.Client{}
	}
	tr := &http.Transport{
		Proxy:               http.ProxyURL(u),
		MaxIdleConns:        200,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     120 * time.Second,
		ForceAttemptHTTP2:   false,
	}
	c := &http.Client{Transport: tr}
	actual, _ := gqClientCache.LoadOrStore(proxyURL, c)
	return actual.(*http.Client)
}

func gqDo(ctx context.Context, hc *http.Client, method, u, body, cookie string) (*http.Response, error) {
	var rd io.Reader
	if method == "POST" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, err
	}
	applyChromeHeaders(req)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Origin", "https://gemini.google.com")
	req.Header.Set("Referer", "https://gemini.google.com/")
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	resp, err := hc.Do(req)
	if err != nil {
		// 去掉 URL 查询串里的凭证（SAPISIDHASH / server token）
		ue, ok := err.(*url.Error)
		if ok {
			cp := *ue
			if i := strings.IndexByte(cp.URL, '?'); i >= 0 {
				cp.URL = cp.URL[:i] + "?<redacted>"
			}
			return nil, &cp
		}
		return nil, err
	}
	return resp, nil
}

// gqReadFrames 读 WebChannel 帧（长度\n + JSON 数组），json.Decoder 自动找边界（长度按 UTF-16 计，不能按字节切）。
func gqReadFrames(r io.Reader, fn func(id int64, payload json.RawMessage) bool) error {
	dec := json.NewDecoder(bufio.NewReaderSize(r, 64<<10))
	for {
		var n json.Number
		if err := dec.Decode(&n); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		var frame []json.RawMessage
		if err := dec.Decode(&frame); err != nil {
			return err
		}
		for _, it := range frame {
			var pair []json.RawMessage
			if json.Unmarshal(it, &pair) != nil || len(pair) < 2 {
				continue
			}
			id, _ := strconv.ParseInt(string(pair[0]), 10, 64)
			if !fn(id, pair[1]) {
				return nil
			}
		}
	}
}

// gqTurnParams 是一次 GraphQL 生成的参数（全部来自 mc 与多轮 conv 状态）。
type gqTurnParams struct {
	HexID      string
	Mode       int
	ThinkLevel string // THINKING_LEVEL_STANDARD / THINKING_LEVEL_EXTENDED / THINKING_LEVEL_MEDIUM
	Smart      bool
	Cookie     string
	SAPISID    string
	AuthUser   int
	ProxyURL   string
	Prompt      string
	AccountID   int64
	Attachments []gqAttachment
	// 多轮续接（可选）
	ConvID   string
	FpVer    string
	TurnIdx  int // 从 1 开始（首轮 1）
}

type gqFrameInfo struct {
	text    string // 累积正文
	reason  string // 思考（如有）
	model   string // modelAttributionName
	phase   string
	errMsg  string
	convID  string
	fpVer   string
	complete bool
	failed   bool
}

func gqParseGeneratePayload(pjStr string) (gqFrameInfo, bool) {
	var out gqFrameInfo
	var pj map[string]interface{}
	if json.Unmarshal([]byte(pjStr), &pj) != nil {
		return out, false
	}
	data, _ := pj["data"].(map[string]interface{})
	if data == nil {
		return out, false
	}
	gen, _ := data["generate"].(map[string]interface{})
	if gen == nil {
		return out, false
	}
	out.phase, _ = gen["phase"].(string)
	out.convID, _ = gen["conversationId"].(string)
	if cci, ok := gen["conversationContinuationIdentifiers"].(map[string]interface{}); ok {
		out.fpVer, _ = cci["fpHistoryVersion"].(string)
	}
	if em, ok := gen["error"].(map[string]interface{}); ok && em != nil {
		if b, err := json.Marshal(em); err == nil {
			out.errMsg = string(b)
		}
	}
	turn, _ := gen["turn"].(map[string]interface{})
	if turn != nil {
		resp, _ := turn["response"].(map[string]interface{})
		if resp != nil {
			if rf, ok := resp["responseFailed"].(bool); ok && rf {
				out.failed = true
			}
			if mn, ok := resp["modelAttributionName"].(string); ok {
				out.model = mn
			}
			if mrs, ok := resp["modelResponses"].([]interface{}); ok {
				for _, m := range mrs {
					m0, ok := m.(map[string]interface{})
					if !ok {
						continue
					}
					if tr, ok := m0["textResponse"].(map[string]interface{}); ok {
						if tx, ok := tr["text"].(string); ok && tx != "" {
							if len(tx) >= len(out.text) {
								out.text = tx
							}
						}
					}
					// 思考（extended 档才有）：thoughts.thoughtSteps 里收集字符串
					if th, ok := m0["thoughts"].(map[string]interface{}); ok {
						if steps, ok := th["thoughtSteps"].([]interface{}); ok {
							for _, s := range steps {
								if st, ok := gqCollectStrings(s, 0); ok && st != "" {
									out.reason = st
								}
							}
						}
					}
				}
			}
		}
	}
	return out, true
}

func gqCollectStrings(v interface{}, depth int) (string, bool) {
	if depth > 6 {
		return "", false
	}
	switch x := v.(type) {
	case string:
		return x, len(x) > 20
	case []interface{}:
		var best string
		for _, e := range x {
			if s, ok := gqCollectStrings(e, depth+1); ok && len(s) > len(best) {
				best = s
			}
		}
		return best, best != ""
	}
	return "", false
}

// gqWrapLegacyLine 把 GraphQL 一帧正文/思考/模型名包成老 wrb.fr 行，供现有解析器复用。
// gqFailurePhrases 是上游「出错话术」文本特征（GraphQL 里 responseFailed 不一定置位，实测见过纯文本）。
var gqFailurePhrases = []string{
	"I seem to be encountering an error",
	"Something went wrong and I can't respond",
	"An error occurred while generating",
	"I encountered an error and",
}

func gqIsFailureText(text string, phase string) bool {
	t := strings.TrimSpace(text)
	for _, p := range gqFailurePhrases {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

func gqWrapLegacyLine(text, reason, model, hexID, convID, reqID, fpVer string, fail bool) string {
	p0 := make([]interface{}, 46)
	p0[1] = []interface{}{text}
	if reason != "" {
		p0[37] = []interface{}{[]interface{}{reason}}
	}
	// 供 upstreamModelRe（"hex",null,null,"name"）匹配：inner[4][0][45]
	hx := hexID
	if len(hx) != 16 {
		hx = "0000000000000000"
	}
	p0[45] = []interface{}{hx, nil, nil, model}
	inner := make([]interface{}, 50)
	// parseConvIDs 从 inner[1] 取 [cid, rid]、inner[26] 取 tok26；用 tok26 槽位携带 fpHistoryVersion，
	// 多轮 conv 结构原样复用。
	inner[1] = []interface{}{convID, reqID}
	inner[26] = fpVer
	inner[4] = []interface{}{p0}
	if fail {
		inner[31] = true
	}
	ib, _ := json.Marshal(inner)
	line, _ := json.Marshal([]interface{}{[]interface{}{"wrb.fr", nil, string(ib)}})
	return string(line)
}

var gqCaps = []interface{}{"AST", "SIMPLIFIED_CONVERSATION_TURN_CONTRACT", "MULTI_MODE_PICKER", "IN_CHAT_PROMO_INLINE", "IN_CHAT_PROMO_OVERLAY", "IN_CHAT_PROMO_MODAL", "REMY_CONFIRMATION_BOOKING_CARD"}

type gqAttachment struct {
	Name string `json:"name"`
	Blob gqBlob `json:"blob"`
}

type gqBlob struct {
	FileType string `json:"fileType"`
	MimeType string `json:"mimeType"`
	BlobID   string `json:"blobId"`
	CacheKey string `json:"cacheKey"`
}

func gqRequestTemplate(p gqTurnParams, text, turnID string, forInitial bool) map[string]interface{} {
	m := map[string]interface{}{
		"interfaceLocale":            map[string]interface{}{"languageCode": "en"},
		"enableTokenStreaming":       true,
		"disableQuiz":                false,
		"clientCapabilities":         gqCaps,
		"requestedModeId":            p.HexID,
		"requestedModeCategory":      p.cat(),
		"requestedThinkingLevel":     p.thinkLevel(),
		"smartModelSelectionEnabled": p.Smart,
		"memoryOptions":              map[string]interface{}{"retrievalMode": "RETRIEVAL_MODE_ENABLED"},
		"clientTheme":                "CLIENT_THEME_LIGHT",
		"uiProperties":               map[string]interface{}{"darkModeEnabled": false},
		"query":                      map[string]interface{}{"text": text, "isZeroStatePrompt": false},
		"identifiers":                map[string]interface{}{},
		"clientTurnId":               turnID,
	}
	if !forInitial {
		m["isPersonalContextDisabled"] = false
	}
	if !forInitial && len(p.Attachments) > 0 {
		m["query"].(map[string]interface{})["attachments"] = p.Attachments
	}
	if p.ConvID != "" {
		m["conversationContinuationIdentifiers"] = map[string]interface{}{
			"conversationId":   p.ConvID,
			"fpHistoryVersion": p.FpVer,
		}
	}
	return m
}

func (p gqTurnParams) cat() string {
	switch p.Mode {
	case 1:
		return "MODE_CATEGORY_FAST"
	case 8:
		return "MODE_CATEGORY_PRO"
	default:
		return "MODE_CATEGORY_PRO"
	}
}

func (p gqTurnParams) thinkLevel() string {
	if p.ThinkLevel != "" {
		return p.ThinkLevel
	}
	return "THINKING_LEVEL_STANDARD"
}

// gqThinkLevel 把老协议的思考线值（1 普通 / 2 扩展 / 4 中档）映射到 GraphQL 的思考档枚举。
func gqThinkLevel(tw int) string {
	switch tw {
	case 2:
		return "THINKING_LEVEL_EXTENDED"
	case 4:
		return "THINKING_LEVEL_MEDIUM"
	default:
		return "THINKING_LEVEL_STANDARD"
	}
}

// doGraphQLRequest 发一次 GraphQL 生成，返回与老 doGeminiRequest 对齐的结果。
// lineCB 每收到一帧（老 wrb.fr 行）调用一次；lineCB 返回错误（如 strict_model 降级、出错话术）则中断并返回该错误。
// gqFirstTextTimeout 是 GraphQL 发出 prompt 后等「首段正文」的最长秒数。部分号 Neon 额度耗尽时
// 上游只回 ROUTED 然后一直挂，与其等满总超时（180s）不如尽快判失败并冷却/降级（见 doGraphQLRequest）。
func gqFirstTextTimeout() time.Duration {
	sec := rtCfg().GraphQLFirstTextSec
	if sec <= 0 {
		return 0
	}
	return time.Duration(sec) * time.Second
}

func doGraphQLRequest(p gqTurnParams, onLine func(string) error) (int, []byte, int64, []string, error) {
	startAt := time.Now()
	tok, err := gqPageTokens(p.Cookie, p.AuthUser, p.ProxyURL)
	if err != nil {
		return 0, nil, 0, nil, err
	}
	timeout := time.Duration(rtCfg().RequestTimeout) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	hc := gqHTTPClient(p.ProxyURL)
	sapisid := p.SAPISID
	if sapisid == "" {
		sapisid = extractSAPISID(p.Cookie)
	}
	headers := "Authorization:" + gqSAPISIDHash(sapisid) + "\r\nX-Goog-AuthUser:" + strconv.Itoa(p.AuthUser) +
		"\r\nX-Goog-Api-Key:" + tok.apiKey + "\r\nX-Server-Token:" + tok.serverToken + "\r\n"

	var setCookie []string
	var scMu sync.Mutex
	keepSC := func(sc []string) {
		if len(sc) == 0 {
			return
		}
		scMu.Lock()
		setCookie = append(setCookie, sc...)
		scMu.Unlock()
	}

	// 1) 握手
	rid := int64(10000 + rand.Intn(80000))
	hsURL := fmt.Sprintf("%s?VER=8&$httpHeaders=%s&RID=%d&CVER=22&X-HTTP-Session-Id=gsessionid&zx=%s&t=1",
		gqEndpoint, url.QueryEscape(headers), rid, gqZX())
	rid++
	hsResp, err := gqDo(ctx, hc, "POST", hsURL, "headers="+url.QueryEscape(headers)+"&count=0", p.Cookie)
	if err != nil {
		return 0, nil, 0, nil, err
	}
	keepSC(hsResp.Header.Values("Set-Cookie"))
	hsBody, _ := io.ReadAll(io.LimitReader(hsResp.Body, 1<<20))
	hsResp.Body.Close()
	if hsResp.StatusCode != 200 {
		return hsResp.StatusCode, hsBody, 0, setCookie, nil
	}
	var sid string
	_ = func() error {
		dec := json.NewDecoder(bytes.NewReader(hsBody))
		for {
			var n json.Number
			if dec.Decode(&n) != nil {
				break
			}
			var frame []json.RawMessage
			if dec.Decode(&frame) != nil {
				break
			}
			for _, it := range frame {
				var pair []json.RawMessage
				if json.Unmarshal(it, &pair) == nil && len(pair) >= 2 {
					var inner []json.RawMessage
					if json.Unmarshal(pair[1], &inner) == nil && len(inner) >= 2 {
						var tag, s string
						json.Unmarshal(inner[0], &tag)
						json.Unmarshal(inner[1], &s)
						if tag == "c" {
							sid = s
						}
					}
				}
			}
		}
		return nil
	}()
	gsid := hsResp.Header.Get("X-HTTP-Session-Id")
	if sid == "" || gsid == "" {
		return 502, []byte("graphql handshake missing session"), 0, setCookie, nil
	}
	sess := "gsessionid=" + url.QueryEscape(gsid) + "&SID=" + url.QueryEscape(sid)

	// 2) 下行长轮询 goroutine（服务端关流就带 AID 重连，直到 ctx 结束或收到结束标记）
	var lastID atomic.Int64
	type item struct {
		id      int64
		payload json.RawMessage
	}
	events := make(chan item, 256)
	getReady := make(chan struct{})
	getErr := make(chan error, 1)
	var readyOnce sync.Once
	stopDown := make(chan struct{})
	go func() {
		defer close(events)
		for ctx.Err() == nil {
			gURL := fmt.Sprintf("%s?%s&VER=8&$httpHeaders=%s&RID=rpc&AID=%d&CI=0&TYPE=xmlhttp&zx=%s&t=1",
				gqEndpoint, sess, url.QueryEscape(headers), lastID.Load(), gqZX())
			g, err := gqDo(ctx, hc, "GET", gURL, "", p.Cookie)
			if err != nil {
				if ctx.Err() == nil {
					select {
					case getErr <- err:
					case <-stopDown:
					}
				}
				return
			}
			keepSC(g.Header.Values("Set-Cookie"))
			if g.StatusCode != 200 {
				g.Body.Close()
				if ctx.Err() == nil {
					select {
					case getErr <- fmt.Errorf("graphql 下行 HTTP %d", g.StatusCode):
					case <-stopDown:
					}
				}
				return
			}
			readyOnce.Do(func() { close(getReady) })
			ended := false
			rerr := gqReadFrames(g.Body, func(id int64, payload json.RawMessage) bool {
				if id > lastID.Load() {
					lastID.Store(id)
				}
				select {
				case events <- item{id, payload}:
				case <-ctx.Done():
					return false
				}
				return true
			})
			g.Body.Close()
			_ = ended
			if ctx.Err() != nil {
				return
			}
			if rerr != nil {
				select {
				case getErr <- rerr:
				case <-stopDown:
				}
				return
			}
		}
	}()
	defer close(stopDown)

	// 3) 上行
	post := func(ofs int, data interface{}) error {
		j, err := json.Marshal(data)
		if err != nil {
			return err
		}
		n := rid
		rid++
		pURL := fmt.Sprintf("%s?VER=8&%s&RID=%d&AID=%d&zx=%s&t=1", gqEndpoint, sess, n, lastID.Load(), gqZX())
		body := fmt.Sprintf("count=1&ofs=%d&req0___data__=%s", ofs, url.QueryEscape(string(j)))
		resp, err := gqDo(ctx, hc, "POST", pURL, body, p.Cookie)
		if err != nil {
			return err
		}
		keepSC(resp.Header.Values("Set-Cookie"))
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("graphql ofs=%d HTTP %d: %s", ofs, resp.StatusCode, truncate(string(b), 160))
		}
		return nil
	}

	select {
	case <-getReady:
	case e := <-getErr:
		return 0, nil, 0, setCookie, e
	case <-ctx.Done():
		return 0, nil, 0, setCookie, fmt.Errorf("graphql 下行没建立: %w", ctx.Err())
	}

	turnIdx := p.TurnIdx
	if turnIdx <= 0 {
		turnIdx = 1
	}
	docID := uuidNew()
	attemptID := uuidNew()
	turnID := fmt.Sprintf("client:chat:[\"document-%s\",\"attempt\",\"%s\",\"%d\"]", docID, attemptID, turnIdx)

	initTemplate := gqRequestTemplate(p, "", turnID, true)
	initReq := map[string]interface{}{
		"sessionRequest": map[string]interface{}{
			"initialRequest": map[string]interface{}{
				"clientSessionTimeUsec": "0",
				"clientMetadata": map[string]interface{}{
					"locale": "en", "requestSource": 1, "modeId": p.HexID, "turnId": turnID,
				},
				"sessionStart": map[string]interface{}{
					"bard": map[string]interface{}{
						"requestTemplate": initTemplate,
						"interactionMode": "BARD_INTERACTION_MODE_CLASSIC",
					},
				},
			},
		},
	}
	if err := post(0, initReq); err != nil {
		return 0, nil, 0, setCookie, err
	}

	// 等 initialRequest 的服务端确认（initialResponse）再发正文：实测不等确认抢发在续接轮会
	// 时序竞争导致上游不产出（卡到首字超时）。通常 150~250ms 就到，超 2s 兜底照发。
	initAckDeadline := time.After(2 * time.Second)
waitAck:
	for {
		select {
		case it, ok := <-events:
			if !ok {
				return 0, nil, 0, setCookie, errors.New("graphql 下行在 initialRequest 后关闭")
			}
			ps := string(it.payload)
			if strings.Contains(ps, "initialResponse") {
				break waitAck
			}
			if strings.Contains(ps, `"__sm__"`) {
				if e := wcParseStatus(it.payload); e != nil {
					return e.httpStatus(), []byte(e.Error()), 0, setCookie, nil
				}
			}
		case <-initAckDeadline:
			break waitAck
		case <-ctx.Done():
			return 0, nil, 0, setCookie, fmt.Errorf("graphql 等待会话确认超时: %w", ctx.Err())
		}
	}

	tmpl := gqRequestTemplate(p, p.Prompt, turnID, false)
	vars := map[string]interface{}{
		"input": map[string]interface{}{
			"request":      tmpl,
			"clientTurnId": turnID,
		},
		"isAgentDirectMessage":       false,
		"includeClientMutatingOps":   false,
		"includeTurnDebugInfo":       false,
		"includeDebugResponseProtos": false,
	}
	vj, _ := json.Marshal(vars)
	startReq := map[string]interface{}{
		"start": map[string]interface{}{
			"subscriptionId":    "1",
			"persistedQueryId":  "2/WlDwdNFhy/DgMRKj1eT1RjHBBNKQqOyl7NHSLhXlbuU=",
			"operationName":     "graphqlSubscriptionChatTransportSubscription",
			"variablesJson":     string(vj),
		},
	}
	if err := post(1, startReq); err != nil {
		return 0, nil, 0, setCookie, err
	}

	// 4) 收下行帧并转成老 wrb.fr 行
	var raw strings.Builder
	var ttfb int64 = -1
	lastText := ""
	lastReason := ""
	graphConvID := ""
	graphFP := ""
	graphReqID := ""
	firstLimit := gqFirstTextTimeout()
	tFirst := time.NewTimer(time.Hour)
	if firstLimit > 0 {
		tFirst = time.NewTimer(firstLimit)
	}
	defer tFirst.Stop()
	for {
		select {
		case it, ok := <-events:
			if !ok {
				if lastText != "" {
					return 200, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, nil
				}
				if e := <-getErr; e != nil {
					return 0, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, e
				}
				if ctx.Err() != nil {
					return 0, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, fmt.Errorf("graphql 超时（%s）: %w", timeout, errUpstreamTimeout)
				}
				return 200, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, nil
			}
			ps := strings.TrimSpace(string(it.payload))
			if strings.HasPrefix(ps, "{") || ps == `["noop"]` || ps == `["close"]` {
				if strings.HasPrefix(ps, "{") {
					if e := wcParseStatus(it.payload); e != nil {
						return e.httpStatus(), []byte(e.Error()), ttfbOrValue(ttfb, startAt), setCookie, nil
					}
				}
				continue
			}
			var items []map[string]json.RawMessage
			if json.Unmarshal(it.payload, &items) != nil {
				continue
			}
			for _, m := range items {
				// GraphQL subscription 事件带 subscriptionId
				if _, ok := m["subscriptionId"]; !ok {
					continue
				}
				if _, ok := m["complete"]; ok {
					return 200, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, nil
				}
				evRaw, hasEv := m["event"]
				if !hasEv {
					continue
				}
				var evObj map[string]json.RawMessage
				if json.Unmarshal(evRaw, &evObj) != nil {
					continue
				}
				pjRaw, ok := evObj["payloadJson"]
				if !ok {
					continue
				}
				var pjStr string
				if json.Unmarshal(pjRaw, &pjStr) != nil {
					continue
				}
				fi, ok := gqParseGeneratePayload(pjStr)
				if !ok {
					continue
				}
				if fi.convID != "" {
					graphConvID = fi.convID
					gqRememberConv(fi.convID)
				}
				if fi.fpVer != "" {
					graphFP = fi.fpVer
				}
				if graphReqID == "" {
					graphReqID = strings.TrimPrefix(fiReqIDFromPayload(pjStr), "")
				}
				if fi.errMsg != "" {
					return 502, []byte("graphql generate error: " + truncate(fi.errMsg, 200)), ttfbOrValue(ttfb, startAt), setCookie, nil
				}
				isFail := fi.failed || (fi.phase == "COMPLETED" && gqIsFailureText(fi.text, fi.phase))
				if isFail {
					logf("[graphql] 上游失败话术/responseFailed（phase=%s text=%q），标记失败供重试", fi.phase, truncate(fi.text, 80))
				}
				// 正文用累积全文，只在与上次不同时发一帧（保持文本帧增量语义）
				if fi.text != "" && fi.text != lastText {
					lastText = fi.text
					if ttfb < 0 {
						ttfb = time.Since(startAt).Milliseconds()
					}
					model := fi.model
					hexID := p.HexID
					line := gqWrapLegacyLine(fi.text, "", model, hexID, graphConvID, graphReqID, graphFP, isFail)
					raw.WriteString(line)
					raw.WriteByte('\n')
					if onLine != nil {
						if err := onLine(line); err != nil {
							return 200, []byte(raw.String()), ttfb, setCookie, err
						}
					}
				}
				if fi.reason != "" && fi.reason != lastReason {
					lastReason = fi.reason
					if ttfb < 0 {
						ttfb = time.Since(startAt).Milliseconds()
					}
					line := gqWrapLegacyLine("", fi.reason, fi.model, p.HexID, graphConvID, graphReqID, graphFP, false)
					raw.WriteString(line)
					raw.WriteByte('\n')
					if onLine != nil {
						if err := onLine(line); err != nil {
							return 200, []byte(raw.String()), ttfb, setCookie, err
						}
					}
				}
				if fi.phase == "COMPLETED" {
					return 200, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, nil
				}
			}
		case e := <-getErr:
			if lastText != "" {
				return 200, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, nil
			}
			return 0, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, e
		case <-tFirst.C:
			// 已吐过正文就不掐；只在还没出正文时判定上游卡住（额度/挂起）。
			if lastText == "" {
				return 0, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie,
					&GraphQLStuckError{AccountID: p.AccountID}
			}
		case <-ctx.Done():
			return 0, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie, fmt.Errorf("graphql 超时（%s）: %w", timeout, errUpstreamTimeout)
		}
	}
}

func ttfbOrValue(v int64, start time.Time) int64 {
	if v >= 0 {
		return v
	}
	return time.Since(start).Milliseconds()
}

func fiReqIDFromPayload(pjStr string) string {
	var pj map[string]interface{}
	if json.Unmarshal([]byte(pjStr), &pj) != nil {
		return ""
	}
	data, _ := pj["data"].(map[string]interface{})
	if data == nil {
		return ""
	}
	gen, _ := data["generate"].(map[string]interface{})
	if gen == nil {
		return ""
	}
	s, _ := gen["requestId"].(string)
	return s
}

func uuidNew() string {
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", rand.Uint32(), rand.Intn(65536), rand.Intn(65536), rand.Intn(65536), rand.Int63()&0xffffffffffff)
}


// GraphQLStuckError 表示 GraphQL 请求发出后长时间只路由不出正文（多为该模型额度见底/挂起）。
type GraphQLStuckError struct {
	AccountID int64
}

func (e *GraphQLStuckError) Error() string {
	return fmt.Sprintf("graphql 超过 %s 未产出正文（上游挂起）", gqFirstTextTimeout())
}
