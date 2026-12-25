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
	"os"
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

var gqLogSeq atomic.Int64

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
		return fetchPageTokensFn(cookie, authuser, proxyURL)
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
	Prompt           string
	AccountID        int64
	Attachments      []gqAttachment
	BotguardResponse string
	BotguardSalt     string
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


func gqDebugDescribePayload(pjStr string) string {
	var pj map[string]interface{}
	if json.Unmarshal([]byte(pjStr), &pj) != nil {
		return "bad-json"
	}
	data, _ := pj["data"].(map[string]interface{})
	gen, _ := data["generate"].(map[string]interface{})
	if gen == nil {
		keys := []string{}
		for k := range pj { keys = append(keys, k) }
		for k := range data { keys = append(keys, "data."+k) }
		b, _ := json.Marshal(pj)
		return fmt.Sprintf("non-generate keys=%v raw=%s", keys, truncate(string(b), 300))
	}
	phase, _ := gen["phase"].(string)
	out := fmt.Sprintf("phase=%s", phase)
	if turn, ok := gen["turn"].(map[string]interface{}); ok {
		if resp, ok := turn["response"].(map[string]interface{}); ok {
			rk := []string{}
			for k := range resp { rk = append(rk, k) }
			out += fmt.Sprintf(" respKeys=%v", rk)
			if mrs, ok := resp["modelResponses"].([]interface{}); ok && len(mrs) > 0 {
				if m0, ok := mrs[0].(map[string]interface{}); ok {
					mk := []string{}
					for k, v := range m0 {
						vb, _ := json.Marshal(v)
						mk = append(mk, fmt.Sprintf("%s(len=%d)", k, len(vb)))
					}
					out += fmt.Sprintf(" m0Keys=%v", mk)
				}
			}
		}
	}
	return out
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
	if p.BotguardResponse != "" {
		m["botguardResponse"] = p.BotguardResponse
		m["botguardSalt"] = p.BotguardSalt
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


var gqStallMu sync.Mutex

type gqStallRec struct {
	until time.Time
	n     int
}

var gqStallMap = map[string]gqStallRec{}

func gqStallKey(acctID int64, hex string) string { return fmt.Sprintf("%d|%s", acctID, hex) }

func gqMarkStall(acctID int64, hex string) {
	if acctID <= 0 {
		return
	}
	gqStallMu.Lock()
	defer gqStallMu.Unlock()
	k := gqStallKey(acctID, hex)
	r := gqStallMap[k]
	r.n++
	// 短时避让：30s 起，连续挂起翻倍到最多 3 分钟；成功一次立即清除，绝不长锁账号。
	sec := 30 * r.n
	if sec > 180 {
		sec = 180
	}
	r.until = time.Now().Add(time.Duration(sec) * time.Second)
	gqStallMap[k] = r
}

func gqClearStall(acctID int64, hex string) {
	if acctID <= 0 {
		return
	}
	gqStallMu.Lock()
	delete(gqStallMap, gqStallKey(acctID, hex))
	gqStallMu.Unlock()
}

// gqSkipStalled 叠加近期 GraphQL 挂起的号到排除集，但保证池里至少还剩一个未排除的启用号。
func gqSkipStalled(exclude map[int64]bool, hex string) map[int64]bool {
	gqStallMu.Lock()
	defer gqStallMu.Unlock()
	now := time.Now()
	cands := []int64{}
	for k, r := range gqStallMap {
		if r.until.Before(now) {
			continue
		}
		parts := strings.SplitN(k, "|", 2)
		if len(parts) != 2 || parts[1] != hex {
			continue
		}
		var id int64
		fmt.Sscanf(parts[0], "%d", &id)
		if id <= 0 || exclude[id] {
			continue
		}
		cands = append(cands, id)
	}
	if len(cands) == 0 {
		return exclude
	}
	// 计算启用的非排除号总数（不含本次要排除的），避免把可用号全排掉触发全池降级
	totalEnabled := 0
	for _, a := range accountList() {
		if a.Status == "enabled" {
			totalEnabled++
		}
	}
	out := make(map[int64]bool, len(exclude)+len(cands))
	for k, v := range exclude {
		out[k] = v
	}
	for _, id := range cands {
		if totalEnabled-len(out)-1 >= 1 {
			out[id] = true
		}
	}
	return out
}

// doGraphQLRequest 发一次 GraphQL 生成，返回与老 doGeminiRequest 对齐的结果。
// lineCB 每收到一帧（老 wrb.fr 行）调用一次；lineCB 返回错误（如 strict_model 降级、出错话术）则中断并返回该错误。
// gqFirstTextTimeout 是 GraphQL 发出 prompt 后等「首段正文」的最长秒数。部分号 Neon 额度耗尽时
// 上游只回 ROUTED 然后一直挂，与其等满总超时（180s）不如尽快判失败并冷却/降级（见 doGraphQLRequest）。
func gqFirstTextTimeout() time.Duration {
	sec := rtCfg().GraphQLFirstTextSec
	if sec <= 0 {
		return 45 * time.Second
	}
	return time.Duration(sec) * time.Second
}


var bgSidecarHTTP = &http.Client{
	Timeout: 3 * time.Second,
	Transport: &http.Transport{
		Proxy:               nil, // sidecar 在本机/网桥回环，绝不走代理
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     90 * time.Second,
	},
}

// fetchSidecarBotguard 向本机常驻 BotGuard sidecar 请求与当前 prompt 对应的新铸 token。
// 网页端每次发消息都会现场 attestTurn(queryText)，预铸且 queryText 不匹配的 token 容易被静默限速。
func fetchSidecarBotguard(rawURL, prompt string) (string, string, int64) {
	if rawURL == "" {
		return "", "", 0
	}
	t0 := time.Now()
	body, _ := json.Marshal(map[string]string{"text": prompt})
	req, err := http.NewRequest("POST", rawURL, bytes.NewReader(body))
	if err != nil {
		return "", "", 0
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := bgSidecarHTTP.Do(req)
	if err != nil {
		return "", "", time.Since(t0).Milliseconds()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return "", "", time.Since(t0).Milliseconds()
	}
	var r struct {
		Bg   string `json:"bg"`
		Salt string `json:"salt"`
	}
	if json.Unmarshal(b, &r) != nil || r.Bg == "" {
		return "", "", time.Since(t0).Milliseconds()
	}
	return r.Bg, r.Salt, time.Since(t0).Milliseconds()
}

// doGraphQLRequest 带首字竞速对冲：首请求超过 hedge_sec 未产出正文时并发起第二条全新会话，先出字者胜出。
func doGraphQLRequest(p gqTurnParams, onLine func(string) error) (int, []byte, int64, []string, error) {
	hedgeSec := rtCfg().GraphQLHedgeSec
	if hedgeSec <= 0 {
		return doGraphQLAttempt(context.Background(), p, onLine)
	}
	hedgeDelay := time.Duration(hedgeSec) * time.Second

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	type gqRes struct {
		st   int
		raw  []byte
		ttfb int64
		sc   []string
		err  error
	}

	var mu sync.Mutex
	winnerID := int32(0)

	runOne := func(id int32, ctx context.Context, otherCancel context.CancelFunc) <-chan gqRes {
		ch := make(chan gqRes, 1)
		go func() {
			var cb func(string) error
			if onLine != nil {
				cb = func(line string) error {
					mu.Lock()
					defer mu.Unlock()
					w := winnerID
					if w == 0 && line != "" {
						winnerID = id
						w = id
						otherCancel()
					}
					if w != id {
						return errors.New("hedge superseded")
					}
					return onLine(line)
				}
			}
			st, raw, ttfb, sc, err := doGraphQLAttempt(ctx, p, cb)
			if err == nil && len(raw) > 0 {
				mu.Lock()
				if winnerID == 0 {
					winnerID = id
					otherCancel()
				}
				mu.Unlock()
			}
			ch <- gqRes{st, raw, ttfb, sc, err}
		}()
		return ch
	}

	ch1 := runOne(1, ctx1, cancel2)
	var ch2 <-chan gqRes
	secondStarted := false
	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()
	tCh := timer.C

	var lastRes gqRes
	for ch1 != nil || ch2 != nil {
		select {
		case r := <-ch1:
			ch1 = nil
			lastRes = r
			mu.Lock()
			w := winnerID
			mu.Unlock()
			if w == 1 || (w == 0 && ch2 == nil && secondStarted) {
				return r.st, r.raw, r.ttfb, r.sc, r.err
			}
			if w == 0 && ch2 == nil && !secondStarted {
				// 1 在 hedge 计时前自己失败了：立即起 2 提前对冲
				secondStarted = true
				tCh = nil
				ch2 = runOne(2, ctx2, cancel1)
			}
		case r := <-ch2:
			ch2 = nil
			lastRes = r
			mu.Lock()
			w := winnerID
			mu.Unlock()
			if w == 2 {
				return r.st, r.raw, r.ttfb, r.sc, r.err
			}
			if w == 0 && ch1 == nil {
				return r.st, r.raw, r.ttfb, r.sc, r.err
			}
		case <-tCh:
			tCh = nil
			mu.Lock()
			w := winnerID
			mu.Unlock()
			if w == 0 && !secondStarted {
				secondStarted = true
				logf("[hedge] GraphQL 首字 %dms 未出，启动第二条并发对冲会话（authuser=%d）", hedgeSec*1000, p.AuthUser)
				ch2 = runOne(2, ctx2, cancel1)
			}
		}
	}
	return lastRes.st, lastRes.raw, lastRes.ttfb, lastRes.sc, lastRes.err
}

func doGraphQLAttempt(ctx context.Context, p gqTurnParams, onLine func(string) error) (int, []byte, int64, []string, error) {
	startAt := time.Now()
	bgSource := "preset"
	if p.BotguardResponse == "" {
		if u := rtCfg().BotguardSidecar; u != "" {
			var scMs int64
			p.BotguardResponse, p.BotguardSalt, scMs = fetchSidecarBotguard(u, p.Prompt)
			if p.BotguardResponse != "" {
				bgSource = fmt.Sprintf("sidecar(%dms)", scMs)
			}
		}
		if p.BotguardResponse == "" {
			p.BotguardResponse, p.BotguardSalt = pickBotguardToken()
			if p.BotguardResponse != "" {
				bgSource = "pool"
			} else {
				bgSource = "none"
			}
		}
	}
	tok, err := gqPageTokens(p.Cookie, p.AuthUser, p.ProxyURL)
	if err != nil {
		return 0, nil, 0, nil, err
	}
	timeout := time.Duration(rtCfg().RequestTimeout) * time.Second
	if timeout <= 0 {
		timeout = 180 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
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

	gqLogID := gqLogSeq.Add(1)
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
	logf("[graphql #%d] acct=%d hex=%s think=%s bg=%s 握手 %.0fms sid=%v gsid=%v", gqLogID, p.AuthUser, p.HexID, p.thinkLevel(), bgSource, float64(time.Since(startAt).Milliseconds()), sid != "", gsid != "")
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

	// initialRequest 和 start 各自使用一枚全新的 botguard token：init 模板 text 为空串，start 是真实 prompt，
	// 避免同一枚一次性 token 用两次（被当重放静默挂起）或 initialRequest 不带（降信任进慢车道）。
	pInit := p
	if u := rtCfg().BotguardSidecar; u != "" {
		if bgI, saltI, _ := fetchSidecarBotguard(u, ""); bgI != "" {
			pInit.BotguardResponse, pInit.BotguardSalt = bgI, saltI
		}
	}
	initTemplate := gqRequestTemplate(pInit, "", turnID, true)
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
		logf("[graphql #%d] ofs=0 err %v", gqLogID, err)
		return 0, nil, 0, setCookie, err
	}
	logf("[graphql #%d] ofs=0 已发（GET ready），等 initialResponse...", gqLogID)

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
				logf("[graphql #%d] 收到 initialResponse（+%dms）", gqLogID, time.Since(startAt).Milliseconds())
				break waitAck
			}
			if strings.Contains(ps, `"__sm__"`) {
				if e := wcParseStatus(it.payload); e != nil {
					return e.httpStatus(), []byte(e.Error()), 0, setCookie, nil
				}
			}
		case <-initAckDeadline:
			logf("[graphql #%d] 等 initialResponse 超时兜底发正文", gqLogID)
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
		logf("[graphql #%d] ofs=1 err %v", gqLogID, err)
		return 0, nil, 0, setCookie, err
	}
	logf("[graphql #%d] ofs=1 start 已发（prompt %d 字节），开始收帧", gqLogID, len(p.Prompt))

	// 4) 收下行帧并转成老 wrb.fr 行
	var raw strings.Builder
	var ttfb int64 = -1
	lastText := ""
	lastReason := ""
	graphConvID := ""
	graphFP := ""
	graphReqID := ""
	lastDbgPhase := ""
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
					if os.Getenv("GQ_DEBUG_FRAMES") != "" {
						logf("[graphql #%d DBG] unparsed: %s", gqLogID, truncate(pjStr, 300))
					}
					continue
				}
				if os.Getenv("GQ_DEBUG_FRAMES") != "" {
					if fi.text == "" || fi.phase != lastDbgPhase {
						logf("[graphql #%d DBG] +%dms phase=%s tlen=%d rlen=%d model=%s | %s", gqLogID, time.Since(startAt).Milliseconds(), fi.phase, len(fi.text), len(fi.reason), fi.model, gqDebugDescribePayload(pjStr))
						lastDbgPhase = fi.phase
					}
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
					gqClearStall(p.AccountID, p.HexID)
					logf("[graphql #%d] 完成（model=%s）：首字 %dms，总 %dms，正文 %d 字节，归因账号 authuser=%d", gqLogID, fi.model, ttfbOrValue(ttfb, startAt), time.Since(startAt).Milliseconds(), len(lastText), p.AuthUser)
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
				gqMarkStall(p.AccountID, p.HexID)
				logf("[graphql #%d] 首字超时（%s 无正文），判瞬时失败重试（acct 避让标记）", gqLogID, firstLimit)
				// 不当 ModelDowngradedError（那会触发 300 分钟模型冷却把全池锁死），按瞬时错误重试。
				return 0, []byte(raw.String()), ttfbOrValue(ttfb, startAt), setCookie,
					fmt.Errorf("%w: graphql 首字超过 %s 未产出，按瞬时抖动重试", errIdleTimeout, firstLimit)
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




func gqSkipStalledIfOn(exclude map[int64]bool, hex string) map[int64]bool {
	if !rtCfg().GraphQLAPI {
		return exclude
	}
	return gqSkipStalled(exclude, hex)
}


type bgTokenPair struct {
	Bg   string `json:"bg"`
	Salt string `json:"salt"`
}

var (
	bgTokMu    sync.Mutex
	bgTokList  []bgTokenPair
	bgTokIdx   int
	bgTokMod   time.Time
	bgTokLoaded bool
)

func loadBotguardTokens() []bgTokenPair {
	// 优先读运行时配置里的令牌 JSON；留空则读 /data/botguard_tokens.json（由 sidecar 定时刷新，mtime 未变时返回缓存列表）。
	raw := strings.TrimSpace(rtCfg().BotguardTokens)
	if raw != "" {
		var wrap struct {
			Tokens []bgTokenPair `json:"tokens"`
		}
		var list []bgTokenPair
		if json.Unmarshal([]byte(raw), &wrap) == nil && len(wrap.Tokens) > 0 {
			return wrap.Tokens
		}
		if json.Unmarshal([]byte(raw), &list) == nil && len(list) > 0 {
			return list
		}
		return nil
	}
	path := "/data/botguard_tokens.json"
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	bgTokMu.Lock()
	needReload := !bgTokLoaded || !fi.ModTime().Equal(bgTokMod)
	cached := bgTokList
	bgTokMu.Unlock()
	if !needReload {
		return cached
	}
	if b, err := os.ReadFile(path); err == nil {
		var wrap struct {
			Tokens []bgTokenPair `json:"tokens"`
		}
		if json.Unmarshal(b, &wrap) == nil && len(wrap.Tokens) > 0 {
			bgTokMu.Lock()
			bgTokList = wrap.Tokens
			bgTokMod = fi.ModTime()
			bgTokLoaded = true
			bgTokMu.Unlock()
			return wrap.Tokens
		}
	}
	return cached
}

var bgPickMu sync.Mutex

func pickBotguardToken() (string, string) {
	list := loadBotguardTokens()
	if len(list) == 0 {
		return "", ""
	}
	bgPickMu.Lock()
	defer bgPickMu.Unlock()
	t := list[bgTokIdx%len(list)]
	bgTokIdx++
	return t.Bg, t.Salt
}
