package app

import (
	"errors"
	"testing"
)

func setModelFallbacks(t *testing.T, v string) {
	old := rtCfg()
	t.Cleanup(func() {
		rtMu.Lock()
		rtVal = old
		rtMu.Unlock()
	})
	rtMu.Lock()
	rtVal.ModelFallbacks = v
	rtMu.Unlock()
}

func TestValidateModelFallbacks(t *testing.T) {
	ok := []string{
		"",
		"gemini-4-neon=gemini-4-helium",
		"gemini-4-neon=gemini-4-hydrogen",
		" gemini-4-neon = gemini-4-helium , gemini-4-carbon=gemini-4-helium ",
	}
	for _, v := range ok {
		if err := validateModelFallbacks(v); err != nil {
			t.Errorf("%q should be valid: %v", v, err)
		}
	}
	bad := []string{
		"gemini-4-neon",
		"gemini-4-neon=",
		"=gemini-4-hydrogen",
		"gemini-4-neon=gemini-4-neon",
		"nope=gemini-4-hydrogen",
		"gemini-4-neon=nope",
		"gemini-4-neon=gemini-image",
		"gemini-4-neon=gemini-4-hydrogen,bad",
	}
	for _, v := range bad {
		if err := validateModelFallbacks(v); err == nil {
			t.Errorf("%q should be rejected", v)
		}
	}
}

func TestPruneModelFallbacks(t *testing.T) {
	c := RuntimeConfig{ModelFallbacks: "gemini-4-neon=gemini-4-hydrogen, nope=gemini-4-hydrogen, gemini-4-neon=gemini-image"}
	pruneModelFallbacks(&c)
	if c.ModelFallbacks != "gemini-4-neon=gemini-4-hydrogen" {
		t.Fatalf("got %q", c.ModelFallbacks)
	}
}

func TestModelFallbackFor(t *testing.T) {
	setModelFallbacks(t, "gemini-4-neon=gemini-4-helium")
	neon := Models["gemini-4-neon"]
	neon.Name = "gemini-4-neon"
	dg := &ModelDowngradedError{Requested: "4 Neon", Reported: "Helium", AccountID: 7}

	fb, ok := modelFallbackFor(neon, dg, &StreamResult{}, map[string]bool{})
	if !ok || fb.Name != "gemini-4-helium" || fb.Upstream != "Helium" {
		t.Fatalf("want helium fallback, got %+v ok=%v", fb, ok)
	}
	if _, ok := modelFallbackFor(neon, &ModelDowngradedError{Requested: "4 Neon", RetryAfter: 1}, &StreamResult{}, map[string]bool{}); !ok {
		t.Fatal("all-cooling downgrade should also fall back")
	}
	if _, ok := modelFallbackFor(neon, errors.New("network"), &StreamResult{}, map[string]bool{}); ok {
		t.Fatal("non-downgrade error must not fall back")
	}
	if _, ok := modelFallbackFor(neon, dg, &StreamResult{Emitted: "hi"}, map[string]bool{}); ok {
		t.Fatal("already emitted content must not fall back")
	}
	if _, ok := modelFallbackFor(neon, dg, &StreamResult{EmittedReasoning: "think"}, map[string]bool{}); ok {
		t.Fatal("already emitted reasoning must not fall back")
	}
	if _, ok := modelFallbackFor(neon, dg, &StreamResult{}, map[string]bool{"gemini-4-helium": true}); ok {
		t.Fatal("tried fallback must not repeat")
	}

	nt := Models["gemini-4-neon-thinking"]
	nt.Name = "gemini-4-neon-thinking"
	fb, ok = modelFallbackFor(nt, dg, &StreamResult{}, map[string]bool{})
	if !ok || fb.Name != "gemini-4-helium-thinking" {
		t.Fatalf("thinking fallback = %+v ok=%v", fb, ok)
	}

	other := Models["gemini-4-carbon"]
	other.Name = "gemini-4-carbon"
	if _, ok := modelFallbackFor(other, dg, &StreamResult{}, map[string]bool{}); ok {
		t.Fatal("unconfigured model must not fall back")
	}

	// 旧 ID gemini-4-hydrogen 仍可作为降级目标（兼容老配置）。
	setModelFallbacks(t, "gemini-4-neon=gemini-4-hydrogen")
	fb, ok = modelFallbackFor(neon, dg, &StreamResult{}, map[string]bool{})
	if !ok || fb.Name != "gemini-4-hydrogen" || fb.Upstream != "Helium" {
		t.Fatalf("legacy hydrogen fallback = %+v ok=%v", fb, ok)
	}
}

func TestCallGeminiFallsBackOnDowngrade(t *testing.T) {
	setModelFallbacks(t, "gemini-4-neon=gemini-4-helium")
	oldGen := generateWithFiles
	t.Cleanup(func() { generateWithFiles = oldGen })
	var names []string
	generateWithFiles = func(prompt, latest string, mc ModelConfig, pending []pendingUpload,
		onDelta, onReasoning func(string)) (*StreamResult, error) {
		names = append(names, mc.Name)
		if mc.Name == "gemini-4-neon" {
			return &StreamResult{AccountID: 7, ProxyID: 3},
				&ModelDowngradedError{Requested: "4 Neon", Reported: "Helium", AccountID: 7}
		}
		return &StreamResult{Raw: conversationTestRaw(t, "pong"), UpstreamModel: "Helium"}, nil
	}
	mc := Models["gemini-4-neon"]
	mc.Name = "gemini-4-neon"
	text, calls, res, err := callGemini("hi", "hi", mc, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("fallback should succeed: %v", err)
	}
	if text != "pong" || len(calls) != 0 {
		t.Fatalf("text=%q calls=%v", text, calls)
	}
	if len(names) != 2 || names[0] != "gemini-4-neon" || names[1] != "gemini-4-helium" {
		t.Fatalf("calls = %v", names)
	}
	if res == nil || res.UpstreamModel != "Helium" {
		t.Fatalf("result should come from fallback: %+v", res)
	}
}

func TestCallGeminiNoFallbackWhenUnconfigured(t *testing.T) {
	setModelFallbacks(t, "")
	oldGen := generateWithFiles
	t.Cleanup(func() { generateWithFiles = oldGen })
	generateWithFiles = func(prompt, latest string, mc ModelConfig, pending []pendingUpload,
		onDelta, onReasoning func(string)) (*StreamResult, error) {
		return &StreamResult{}, &ModelDowngradedError{Requested: "4 Neon", Reported: "Helium"}
	}
	mc := Models["gemini-4-neon"]
	mc.Name = "gemini-4-neon"
	_, _, _, err := callGemini("hi", "hi", mc, nil, nil, nil, nil)
	var mde *ModelDowngradedError
	if !errors.As(err, &mde) {
		t.Fatalf("want ModelDowngradedError, got %v", err)
	}
}

func TestCallGeminiConvFallsBackOnDowngrade(t *testing.T) {
	resetConversationTestState(t)
	setModelFallbacks(t, "gemini-4-neon=gemini-4-helium")
	var names []string
	stubConversationTestTurn(t, func(prompt string, mc ModelConfig, st *convState) (*StreamResult, error) {
		names = append(names, mc.Name)
		if mc.Name == "gemini-4-neon" {
			return &StreamResult{}, &ModelDowngradedError{Requested: "4 Neon", Reported: "Helium"}
		}
		st.turn++
		return &StreamResult{Raw: conversationTestRaw(t, "pong"), UpstreamModel: "Helium"}, nil
	})
	msgs := []map[string]interface{}{{"role": "user", "content": "hi"}}
	mc := Models["gemini-4-neon"]
	mc.Name = "gemini-4-neon"
	text, _, _, err := callGeminiConv(msgs, mc, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("fallback should succeed: %v", err)
	}
	if text != "pong" {
		t.Fatalf("text=%q", text)
	}
	if len(names) != 2 || names[0] != "gemini-4-neon" || names[1] != "gemini-4-helium" {
		t.Fatalf("calls = %v", names)
	}
}
