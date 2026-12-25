package app

import (
	"strings"
	"testing"
)

func TestGQWrapLegacyLineRoundTrip(t *testing.T) {
	text := "量子纠缠是指两个或多个粒子形成的整体状态无法分解为各粒子单独状态的性质，即使彼此相距很远也是如此。"
	line := gqWrapLegacyLine(text, "", "Helium", "56fdd199312815e2", "c_abc123", "r_1", "FPver", false)
	if len(line) < 200 {
		t.Fatalf("line too short for textsInLine guard: %d", len(line))
	}
	raw := line + "\n"
	if got := extractResponseText(raw); got != text {
		t.Fatalf("extractResponseText = %q, want %q", got, text)
	}
	if got := extractUpstreamModel(raw); got != "Helium" {
		t.Fatalf("extractUpstreamModel = %q", got)
	}
	if !hasContentFrame(raw) {
		t.Fatal("hasContentFrame false")
	}
	if cid, _, _, fp := parseConvIDs(raw); cid != "c_abc123" || fp != "FPver" {
		t.Fatalf("parseConvIDs cid=%q fp=%q", cid, fp)
	}
	// reasoning
	rline := gqWrapLegacyLine("", "思考过程：先分析条件，再推导结论。这里是一段足够长的思考内容以便通过长度检查。", "Helium High", "56fdd199312815e2", "c_1", "r_1", "", false)
	if got := reasoningInLine(rline); got == "" {
		t.Fatal("reasoningInLine empty")
	}
	// short text must still pass the >=200 byte guard
	shortLine := gqWrapLegacyLine("ok", "", "Helium", "56fdd199312815e2", "", "", "", false)
	if got := extractResponseText(shortLine); got != "ok" {
		t.Fatalf("short line text = %q (len %d)", got, len(shortLine))
	}
}

func TestGQParseGeneratePayload(t *testing.T) {
	pj := `{
  "data": {
    "generate": {
      "phase": "COMPLETED",
      "conversationId": "c_4fc277e0dc07ac3f",
      "requestId": "r_132986e2a341f2af",
      "sequenceNumber": 8.0,
      "error": null,
      "conversationContinuationIdentifiers": {"conversationId": "c_4fc277e0dc07ac3f", "fpHistoryVersion": "AwAAA"},
      "turn": {
        "response": {
          "modelAttributionName": "Helium",
          "modelResponses": [{
            "responseId": "rc_1",
            "textResponse": {"text": "答案是42。"},
            "thoughts": {"thoughtSteps": []}
          }],
          "thinkingLevel": "THINKING_LEVEL_STANDARD"
        }
      }
    }
  }
}`
	fi, ok := gqParseGeneratePayload(pj)
	if !ok {
		t.Fatal("parse failed")
	}
	if fi.text != "答案是42。" || fi.model != "Helium" || fi.phase != "COMPLETED" ||
		fi.convID != "c_4fc277e0dc07ac3f" || fi.fpVer != "AwAAA" {
		t.Fatalf("unexpected fi: %+v", fi)
	}
}

func TestGQThinkLevelAndCat(t *testing.T) {
	if gqThinkLevel(1) != "THINKING_LEVEL_STANDARD" || gqThinkLevel(2) != "THINKING_LEVEL_EXTENDED" || gqThinkLevel(4) != "THINKING_LEVEL_MEDIUM" {
		t.Fatal("thinkLevel mapping wrong")
	}
	p := gqTurnParams{Mode: 1}
	if p.cat() != "MODE_CATEGORY_FAST" {
		t.Fatalf("cat for mode1 = %s", p.cat())
	}
	p2 := gqTurnParams{Mode: 3}
	if p2.cat() != "MODE_CATEGORY_PRO" {
		t.Fatalf("cat for mode3 = %s", p2.cat())
	}
	// template carries continuation identifiers
	p3 := gqTurnParams{HexID: "56fdd199312815e2", Mode: 1, ConvID: "c_1", FpVer: "fp1"}
	m := gqRequestTemplate(p3, "hi", "tid", false)
	cc, ok := m["conversationContinuationIdentifiers"].(map[string]interface{})
	if !ok || cc["conversationId"] != "c_1" || cc["fpHistoryVersion"] != "fp1" {
		t.Fatalf("continuation identifiers = %v", m["conversationContinuationIdentifiers"])
	}
	_ = strings.TrimSpace("")
}
