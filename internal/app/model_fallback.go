package app

// 模型降级链（model_fallbacks）：strict_model 开着时，请求的模型被上游静默降级
// （*ModelDowngradedError：这一档额度用完，或者全池都在冷却）默认直接回 429。
// 配了 model_fallbacks 之后，自动改用配置里的下一个模型重发：
//
//	gemini-4-neon=gemini-4-hydrogen
//
// 多个用逗号分隔，可以链式（A=B,B=C）。键和值都用 Models 里的模型名（基础名，
// 不带 -thinking 后缀）；请求的是思考档（-thinking / -thinking-medium）时自动换成
// 降级模型对应的思考档（如果存在）。
//
// 只在还没往客户端吐过内容时才换（流式也一样），避免客户端收到两个模型拼起来的回答。

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// parseModelFallbacks 把 model_fallbacks 解析成 from->to 映射；格式不对的项忽略。
func parseModelFallbacks(s string) map[string]string {
	out := map[string]string{}
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		from, to, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		from, to = strings.TrimSpace(from), strings.TrimSpace(to)
		if from == "" || to == "" || from == to {
			continue
		}
		out[from] = to
	}
	return out
}

// modelFallbackModel 查模型表，限制为可用文本模型（不走 resolveModel：池里没号时
// 要登录的模型会被 resolveModel 拒绝，校验/加载时不该因此丢掉配置）。
func modelFallbackModel(name string) (ModelConfig, error) {
	mc, ok := Models[name]
	switch {
	case !ok:
		return ModelConfig{}, fmt.Errorf("unknown model %s", name)
	case mc.Retired != "":
		return ModelConfig{}, fmt.Errorf("%s is retired", name)
	case mc.Tool != 0:
		return ModelConfig{}, fmt.Errorf("%s is not a text model", name)
	}
	mc.Name = name
	return mc, nil
}

func validateModelFallbacks(s string) error {
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		from, to, ok := strings.Cut(item, "=")
		from, to = strings.TrimSpace(from), strings.TrimSpace(to)
		if !ok || from == "" || to == "" {
			return fmt.Errorf("model_fallbacks: 每项要写成 模型=降级模型（%q 不对）", item)
		}
		if from == to {
			return fmt.Errorf("model_fallbacks: %s 不能指向自己", from)
		}
		if _, err := modelFallbackModel(from); err != nil {
			return fmt.Errorf("model_fallbacks: %v", err)
		}
		if _, err := modelFallbackModel(to); err != nil {
			return fmt.Errorf("model_fallbacks: %v", err)
		}
	}
	return nil
}

// pruneModelFallbacks 启动时去掉引用了不存在 / 已下线 / 非文本模型的项，免得一条旧配置
// 让整份面板配置校验失败被丢掉。写 stderr 不走 logf，理由同 pruneImageFallbackModels。
func pruneModelFallbacks(c *RuntimeConfig) {
	var keep []string
	for _, item := range strings.Split(c.ModelFallbacks, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		from, to, ok := strings.Cut(item, "=")
		from, to = strings.TrimSpace(from), strings.TrimSpace(to)
		if !ok || from == "" || to == "" || from == to {
			fmt.Fprintf(os.Stderr, "[config] model_fallbacks 去掉 %q：格式不对\n", item)
			continue
		}
		if _, err := modelFallbackModel(from); err != nil {
			fmt.Fprintf(os.Stderr, "[config] model_fallbacks 去掉 %q：%v\n", item, err)
			continue
		}
		if _, err := modelFallbackModel(to); err != nil {
			fmt.Fprintf(os.Stderr, "[config] model_fallbacks 去掉 %q：%v\n", item, err)
			continue
		}
		keep = append(keep, from+"="+to)
	}
	c.ModelFallbacks = strings.Join(keep, ",")
}

// baseModelName 去掉思考档后缀（-thinking / -thinking-medium），拿基础模型名。
func baseModelName(name string) string {
	for _, suffix := range []string{"-thinking-medium", "-thinking"} {
		if strings.HasSuffix(name, suffix) {
			return strings.TrimSuffix(name, suffix)
		}
	}
	return name
}

// modelFallbackFor 查 mc 的降级模型。触发条件：错误是 *ModelDowngradedError、还没往
// 客户端吐过内容、配置里有对应的降级项、降级模型没试过。
func modelFallbackFor(mc ModelConfig, err error, res *StreamResult, tried map[string]bool) (ModelConfig, bool) {
	var mde *ModelDowngradedError
	if !errors.As(err, &mde) || mc.Name == "" {
		return ModelConfig{}, false
	}
	if res != nil && (res.Emitted != "" || res.EmittedReasoning != "") {
		return ModelConfig{}, false
	}
	table := parseModelFallbacks(rtCfg().ModelFallbacks)
	if len(table) == 0 {
		return ModelConfig{}, false
	}
	target, ok := table[mc.Name]
	if !ok {
		base := baseModelName(mc.Name)
		to, ok2 := table[base]
		if !ok2 {
			return ModelConfig{}, false
		}
		target = to
		// 请求的是思考档且降级模型有同后缀的模型：保留思考档。
		if suffix := strings.TrimPrefix(mc.Name, base); suffix != "" {
			if _, exists := Models[to+suffix]; exists {
				target = to + suffix
			}
		}
	}
	if target == mc.Name || tried[target] {
		return ModelConfig{}, false
	}
	fb, ferr := modelFallbackModel(target)
	if ferr != nil {
		return ModelConfig{}, false
	}
	fb.PinAccountID = mc.PinAccountID
	return fb, true
}
