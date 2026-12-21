# Project Contract

## 目标

Deterministic 0-token control plane for multi-model delivery: policy-driven gates, self-verifying invariants, and monotonic ratchets.

## 不做的事

- No network calls inside gates or harnesses
- No LLM in the verification path

## 输入输出

```json
{
  "inputs": [
    "git diff",
    "RISK_POLICY.json",
    "FEATURE_MAP.json"
  ],
  "outputs": [
    "structured violations JSON",
    "rendered contract docs"
  ]
}
```

## 验收跑法

- (未声明 features)
