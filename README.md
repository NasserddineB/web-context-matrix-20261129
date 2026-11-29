# 1inch Android Web Context Matrix

Passive, production-app admission test for Android WebView bridge visibility.

The page records four delayed probes in each context:

1. GitHub Pages top frame;
2. ordinary cross-origin child frame;
3. cross-origin `sandbox="allow-scripts"` child frame.

It then records the actual wallet account and chain returned by the stock EVM provider. It does **not** request a signature or submit a transaction.

## Interpretation

| Observation | Conclusion |
|---|---|
| Top and sandboxed child expose `jsBridge.postEvmMessage` | The cross-frame candidate survives the admission gate; design a separate exact signing experiment. |
| Top and ordinary child expose it, but sandboxed child does not | Sandbox isolation blocks the proposed OpenSea-like path. |
| Only the top frame exposes it | Child-frame isolation blocks the candidate. |
| Top frame does not expose it | The production Web3 environment was not established; do not infer frame behavior. |

Runtime capture is append-only JSONL with SHA-256 request hashes and a chained record hash. Runtime evidence is intentionally excluded from the public source repository.
