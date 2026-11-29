# 1inch Android Web Context Matrix

Passive production-app admission test for Android WebView bridge visibility.

The page records four delayed probes in each context:

1. GitHub Pages top frame at `https://nasserddineb.github.io`;
2. ordinary cross-origin child at the trailing-dot alias `https://nasserddineb.github.io.`;
3. the same cross-origin child under `sandbox="allow-scripts"`.

The alias serves byte-identical content from the same GitHub Pages deployment while remaining a distinct browser origin. No third-party tunnel, remote logger, signature request, or transaction request is present.

After recording the actual account and chain returned by the stock EVM provider, the page freezes one 13-record JSON artifact, displays its SHA-256, and offers the exact bytes for download.

## Interpretation

| Observation | Conclusion |
|---|---|
| Top and sandboxed child expose `jsBridge.postEvmMessage` | The cross-frame candidate survives the admission gate; design a separate exact signing experiment. |
| Top and ordinary child expose it, but sandboxed child does not | Sandbox isolation blocks the proposed OpenSea-like path. |
| Only the top frame exposes it | Child-frame isolation blocks the candidate. |
| Top frame does not expose it | The production Web3 environment was not established; do not infer frame behavior. |

Run `python verify_capture.py <downloaded-evidence.json>` to verify the exact record set, origins, opaque sandbox messaging origin, wallet identity, artifact hash, and verdict.
