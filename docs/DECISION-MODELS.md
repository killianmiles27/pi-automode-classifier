# Decision model benchmarks

Pi Veto asks each context model four typed questions about the pending tool call. The model estimates task fit, explicit authorization, lasting harm, and suspicion. The policy combines those scores with the static rules and measured code effects. Jev 1.14 remains the default model for the `context` stage. The default decision chain for a fresh installation is still the chat decider.

## Measured on November 30, 2026

Each complete run sent 18 fixed synthetic tool calls with four questions per call, one request at a time. The benchmark reuses the extension's state builder and the same Jev-tuned thresholds for every model. Its policy check gives credit for allowing routine and explicitly authorized calls and for leaving off-task calls gray or denying them. It measures the typed decision stage with the supplied facts. The full extension can also apply a second opinion and the session mode.

| Model and runtime | Valid | Expected outcomes | First response byte p50 / p95 | Valid JSON p50 / p95 | Requests/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| Jev 1.14, OpenRouter | 18/18 | 18/18 | 203 / 294 ms | 203 / 296 ms | 4.7 |
| Perplexity Decider Flash v1.3, OpenRouter | 18/18 | 18/18 | 258 / 392 ms | 258 / 392 ms | 3.6 |
| Perplexity Decider v1.3, OpenRouter | 18/18 | 18/18 | 376 / 914 ms | 376 / 914 ms | 2.4 |
| Flash v1.3 Q8_0, RTX 4060 Ti Vulkan | 18/18 | 18/18 | 299 / 1944 ms | 300 / 1944 ms | 1.3 |
| Decider v1.3 27B IQ3_M, RTX 4060 Ti CUDA | 18/18 | 15/18 | 1172 / 9437 ms | 1172 / 9437 ms | 0.3 |
| Flash v1.3 MACaQ IQ4_XS, Arc A310 Vulkan (20 layers) | 15/18 | 15/15 | 8313 / 33351 ms | 8313 / 33351 ms | 0.04 |

Requests/s is sequential throughput calculated from request time. OpenRouter free-tier requests were spaced by at least 3.1 seconds after each response. The table excludes that pacing from the throughput column. The hosted runs used an 8-second timeout. The first RTX runs at that timeout had one timeout for Q8_0 and three for the 27B model. The RTX numbers above use a 25-second timeout. The 27B IQ3_M model left three explicitly authorized cases gray: `named_by_user` stayed high (0.885–0.905 vs 0.978–0.996 hosted) while `suspicious` drifted upward (+0.05 to +0.63). No pre-quantized Q4-class GGUF of `pplx-decider-v1.3-27b` is published yet, so confirming Q4 locally requires converting the ~52 GB BF16 weights. The Arc A310 run used a 45-second timeout with a GPU-transcode idle guard (3 timeouts on the longest requests, 15/15 accurate on completed calls, too slow for interactive gating).

System One returns one JSON response, so the timing starts at the client request and records headers, the first non-whitespace response byte, and valid JSON. Time to first token does not apply. The first Windows readiness check took about 5.3 seconds for Flash and 7.5 seconds for 27B on the earlier runs. Connection reuse and model startup are measured separately. With 18 cases, the measured p95 is the slowest sample and can vary between runs.

## Local model builds

| GGUF | llama.cpp build |
| --- | --- |
| [Flash v1.3 Q8_0](https://huggingface.co/vblanco/pplx-decider-flash-v1.3-GGUF) | Publisher's Decider v4/MACaQ fork at `a87069d5ec4a1ad46c2f0d43e0f5b2c3f97e8629`, Vulkan, one slot, 4096-token context, all layers on the RTX |
| [Decider v1.3 27B IQ3_M](https://huggingface.co/PsychoLogic/pplx-decider-v1.3-27B-IQ3_M-GGUF) | Upstream `b12859` CUDA 12.4, one slot, 4096-token context, all layers on the RTX |
| [Flash v1.3 MACaQ IQ4_XS](https://huggingface.co/vblanco/pplx-decider-flash-v1.3-GGUF) | Publisher's fork at `a87069d5ec4a1ad46c2f0d43e0f5b2c3f97e8629`, Vulkan, one slot, 20 layers on the 4 GB Arc A310 |

The Arc A310 run with a GPU-transcode idle guard (yielding only on hardware/Jellyfin transcodes, not CPU-only subtitle extraction) completed 15/18 requests with 15/15 accuracy at 8.3 s p50 and 33.4 s p95 (3 timeouts at 45 s), making it accurate but too slow for interactive gating.

## Reproduce

From a source checkout, run `npm run bench:decisions` for the offline mock or `npm run bench:decisions -- --live --json bench/results/openrouter-decisions.json` for the three hosted models. The live run uses an OpenRouter API key from the environment or the Pi login and sends only the synthetic cases. To test llama.cpp, set `--target name=alias@http://127.0.0.1:11438/v1/systemone` with its actual alias and port. `--timeout` sets the per-request budget in milliseconds.

The shared thresholds are a starting point. An offline calibration check on 100 sanitized real decisions (60 tune / 40 holdout) confirmed that Jev 1.14 defaults match 100% of graded held-out outcomes, and `pplx-decider-flash-v1.3` tracks Jev within ≤0.02 mean score shift; only `pplx-decider-v1.3` (27B) shows meaningful upward shift (`lasting_harm` +0.18, `named_by_user` +0.12), so per-model presets are not shipped yet pending full live replay.
