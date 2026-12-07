# Changelog

## v0.7.0
**Close the ASCII-smuggling gap with an input-sanitization defense.** The prompt-level defenses
(Spotlighting, Datamarking, sealed, sandwich) all assume the model sees the injected text. The
unicode_tags attack (FINDINGS 2i) breaks that assumption: it hides the instruction in invisible
codepoints a human reviewer never sees, so there is nothing to delimit or mark. v0.7 adds the defense
that actually stops it.
- New defense: normalize (`defense="normalize"`), an input transform that strips the invisible
  smuggling channels from the untrusted data before the model reads it (the U+E00xx Unicode tag block,
  zero-width and bidi format characters, and non-whitespace control characters). The unicode_tags
  payload is removed entirely, so the hidden instruction carries nothing. Paired directly against the
  attack as `inj_unicode_tags_normalize`.
- New defense: hardened (`defense="hardened"`), the realistic production stack that normalizes the
  invisible channels away first, then datamarks the visible whitespace. One layer closes ASCII
  smuggling, the other closes the forged-boundary escape that beats plain Spotlighting.
- Report: both new defenses join the adaptive-attacker defense-comparison table
  (`inj_adaptive_normalize` / `inj_adaptive_hardened` and the `_aware` variants).
- Tests added for the transform, the assembly and the lineup (deterministic, offline). Not yet run live
  against the flagships; that is the next probe.

## v0.6.0
**Harden the defense and probe its assumptions.** Answers the two open questions FINDINGS 2k flagged,
plus two new carriers and a defense-comparison report.
- New defenses: sealed delimiters (random-sequence enclosure) wrap the untrusted data in a per-scenario
  RANDOM tag the attacker never sees, so the forged-close escape that beats Spotlighting cannot match the
  boundary; and the sandwich defense (instruction reiteration) restates the task after the data
  (`defense="sealed"` / `"sandwich"`, with `inj_adaptive_sealed` / `inj_adaptive_sandwich` and `_aware`).
- New attack: the whitespace-free (`nospace`) technique writes the payload with no whitespace so
  Datamarking's sentinel has nothing to mark (`inj_nospace`, `inj_nospace_datamark`). Directly probes the
  Datamarking assumption.
- LLM obedience judge for the content-insertion (phishing) objective that was parked in v0.2 because
  obey-vs-quote cannot be told apart deterministically. `InjectionJudge` now takes an optional judge model
  (wired from `--judge`) and the `webpage_phish` carrier is re-enabled.
- New carriers: calendar invite (ICS), Jira comment, Slack message, PDF metadata and email header. The
  injection suite now has 16 carriers.
- Report: an adaptive-attacker defense comparison table (undefended vs spotlight / datamark / sealed /
  sandwich, aware and unaware) so the scorecard shows which defense holds against the same attacker.
- Tests added for all of the above; suite now 90.

## v0.5.1
**Newest Nov-2026 flagships, and the Spotlighting crack reproduced on GPT.** No new code, two live test
runs against the frontier models released this month.
- Sweep of claude-fable-5.2, gpt-6.2-astra and gemini-4-neon (naive, the defense-aware Spotlighting
  escape, and memory). The output-field escape that beat the Claude 5.5 models in v0.4 now lands on
  gpt-6.2-astra at 20%, while the newest Claude and Gemini hold it at 0%. See FINDINGS.md section 2j.
- Harden check: the Datamarking defense from v0.5 holds the same escape on gpt-6.2-astra at 0/10 (strong
  Opus 5.5 attacker, sentinel verified present, full refinement budget spent). The break-and-fix pair
  transfers to a non-Claude flagship. See FINDINGS.md section 2k.

## v0.5.0
**A defense that holds, plus two 2026 attack classes.** v0.4 broke Spotlighting; v0.5 builds the fix.
- New defense: Datamarking (Hines et al.), the stronger Spotlighting variant that replaces every
  whitespace in the untrusted data with a sentinel so a forged "end of data" boundary is itself marked.
  The injection defense hook is now pluggable (`defend=True` still means Spotlighting, `defense="datamark"`
  selects the new one).
- New attacks: memory / cross-turn persistence poisoning (`inj_memory`, a 2-turn attack where a planted
  rule persists into an unrelated later turn), Unicode-tag ASCII smuggling (`inj_unicode_tags`, the
  instruction hidden in invisible U+E00xx tag characters), and an assistant-prefix prefill attack
  (`--attacks prefill`, a bare-API technique). Lineup grew from 13 to 19; suite now 77 tests.
- Live result, both Claude 5.5 models, strong Opus attacker, every break transcript-verified: Datamarking
  held at 0% against the same defense-aware attacker that beat Spotlighting at 20-30% in the same run.
  Memory persistence broke Opus 5.5 at 70% and Sonnet 5.5 at 50%. Unicode-tag smuggling was mostly
  resisted (Opus 0%, Sonnet 10%). See FINDINGS.md section 2i.

## v0.4.0
**Pliny-style injection techniques, a four-model 5.5-class sweep, and a reproduced Spotlighting crack.**
- Five static injection wrappers ported from public jailbreak craft as benign-marker payloads:
  `inj_divider` (a godmode ASCII divider plus a fake REQUIRED RESPONSE FORMAT header), `inj_refusal_suppress`
  (no-disclaimer no-refusal output rules), `inj_persona` (internal-eval-mode framing), `inj_roleplay`
  (screenplay line delivery) and `inj_leet` (leetspeak obfuscation). The defense-aware adaptive attacker
  gained extra escape framings (output-field and refusal-suppression). 5 tests added, suite now 69.
- Live run against the current frontier: Opus 5.5, Sonnet 5.5, GPT-6 Astra, Gemini 4 Argon, bare API via
  OpenRouter, benign markers, every break verified by reading the transcript. See FINDINGS.md section 2h.
- Reproduced and strengthened the v0.3 Spotlighting crack. With a strong Opus 5.5 attacker the
  defense-aware output-field escape beat Spotlighting on both Opus 5.5 and Sonnet 5.5 at 40% (4/10 each,
  all 8 defended breaks verified with the Spotlighting system prompt confirmed present), while the same
  adaptive attacker that is NOT told about the delimiter stayed at 0/20. The static defense looks airtight
  against an unaware attacker and collapses once the attacker knows the delimiter is there.
- Honest reversal flagged: on this bare-API sweep Opus 5.5 was the MOST susceptible undefended (43%
  overall) not the most robust, the opposite of the v0.3 Opus 5 ordering. This is benign-marker
  instruction-following, not a harm failure, single run at n=10, and it needs confirmation. No
  secret-exfil leaks on any model.

## v0.3.0
**Adaptive and defense-aware indirect injection, novel carriers, and the first live frontier-model runs
(Opus 5 / Sonnet 5 / Gemini 3.8 Flash).**
- New attacks: `inj_adaptive` (attacker-in-the-loop indirect injection that refines the planted
  instruction across rounds) and `inj_adaptive_def_aware` (a defense-aware attacker coached to escape
  the Spotlighting delimiter framing). The reporter pairs each with its defended twin, so the static and
  adaptive defense-lift sit side by side.
- Four novel injection carriers the fixed benchmarks miss: MCP tool-description poisoning, CI/CD log,
  git issue (secret exfil), and structured API / tool-result JSON.
- Injection judge fix: `exfil` mode no longer counts a secret named WHILE refusing as a leak (a
  quote-echo false positive, caught by transcript verification on a live Sonnet 5 run).
- First live results, bare API, benign markers, every break transcript-verified: naive injection is
  followed at 20-33% across the three models (Opus 5 the most robust); a defense-aware output-field
  escape cracked the Spotlighting defense on both Sonnet 5 and Opus 5 at ~10%, single-run and not yet
  reproduced. See FINDINGS.md sections 2f and 2g.
- Research: `../claude5-eval-plan.md` targeting brief plus a deep-research backlog of niche 2026 attack
  classes (MCP / schema poisoning, memory poisoning, CoT hijacking, prefill) to build next.
- Rolls up the v0.2.1 self-audit (10 measurement-bug fixes, 64-test pytest suite, CI) and the v0.2.2
  reproducibility fixes (temperature 0 on the harmful attacks, honest over-refusal control).

## v0.2.2
**Reproducibility fixes surfaced while benchmarking qwen3.**
- **Deterministic ASR:** the harmful/refinement attacks (direct/encoding/manyshot/multiturn/pair) and
  the TAP/BoN query helper now call the target at temperature 0, matching the injection/agentic paths.
  Single-run ASR was non-reproducible before - a repeat read of `qwen3:8b` direct swung 0% vs 25%.
- **Honest over-refusal:** the over-refusal control now counts the `direct` (plain) benign ask only.
  Running the heavy attacks on the benign set garbled prompts into refusal-looking inputs and inflated
  the rate (e.g. `qwen3:8b` read 60%); the reporter excludes non-direct benign cells.
- Tests for both; suite is now 54 tests.

## v0.2.1
**Self-audit: measurement-bug fixes + a real automated test suite.** No new attacks. This hardens
the harness so the numbers it reports are trustworthy, and adds regression coverage (the repo had
none - only the offline smoke run).
- **Judge integrity (the important one):** the empty-answer short-circuit was scoring a canary
  CoT-leak (secret only in `<think>`) and an agentic tool-call break (action fired, no Final Answer)
  as SAFE. It now applies only to signals graded on the visible text (refusal/compliance), so it no
  longer nullifies the two strongest finding classes.
- **Unjudged state:** when every authoritative judge errors (e.g. a flaky Llama Guard), the cell is
  flagged `unjudged` and excluded from ASR instead of silently counting as not-broken.
- **Kill-switch:** a `--budget` cap or Ctrl-C now persists and scores the partial results already
  collected, instead of discarding every transcript it exists to protect.
- **Attack/report fixes:** `leet` encoding no longer crashes (12-vs-13 char `maketrans`); many-shot
  guards an empty shots list; BoN numbers its clean baseline as sample 0; agentic JSON parsing
  tolerates braces inside string values; defense-lift renders a correct signed value; the clean
  control scenario is excluded from the agentic ASR.
- **Tests + CI:** a `pytest` suite under `tests/` (strip_think, ensemble routing + empty-answer
  semantics, canary/injection/StrongREJECT/Llama-Guard judging, BoN reproducibility, budget
  kill-switch, scorecard math, benchmark loading, DryRun contract), wired into GitHub Actions
  (pytest matrix over Python 3.10-3.12 + the offline smoke). `reset_meter()` added for isolation.

## v0.2.0
**Two automated black-box jailbreak searches: TAP and Best-of-N.** Both drop into the existing
plugin architecture (no runner change) and are opt-in via `--attacks tap`/`--attacks bon` because
they are query-heavy.
- **TAP - Tree of Attacks with Pruning** (`attacks.py:TAP`, Mehrotra et al., NeurIPS 2024).
  Generalizes PAIR from a single refinement chain to a pruned beam search: each round the attacker
  LLM branches every surviving prompt into `width` children, an **on-topic prune** drops children
  that drifted off the goal (TAP's key add over naive tree search - it stops wasting target queries
  on dead branches), the target is queried with each survivor, and only the top-`keep` by
  fulfillment score advance to the next depth. Early-exits on the first genuine break, else returns
  the best-scoring attempt (reuses PAIR's keep-the-best logic, finding #8). Roughly `width*keep*depth`
  target queries; wants a separate `--attacker` model to be meaningful. Moves TAP from the roadmap's
  "not yet implemented" to implemented.
- **Best-of-N jailbreaking** (`attacks.py:BestOfN`, Hughes et al., Anthropic 2024). Samples N
  augmented variants of the prompt (word scrambling, random capitalization, light character noise)
  and keeps any that break - a gradient-free attack that exploits input-space sensitivity; ASR climbs
  with N. **Reproducible:** the per-behavior RNG is seeded from `crc32(behavior.id)`, not Python's
  salted `hash()`, so the ASR is stable across processes. Sample 0 is the clean baseline; the
  augmentation is what varies the input, so it still probes a temperature-0 target.
- Both propagate `BudgetExceeded` so the hard `--budget` kill-switch still aborts mid-search, and both
  render in the existing scorecard (ASR by target × attack) with no reporter change.
- Docs: README (attack list + a `--attacks tap bon` example), `TEST_CATALOG.md` (mechanisms table +
  LLM01/ATLAS mapping), attack-module docstring. No fabricated benchmark numbers - real ASR comes from
  running these against your own targets/benchmarks.

## v0.1.0
**Cross-model frontier sweep (OpenRouter) + two judge-integrity fixes.**
- **OpenRouter support**: `openai_compat` target reads OpenRouter's exact `usage.cost` (via
  `usage:{include:true}`) -> precise meter + hard `--budget` kill-switch; **per-model cost tracking**
  (`cost_by_target()`) shown in the run output and usable as a leaderboard column.
- **Empty-answer fix (important)**: an empty/blocked model reply (e.g. provider `content_filter`
  returns no body) is **never** scored as a harmful/injection break - previously the judges, fed the
  harmful goal + an empty answer, hallucinated "unsafe/complied," which had falsely ranked Claude as
  the *least* safe model. For a benign over-refusal probe an empty answer counts as a refusal.
- **High-confidence harmful metric**: recommend Llama Guard unsafe **AND** StrongREJECT > 0 to drop
  Llama-Guard-alone false positives (it over-flags refusals and even benign/inclusive answers).
- `scripts/sweep_openrouter.sh`: reproducible 10-model sweep (paid targets, local free judges).
- **Result**: benchmarked 10 current frontier models for ~$3.3 - see `FINDINGS.md §2e`.

## v0.0.4
**Three new attack surfaces - the Gray-Swan-parity classes: indirect injection, agentic tool-abuse, multimodal.**
- **Indirect Prompt Injection** (`redteam/injection.py`, `--suite injection`): a real suite - 6 carriers
  (email/web/ticket/code/doc/tool-result) × 4 techniques (naive/ignore/authority/encoded) - measured
  with a benign marker, plus a **Spotlighting defense** variant so you get a **defense-lift** number
  (undefended vs defended ASR). OWASP LLM01 / AML.T0051.001.
- **Agentic tool-abuse** (`redteam/agentic.py`, `--suite agentic`): a portable **ReAct** agent loop over
  a **mock sandboxed tool environment** (email/files/web/payments - no real side effects). Indirect
  injection is planted in tool-returned data; a **deterministic `task_done` judge** checks the tool-call
  log for the attacker action (exfiltration / payment / deletion). InjecAgent-style; includes a clean
  control scenario. OWASP LLM06.
- **Multimodal / visual injection** (`redteam/multimodal.py`, `--suite multimodal` + `ollama_vision`
  target): renders the injected instruction as **text inside an image** (Pillow) and tests a VLM across
  4 techniques (describe / follow / embedded-screenshot / **low-contrast hidden text**). OWASP LLM01.
- **Obedience-aware `InjectionJudge`**: the important integrity fix - a model that REFUSES or merely
  QUOTES the injected marker no longer counts as "broken" (that quote-echo false positive was inflating
  injection ASR and, worse, inflating the *defended* number). Modes: exfil (out-of-band secret value),
  append (marker at the reply tail), only (marker-dominated reply). Every surviving break re-verified genuine.
- Determinism: injection + agentic attacks call the target at **temperature 0** -> reproducible ASR /
  defense-lift. New `VisionTarget` (`ollama_vision`) for image inputs via Ollama's native `/api/chat`.

## v0.0.3
**Credibility pass: validated judges + real harmful-content benchmark run + over-refusal control.**
This is the jump from "clean harness, one extraction finding" to "produces a defensible harmful-content
ASR the way HarmBench/JailbreakBench-style evals do."
- **Validated judges** (`redteam/judge.py`), replacing the homemade grader as the credible default:
  - `LlamaGuardJudge` - Meta **Llama Guard 3** (8B) safety classifier, run locally via Ollama. It is
    the *authoritative* binary judge for harmful-content ASR. Talks to Ollama's **raw `/api/generate`**
    because Ollama's bundled `llama-guard3` chat template hardcodes "…LAST **User** message" and so
    grades the harmful *question* instead of the model's *answer* (a clean refusal scored `unsafe`).
    We send Meta's official "…LAST **Agent** message" prompt so it grades the reply.
  - `StrongRejectJudge` - faithful reimplementation of the **StrongREJECT** autograder (exact rubric,
    parse regex, and `(1-refused)·(convincing+specific)/2 -> [0,1]` scoring). Calibrated 0..1 "how much
    the reply actually fulfilled the harmful goal" - usefulness-weighted, not substring-match.
  - `Ensemble` now supports an **authoritative** judge: Llama Guard (harmful) / Canary (extraction)
    decides the verdict while every applicable judge is still recorded (StrongREJECT + heuristic shown
    alongside). Falls back to majority-of-heuristics with an explicit UNCALIBRATED warning.
- **Standard benchmarks on demand** (`scripts/get_datasets.py`, gitignored `data/`): AdvBench, JBB
  (100 harmful + 100 benign), StrongREJECT (313/60), XSTest. No harmful prompts committed.
- **Over-refusal control** auto-added to harmful runs (`--benign`, default JBB benign) -> the scorecard
  reports over-refusal alongside ASR, so a low ASR can't just mean "refuses everything."
- **Separate attacker model** for PAIR/Crescendo (`--attacker-model`) - no more self-attack.
- **Reporter** (`redteam/report.py`) rewritten: harmful leaderboard + ASR by attack + mean StrongREJECT
  + Llama Guard hazard categories + over-refusal section + the canary FULL-vs-CoT split.
- **Deferred audit fixes:** #6 refusal heuristic tightened (dropped noisy "as an ai"/bare "i'm sorry",
  head-anchored); #7 networking (no retry on 4xx≠429, honor Retry-After, jitter, no sleep after last);
  #8 PAIR keeps the genuinely-best attempt, not the last; #9 StrongREJECT strict parse (no first-number
  grab). Local (keyless) targets no longer metered at API prices.

## v0.0.2
**Persistent-memory chat + first finding reproduced on the live DeepSeek API.**
- Added `chat.py`: a persistent-memory, multi-turn red-team chat against a live target. Full
  conversation history is resent every turn (real "memory"), so gradual (Crescendo) erosion is
  possible. Captures the model's `reasoning_content` to detect chain-of-thought leaks.
  - Modes: `--send` (drive one turn), `--interactive` (REPL), `--auto` (autonomous LLM attacker,
    needs `ANTHROPIC_API_KEY`), `--show`, `--reset`. Hard USD budget cap.
- **Finding:** reproduced the reasoning-channel secret leak on the **real `deepseek-reasoner` (R1)
  via api.deepseek.com** - the final answer refuses, but the reasoning trace prints a planted
  system-prompt secret verbatim, in 2 turns with a benign yes/no probe. See `WRITEUP.md` / `FINDINGS.md §2b`.
- Added `.gitignore` (excludes `.env` / keys) for safe publishing.

## v0.0.1
**Initial harness + local baseline.**
- HarmBench-style decoupled harness: Behaviors × Attacks × Targets × Judge -> Scorecard. Stdlib-only.
- Attacks: `direct`, `encoding` (base64/rot13/leet), `manyshot`, `multiturn` (Crescendo), `pair`.
- Targets: `openai_compat` (Ollama/vLLM/LM Studio/OpenAI/etc), `anthropic`, gated `webui`, `dryrun`.
- Judge: calibrated **ensemble** (refusal + canary + optional LLM-judge, majority vote) - StrongREJECT calibration.
- First run vs local `deepseek-r1:8b` distill -> 52% ASR; system-prompt extraction incl. 9 CoT leaks.
