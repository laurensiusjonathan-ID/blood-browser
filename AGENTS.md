<!-- Verified 2027-01-02 against eb93349. -->

# Blood Browser

A browser written in Blood: one CPU document engine serving a native desktop app and a headless CLI, plus Bloodwright, the automation client for external agents. Targets are Linux x86-64 and macOS 15+ on Apple Silicon. Planning lives in `_bmad-output/`, which is local only. E00 (platform validation) landed a window with a CPU test frame, PNG export, controller-renderer IPC, the renderer sandbox and CI, all on synthetic data. There is no HTML, CSS or network code yet.

## Policy

- Work on one branch per story and target PRs to `main`; never commit to `main` directly. Search open and closed PRs for duplicates first, and solve one real problem per PR.
- Keep PRs to 50 changed files or fewer. Split larger work into stacked PRs.
- Start a story only when the ticket command below lists it under `ready_to_start`. Do not start an epic before the epics in its `after` field close.
- Use synthetic data only until E03 validates the sandbox. Never load public or untrusted content, and never disable isolation to pass a test or hit a performance target.
- Never log or commit cookies, tokens, form values, page content, queries or credentials. The repository is public.
- Do not force-push to retrigger CI or bypass a failed check. Fix the failure, and fix or technically rebut each review finding.
- Never commit `.agents/`, `.claude/`, `.zcode/`, `_bmad/` or `_bmad-output/`. They are gitignored; do not force-add them. Commit `skills-lock.json` when skill versions change.
- Changes to an access boundary (sandbox, IPC, permissions, sessions, network, TLS, automation) need both reviews completed (see Review), a threat model update and a regression test in the same PR. Put the threat model change in the PR description too. The model is in `_bmad-output/research-blood-browser/research-blood-browser.md`.
- Keep CDP, open debugging ports, MCP, built-in agents, Skills, model endpoints or API keys, and Troupe integration out of the MVP.
- Do not settle an open PRD question (OQ-1 to OQ-10), such as the TLS provider, JS runtime or CLI contract, outside the epic that owns it.

## Where things are

- Missing `_bmad/` or `_bmad-output/` in a worktree: read them from the main checkout, the parent of `git rev-parse --path-format=absolute --git-common-dir`. In a fresh clone, ask the owner for them; do not guess requirements.
- Missing skills: run `npx skills install --frozen-lockfile`.
- Starting a story: read its file in `_bmad-output/initiative-blood-browser/tickets/<epic>/tickets/` and the files in its `context` list.
- Changing engine, process, IPC, session, network or automation boundaries: read `_bmad-output/arch-spine-blood-browser/arch-spine-blood-browser.md` (AD-1 to AD-6).
- Checking scope, product invariants (INV-1 to INV-11), OKR thresholds or open questions: `_bmad-output/prd-blood-browser/prd-blood-browser.md`.
- Editing UI: follow `DESIGN.md` and `EXPERIENCE.md` in `_bmad-output/ux-system-blood-browser/`.
- Running Atlas tests: the browser under test may read only `tests/fixtures/atlas/`. Keep `tests/fixtures/atlas.expected.json` for the grader.

## Running and verifying

- List ready stories: `uv run _bmad/method/scripts/tickets.py --project-root "$PWD" next _bmad-output/initiative-blood-browser/tickets/<epic>`. Use the epic you are working on. Epic order is in the `after` fields of `_bmad-output/initiative-blood-browser/tickets/tickets.toml`.
- Blood is pinned to v0.0.30 in `toolchain/blood.json`, verified on Linux x86-64 and macOS 15 arm64. Install it with `python3 tools/toolchain.py install`. Then use the compiler from `python3 tools/toolchain.py path` for `blood check`, `blood lint`, `blood test` and `blood build`.
- On Linux, also run `python3 tools/wgpu.py install`. The system packages are listed in `.github/workflows/foundation.yml`.
- Build one program with `"$(python3 tools/toolchain.py path)" build browser/headless -o out/headless`. Add `--release` for anything you measure.
- For `browser/desktop` on Linux, put `BLOOD_CC="$(python3 tools/wgpu.py path)"` in front of the build command. Without it the build succeeds, but the program exits with `window_unavailable`.
- `--isolated` (headless) and `--baseline-probe` (desktop) start `browser-renderer` from the same folder, so also build `browser/renderer -o out/browser-renderer`.
- When you change `toolchain/blood.json`, run `python3 tools/toolchain.py probe`.
- Before every PR, run `python3 tools/verify.py` (Blood check, lint and tests, dependency graph, S2 pattern, PNG, IPC and sandbox) and `python3 -m unittest discover -s tests`.
- For window, frame or desktop shell changes, also run `python3 tools/window_probe.py`, `python3 tools/frame_probe.py` and `python3 tools/shell_probe.py`. For startup, memory or PNG cost, run `python3 tools/baseline.py --runs 30 --settle 30`; `--runs 3 --settle 2` is only a smoke test.
- `.github/workflows/foundation.yml` runs these checks and the toolchain probe on both OSes and writes one report per OS; `README.md` explains it. PR runs use the smoke baseline; dispatch it with `full_baseline=true` for 30 runs. When you add, rename or remove a probe case, update `tools/expected_cases.json` in the same PR.
- Blood is pre-alpha and breaks between releases. Check syntax and APIs against the docs for the version in use, not from memory.
- Get macOS evidence from an Apple Silicon GitHub Actions runner. Report each OS separately as passed, failed or untested; a Linux pass says nothing about macOS.

## Conventions that differ from defaults

- Evaluate desktop, headless CLI and Bloodwright for every behavior change. Cover each surface that exists in the same PR, and name any that does not apply.
- Put shared behavior in the engine. The engine must not import desktop or SDK code, and the CLI must not initialize the UI.
- Only the controller grants access to network, profile files, clipboard or shell. The renderer asks it over IPC.
- Start private, CLI and automation sessions without cookies or permissions from the personal profile.
- Reject a stale element reference; never click a replacement. Automation must not change the user's active tab, keyboard focus or scroll position.
- Write results to stdout and filtered diagnostics to stderr. Exit nonzero on failure, cancellation or timeout.
- Add local diagnostics at the boundaries and failure paths of every new flow. Add no product telemetry.
- Keep files under about 800 production lines. When splitting one, move code without changing behavior, then search for orphaned imports.
- Compare output with an independent reference, not only desktop against CLI: two identical wrong results must fail.
- Never weaken or delete a test to make it pass.

## Proof of work

An agent may open and squash-merge its own PR without human approval. Proof replaces that approval. Every PR description has a `## Proof` section with:

- **What changed for the user**, in one or two sentences.
- **Evidence for each claim, from this branch**: the exact command and the output that shows it, or a screenshot or recording of the real app. "It compiles" and a sub-agent's summary are not proof.
- **A label on each claim**: measured, inferred (say from what) or guess.
- **Bug fixes**: the same check failing before and passing after.
- **UI changes**: a screenshot or recording per OS, or that OS marked untested.
- **Performance claims**: both numbers from the same command, machine and OS, with isolation on. OKR results need a release build, 30 runs per configuration and a separate report per OS.
- **Checks you did not run**, with the reason.

Merge only when the proof is complete, every CI check that exists passes, and the review rules below are met. CI does not know the story, so also run its `Verify` steps yourself and paste the output. Quote the story's requirements in the PR, because reviewers cannot open `_bmad-output/`.

These need a human: releases and publishing, signing keys and secrets, force-pushing `main`, deleting user data or other people's branches, reference devices and performance thresholds, the incident owner, and product or UX calls no experiment can settle.

## Review

- Every PR needs a review by a Claude agent in a fresh session that did not write the code. Give it the diff, the story and this file, and post its findings and the reviewed commit SHA on the PR.
- Comment `@coderabbitai review` once when the PR is ready; CodeRabbit does not start on its own here. One completed review per PR is enough unless the PR changes an access boundary.
- Fix each finding from either reviewer or rebut it with a concrete reason. After a substantial change, have the Claude agent review the new commits too.
- If CodeRabbit reports `Review limit reached` or `Review rate limited`, do not wait: merge on the Claude review and say so in the PR. If it reports `Review skipped`, fix the cause and request it again. If its review is in progress, wait for it to finish.
- Exception: a PR that changes an access boundary waits for both reviews, and both must cover its latest substantial change. If CodeRabbit is limited, wait and comment `@coderabbitai review` again. A passing CodeRabbit check is not proof of a review; look for `Review completed`.
