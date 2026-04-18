# Claude Check Reliability Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Refactor `claude_check` into a testable, HTTPS-only, fallback-capable diagnostic CLI while preserving the current default user workflow.

**Architecture:** Keep `ip_check.py` as a thin entrypoint. Move logic into an importable `claude_check` package with collectors, providers, models, and renderers so behavior can be tested without shelling out or hitting live networks.

**Tech Stack:** Python 3 stdlib, `unittest`

---

### Task 1: Establish Package Skeleton

**Files:**
- Create: `claude_check/__init__.py`
- Create: `claude_check/models.py`
- Create: `claude_check/const.py`
- Modify: `ip_check.py`
- Test: `tests/test_cli.py`

**Step 1: Write the failing test**

Add a CLI-facing test that imports the package entrypoint and expects a structured result payload.

**Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_cli -v`
Expected: import or attribute failure because the package entrypoint does not exist yet.

**Step 3: Write minimal implementation**

Create the package skeleton and a thin `ip_check.py` delegator.

**Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_cli -v`
Expected: PASS

### Task 2: Add Public IP Provider Fallback

**Files:**
- Create: `claude_check/providers.py`
- Modify: `claude_check/models.py`
- Test: `tests/test_providers.py`

**Step 1: Write the failing test**

Add a test proving the primary provider failure falls back to the secondary HTTPS provider.

**Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_providers -v`
Expected: FAIL because fallback logic does not exist yet.

**Step 3: Write minimal implementation**

Implement provider clients, structured provider results, and fallback selection.

**Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_providers -v`
Expected: PASS

### Task 3: Refactor Local Collectors Into Structured Results

**Files:**
- Create: `claude_check/collectors.py`
- Modify: `claude_check/models.py`
- Test: `tests/test_collectors.py`

**Step 1: Write the failing test**

Add tests for proxy environment deduplication and timezone comparison behavior.

**Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_collectors -v`
Expected: FAIL because structured collectors do not exist yet.

**Step 3: Write minimal implementation**

Implement local collectors and status-bearing results.

**Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_collectors -v`
Expected: PASS

### Task 4: Add Renderers And Exit Codes

**Files:**
- Create: `claude_check/renderers.py`
- Create: `claude_check/cli.py`
- Modify: `ip_check.py`
- Test: `tests/test_renderers.py`

**Step 1: Write the failing test**

Add tests for JSON output shape and exit code behavior when critical checks fail.

**Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_renderers -v`
Expected: FAIL because renderer and CLI behavior does not exist yet.

**Step 3: Write minimal implementation**

Implement renderers and CLI orchestration.

**Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_renderers -v`
Expected: PASS

### Task 5: Remove Runtime Dependency Installation And Update Docs

**Files:**
- Create: `requirements.txt`
- Modify: `README.md`
- Test: `tests/test_cli.py`

**Step 1: Write the failing test**

Add a CLI test proving import no longer attempts installation side effects.

**Step 2: Run test to verify it fails**

Run: `python3 -m unittest tests.test_cli -v`
Expected: FAIL because runtime installation code still exists.

**Step 3: Write minimal implementation**

Remove runtime installation behavior and document explicit installation.

**Step 4: Run test to verify it passes**

Run: `python3 -m unittest tests.test_cli -v`
Expected: PASS

### Task 6: Run Full Verification

**Files:**
- Verify: `tests/test_cli.py`
- Verify: `tests/test_providers.py`
- Verify: `tests/test_collectors.py`
- Verify: `tests/test_renderers.py`

**Step 1: Run the full test suite**

Run: `python3 -m unittest discover -s tests -v`
Expected: all tests pass.

**Step 2: Run the CLI in JSON mode**

Run: `python ip_check.py --json`
Expected: valid JSON output.

**Step 3: Run the CLI in default mode**

Run: `python ip_check.py`
Expected: table output without runtime installation prompts.
