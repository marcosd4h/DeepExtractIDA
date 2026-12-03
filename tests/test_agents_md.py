"""Unit and PowerShell integration tests for AGENTS.md support (replacing CLAUDE.md).

Fails-Before / Passes-After verification suite covering:
1. PowerShell AST syntax & `-EnableAI` parameter HelpMessage / `-Help` output.
2. Live execution of `Write-AgentFiles` creating `AGENTS.md` (UTF-8 without BOM)
   instead of `CLAUDE.md`, including missing directory creation & idempotency.
3. Conformance of generated `AGENTS.md` with the open https://agents.md/ standard
   (multi-agent compatibility, Aider/Gemini CLI configs, DeepExtractRuntime
   bootstrap & update procedures, Cursor integration, Schema v4 workspace layout,
   and read-only DB invariant).
4. Live end-to-end `headless_batch_extractor.ps1` execution verifying `-EnableAI`
   writes `AGENTS.md` (and never `CLAUDE.md`), omitting `-EnableAI` writes neither,
   and `-ListOnly -EnableAI` writes neither.
5. `README.md` and `docs/data_format_reference.md` documentation consistency.
"""

import pathlib
import shutil
import subprocess

import pytest


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PS_SCRIPT = REPO_ROOT / "headless_batch_extractor.ps1"
README_PATH = REPO_ROOT / "README.md"
DATA_FORMAT_DOC = REPO_ROOT / "docs" / "data_format_reference.md"

_POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")


def _run_ps(command: str, timeout: int = 30) -> subprocess.CompletedProcess:
    assert _POWERSHELL is not None, "PowerShell executable not found on PATH"
    return subprocess.run(
        [_POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _invoke_write_agent_files(storage_dir: pathlib.Path) -> subprocess.CompletedProcess:
    """Parse `Write-AgentFiles` from headless_batch_extractor.ps1 via PowerShell AST
    and execute it directly against *storage_dir*."""
    ps_cmd = f"""
$errors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    '{str(PS_SCRIPT).replace("'", "''")}',
    [ref]$tokens,
    [ref]$errors
)
if ($errors -and $errors.Count -gt 0) {{
    $errors | ForEach-Object {{ Write-Error $_.Message }}
    exit 2
}}
$fn = $ast.Find({{ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Write-AgentFiles' }}, $true)
if (-not $fn) {{
    Write-Error 'Write-AgentFiles not found'
    exit 3
}}
Invoke-Expression $fn.Extent.Text
Write-AgentFiles -StorageDir '{str(storage_dir).replace("'", "''")}'
"""
    return _run_ps(ps_cmd)


def test_ps_script_parses_cleanly_and_enable_ai_help_mentions_agents_md():
    ps_bytes = PS_SCRIPT.read_bytes()
    assert not ps_bytes.startswith(b"\xef\xbb\xbf"), "headless_batch_extractor.ps1 must not have UTF-8 BOM"
    assert b"\r\n" not in ps_bytes, "headless_batch_extractor.ps1 must preserve LF line endings"
    # Validate PowerShell syntax + parameter HelpMessage via AST
    ps_cmd = f"""
$errors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    '{str(PS_SCRIPT).replace("'", "''")}',
    [ref]$tokens,
    [ref]$errors
)
if ($errors -and $errors.Count -gt 0) {{
    $errors | ForEach-Object {{ Write-Error $_.Message }}
    exit 2
}}
$param = $ast.ParamBlock.Parameters | Where-Object {{ $_.Name.VariablePath.UserPath -eq 'EnableAI' }}
if (-not $param) {{ Write-Error 'EnableAI parameter missing'; exit 3 }}
Write-Output $param.Extent.Text
"""
    res = _run_ps(ps_cmd)
    assert res.returncode == 0, res.stderr
    assert "AGENTS.md" in res.stdout
    assert "CLAUDE.md" not in res.stdout

    # Validate live `-Help` CLI output
    help_res = subprocess.run(
        [_POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS_SCRIPT), "-Help"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert help_res.returncode == 0, help_res.stderr
    enable_ai_lines = [ln for ln in help_res.stdout.splitlines() if "-EnableAI" in ln]
    assert enable_ai_lines, "Expected -EnableAI line in -Help output"
    assert any("AGENTS.md" in ln for ln in enable_ai_lines), enable_ai_lines
    assert all("CLAUDE.md" not in ln for ln in enable_ai_lines), enable_ai_lines


def test_write_agent_files_creates_agents_md_instead_of_claude_md(tmp_path):
    res = _invoke_write_agent_files(tmp_path)
    assert res.returncode == 0, res.stderr

    agents_file = tmp_path / "AGENTS.md"
    claude_file = tmp_path / "CLAUDE.md"
    assert agents_file.is_file(), "Write-AgentFiles must create AGENTS.md"
    assert not claude_file.exists(), "Write-AgentFiles must NOT create CLAUDE.md"
    assert "AGENTS.md created at:" in res.stdout
    assert "CLAUDE.md created at:" not in res.stdout

    # Must be valid UTF-8 without BOM so cross-platform agent parsers read H1 cleanly
    raw = agents_file.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf"), "AGENTS.md must be written as UTF-8 without BOM"
    text = raw.decode("utf-8")
    assert text.startswith("# ")


def test_generated_agents_md_conforms_to_agents_md_spec_and_bootstrap_contract(tmp_path):
    res = _invoke_write_agent_files(tmp_path)
    assert res.returncode == 0, res.stderr

    text = (tmp_path / "AGENTS.md").read_text(encoding="utf-8")

    # Open AGENTS.md standard & multi-agent ecosystem coverage (https://agents.md/)
    assert "https://agents.md/" in text
    assert "Cursor" in text
    assert "Codex" in text
    assert "Claude Code" in text
    assert "GitHub Copilot" in text
    # Aider & Gemini CLI configuration snippets from https://agents.md/ FAQ
    assert ".aider.conf.yml" in text
    assert "read: AGENTS.md" in text
    assert ".gemini/settings.json" in text
    assert '"fileName": "AGENTS.md"' in text

    # Required runtime bootstrap / lifecycle sections
    for heading in (
        "## Runtime Bootstrap (REQUIRED)",
        "## Install DeepExtract Runtime",
        "## Runtime Update",
        "## Master Instructions",
        "## Quickstart by Agent Runtime",
        "## Project Rules",
        "## Workspace Data",
    ):
        assert heading in text, f"Missing heading: {heading}"

    # Runtime clone & Cursor integration commands copy committed .claude/.cursor/rules/*.mdc twins
    assert "git clone https://github.com/marcosd4h/DeepExtractRuntime .claude" in text
    assert ".cursor/hooks.json" in text
    assert ".cursor/rules/" in text
    assert r".claude\.cursor\rules\*.mdc" in text
    assert ".claude/.cursor/rules/*.mdc" in text
    assert r"Get-ChildItem .claude\rules\*.md" not in text
    assert "for f in .claude/rules/*.md" not in text

    # Runtime verification & Master Instructions accept .claude/AGENTS.md or .claude/CLAUDE.md
    assert ".claude/AGENTS.md" in text
    assert ".claude/CLAUDE.md" in text

    # Workspace data tree lists AGENTS.md (not root CLAUDE.md) and read-only DB invariant
    assert "AGENTS.md                Bootstrap instructions (this file)" in text
    assert "CLAUDE.md                Bootstrap instructions (this file)" not in text
    assert "extracted_code/" in text
    assert "extracted_dbs/" in text
    assert "idb_cache/" in text
    assert "All extraction databases are **read-only**. Never write to them." in text


def test_step2_bootstrap_snippets_preserve_cursor_mdc_frontmatter_and_runtime_parity(tmp_path):
    import re

    gen_dir = tmp_path / "gen"
    res = _invoke_write_agent_files(gen_dir)
    assert res.returncode == 0, res.stderr

    agents_bytes = (gen_dir / "AGENTS.md").read_bytes()
    assert not agents_bytes.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" not in agents_bytes, "Generated AGENTS.md must use LF line endings"
    assert agents_bytes.endswith(b"\n"), "Generated AGENTS.md must end with LF"

    # When sibling DeepExtractRuntime repo is present, enforce byte-for-byte parity
    sibling_runtime = REPO_ROOT.parent / "DeepExtractRuntime" / "bootstrap"
    if (sibling_runtime / "AGENTS.md").is_file():
        assert agents_bytes == (sibling_runtime / "AGENTS.md").read_bytes()
    if (sibling_runtime / "CLAUDE.md").is_file():
        assert agents_bytes == (sibling_runtime / "CLAUDE.md").read_bytes()

    text = agents_bytes.decode("utf-8")
    step2_match = re.search(
        r"### Step 2 -- Install Cursor integration\n(.*?)\n### Step 3 -- Verify",
        text,
        re.S,
    )
    assert step2_match is not None, "Step 2 section missing from AGENTS.md"
    step2_body = step2_match.group(1)

    ps_match = re.search(r"```powershell\n(.*?)\n```", step2_body, re.S)
    bash_match = re.search(r"```bash\n(.*?)\n```", step2_body, re.S)
    cmd_match = re.search(r"```cmd\n(.*?)\n```", step2_body, re.S)
    assert ps_match and bash_match and cmd_match

    md_rule = (
        "---\n"
        "description: Scoped rule for Claude Code and omp\n"
        "alwaysApply: false\n"
        "paths:\n"
        '  - "skills/**/scripts/*.py"\n'
        '  - "commands/*.md"\n'
        "globs:\n"
        '  - "skills/**/scripts/*.py"\n'
        '  - "commands/*.md"\n'
        "---\n\n"
        "# Scoped Rule\n"
    )
    mdc_rule = (
        "---\n"
        "description: Scoped rule for Claude Code and omp\n"
        "globs: skills/**/scripts/*.py, commands/*.md\n"
        "alwaysApply: false\n"
        "---\n\n"
        "# Scoped Rule\n"
    )

    def _populate_mock_claude(ws: pathlib.Path) -> None:
        (ws / ".claude" / "rules").mkdir(parents=True)
        (ws / ".claude" / ".cursor" / "rules").mkdir(parents=True)
        (ws / ".claude" / "hooks.json").write_text('{"version": 1}\n', encoding="utf-8")
        (ws / ".claude" / "rules" / "script-invocation-guide.md").write_text(
            md_rule, encoding="utf-8", newline="\n"
        )
        (ws / ".claude" / ".cursor" / "rules" / "script-invocation-guide.mdc").write_text(
            mdc_rule, encoding="utf-8", newline="\n"
        )

    # 1. Execute extracted PowerShell Step 2 snippet
    ps_ws = tmp_path / "ps_ws"
    _populate_mock_claude(ps_ws)
    ps_run = subprocess.run(
        [_POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_match.group(1)],
        cwd=str(ps_ws),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert ps_run.returncode == 0, ps_run.stderr
    assert (ps_ws / ".cursor" / "hooks.json").read_text(encoding="utf-8") == '{"version": 1}\n'
    copied_ps = (ps_ws / ".cursor" / "rules" / "script-invocation-guide.mdc").read_text(encoding="utf-8")
    assert copied_ps == mdc_rule
    assert "globs: skills/**/scripts/*.py, commands/*.md\n" in copied_ps
    assert "paths:" not in copied_ps

    # 2. Execute extracted cmd Step 2 snippet (on Windows)
    cmd_bin = shutil.which("cmd")
    if cmd_bin:
        cmd_ws = tmp_path / "cmd_ws"
        _populate_mock_claude(cmd_ws)
        bat = cmd_ws / "run_step2.cmd"
        bat.write_text("@echo off\r\n" + cmd_match.group(1).replace("\n", "\r\n") + "\r\n", encoding="utf-8")
        cmd_run = subprocess.run(
            [cmd_bin, "/c", str(bat)],
            cwd=str(cmd_ws),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert cmd_run.returncode == 0, cmd_run.stdout + "\n" + cmd_run.stderr
        assert (cmd_ws / ".cursor" / "hooks.json").read_text(encoding="utf-8") == '{"version": 1}\n'
        copied_cmd = (cmd_ws / ".cursor" / "rules" / "script-invocation-guide.mdc").read_text(encoding="utf-8")
        assert copied_cmd == mdc_rule

    # 3. Execute extracted bash Step 2 snippet (when Git Bash / POSIX bash is available)
    git_bash = pathlib.Path(r"C:\Program Files\Git\bin\bash.exe")
    bash_bin = str(git_bash) if git_bash.is_file() else shutil.which("bash")
    if bash_bin and "System32" not in bash_bin:
        bash_ws = tmp_path / "bash_ws"
        _populate_mock_claude(bash_ws)
        bash_run = subprocess.run(
            [bash_bin, "-e", "-c", bash_match.group(1)],
            cwd=str(bash_ws),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert bash_run.returncode == 0, bash_run.stderr
        assert (bash_ws / ".cursor" / "hooks.json").read_text(encoding="utf-8") == '{"version": 1}\n'
        copied_bash = (bash_ws / ".cursor" / "rules" / "script-invocation-guide.mdc").read_text(encoding="utf-8")
        assert copied_bash == mdc_rule
        assert "globs: skills/**/scripts/*.py, commands/*.md\n" in copied_bash
        assert "paths:" not in copied_bash


def test_write_agent_files_creates_missing_dir_and_is_idempotent(tmp_path):
    nested = tmp_path / "brand_new" / "storage"
    assert not nested.exists()

    res1 = _invoke_write_agent_files(nested)
    assert res1.returncode == 0, res1.stderr
    agents_file = nested / "AGENTS.md"
    assert agents_file.is_file()
    first_bytes = agents_file.read_bytes()

    # Running a second time overwrites cleanly with identical output and no CLAUDE.md
    res2 = _invoke_write_agent_files(nested)
    assert res2.returncode == 0, res2.stderr
    assert agents_file.read_bytes() == first_bytes
    assert not (nested / "CLAUDE.md").exists()


def test_headless_batch_extractor_enable_ai_gating_live(tmp_path):
    empty_src = tmp_path / "empty_bins"
    empty_src.mkdir()
    fake_ida = tmp_path / "idat.exe"
    fake_ida.write_bytes(b"")

    # 1. Without -EnableAI -> neither AGENTS.md nor CLAUDE.md is created
    out_no_ai = tmp_path / "out_no_ai"
    r1 = subprocess.run(
        [
            _POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(PS_SCRIPT),
            "-ExtractDir", str(empty_src),
            "-StorageDir", str(out_no_ai),
            "-IdaPath", str(fake_ida),
            "-NoDownloadSymbols",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r1.returncode == 0, r1.stdout + "\n" + r1.stderr
    assert not (out_no_ai / "AGENTS.md").exists()
    assert not (out_no_ai / "CLAUDE.md").exists()

    # 2. With -EnableAI -> creates AGENTS.md and NOT CLAUDE.md
    out_with_ai = tmp_path / "out_with_ai"
    r2 = subprocess.run(
        [
            _POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(PS_SCRIPT),
            "-ExtractDir", str(empty_src),
            "-StorageDir", str(out_with_ai),
            "-IdaPath", str(fake_ida),
            "-NoDownloadSymbols",
            "-EnableAI",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r2.returncode == 0, r2.stdout + "\n" + r2.stderr
    assert (out_with_ai / "AGENTS.md").is_file()
    assert not (out_with_ai / "CLAUDE.md").exists()

    # 3. With -ListOnly -EnableAI -> exits early before writing AGENTS.md
    out_list_only = tmp_path / "out_list_only"
    r3 = subprocess.run(
        [
            _POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(PS_SCRIPT),
            "-ExtractDir", str(empty_src),
            "-StorageDir", str(out_list_only),
            "-IdaPath", str(fake_ida),
            "-NoDownloadSymbols",
            "-ListOnly",
            "-EnableAI",
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert r3.returncode == 0, r3.stdout + "\n" + r3.stderr
    assert "LIST_ONLY_COUNT=0" in r3.stdout
    assert not (out_list_only / "AGENTS.md").exists()
    assert not (out_list_only / "CLAUDE.md").exists()


def test_readme_and_docs_reference_agents_md_instead_of_claude_md():
    readme = README_PATH.read_text(encoding="utf-8")
    assert "AGENTS.md" in readme
    assert "https://agents.md/" in readme
    assert "CLAUDE.md" not in readme, "README.md should use AGENTS.md instead of CLAUDE.md"
    assert ".agent/" not in readme, "README.md should not reference stale .agent/ directory"

    data_fmt = DATA_FORMAT_DOC.read_text(encoding="utf-8")
    assert "AGENTS.md" in data_fmt
    assert "-EnableAI" in data_fmt
