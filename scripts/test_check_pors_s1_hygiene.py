# SPDX-License-Identifier: MIT
"""Tests for the PORS-S1 repository hygiene checks."""

import re
import subprocess
from pathlib import Path

import check_pors_s1_hygiene as hygiene
import pytest


def track(root: Path, name: str | Path, source: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding="utf-8")
    subprocess.run(["git", "add", "--", str(name)], cwd=root, check=True, capture_output=True)
    return path


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", "--template="], cwd=root, check=True, capture_output=True)
    track(root, hygiene.RUST_PARAMS, (hygiene.ROOT / hygiene.RUST_PARAMS).read_text(encoding="utf-8"))
    return root


def test_real_repository_passes_from_another_directory(monkeypatch, capsys) -> None:
    monkeypatch.chdir(hygiene.ROOT / "scripts")
    assert hygiene.main() == 0
    stdout, stderr = capsys.readouterr()
    assert "hygiene checks passed" in stdout
    assert stderr == ""


def test_makefile_dry_run_and_quickstart_hygiene() -> None:
    project = hygiene.ROOT
    dry_run = subprocess.run(
        [
            "make", "--no-print-directory", "-n",
            "check", "hygiene", "bench-check", "clean", "PYTHON=python3",
        ],
        cwd=hygiene.ROOT, capture_output=True, text=True, check=False,
    )
    assert dry_run.returncode == 0, "Makefile dry run failed"
    assert "--example quickstart" in dry_run.stdout

    assert "test_pors_s1_c99_sanitize" in dry_run.stdout
    assert "bench_v2_anvil.py" in dry_run.stdout
    assert dry_run.stdout.count("cd offchain-v2-bench && cargo fmt --check") == 1

    internal_reference = re.compile(
        r"\b(?:[df]-\d+|c[l]aude|c[o]dex|g[e]mini|g[p]t|o[p]us|s[o]nnet|h[a]iku|g[r]ok)\b",
        re.IGNORECASE,
    )
    patterns = {**hygiene.LEAK_PATTERNS, "internal reference": internal_reference}
    sources = {
        "CONTRIBUTING.md": (project / "CONTRIBUTING.md").read_text(encoding="utf-8"),
        "Makefile": (project / "Makefile").read_text(encoding="utf-8"),
        "quickstart.rs": (project / "rust/examples/quickstart.rs").read_text(encoding="utf-8"),
        "hygiene tests": Path(__file__).read_text(encoding="utf-8"),
        "dry run output": dry_run.stdout + dry_run.stderr,
    }
    for label, source in sources.items():
        for kind, pattern in patterns.items():
            if pattern.search(source):
                pytest.fail(f"{label} contains a {kind}")


def test_relative_links_and_anchors(repo: Path) -> None:
    track(
        repo, "docs/Guide (draft).md",
        "# **Café** & `setup`\n\n"
        "# _Italic_ and `keep_me`\n\n"
        "# Repeat\n# Repeat\n\n"
        "Underlined title\n----------------\n\n"
        '<a name="custom"></a>\n'
        "~~~md\n# Fenced heading\n~~~\n",
    )
    track(repo, "assets/chart.svg", "<svg/>")
    track(
        repo, "README.md",
        "# Welcome\n\n"
        "[Same page](#welcome) [Directory](assets/)\n"
        '[Cross-directory](<docs/Guide (draft).md#caf%C3%A9--setup> "Title")\n'
        "[Duplicate](docs/Guide%20(draft).md#repeat-1)\n"
        "[Setext](docs/Guide%20\\(draft\\).md#underlined-title) [Custom][guide]\n"
        "[![Chart](assets/chart.svg)](assets/) [External](https://example.test/missing.md#absent)\n"
        "[Emphasis](docs/Guide%20(draft).md#italic-and-keep_me)\n"
        "[Protocol relative](//example.test/missing.md) [Query](assets/chart.svg?raw=1)\n"
        "\n[guide]: <docs/Guide (draft).md#custom>\n"
        "\n`[Code](fake.md)`\n"
        "<!-- [Comment](fake.md) -->\n"
        "```sh\n[Example](fake.md)\n```\n",
    )
    assert hygiene.check_hygiene(repo) == []


def test_missing_targets_anchors_and_fenced_headings(repo: Path) -> None:
    track(repo, "target.md", "# Actual\n\n```\n# In Code\n```\n")
    track(
        repo, "README.md",
        "# Welcome\n"
        "[Missing](missing.md)\n"
        "[Typo](target.md#typo)\n"
        "[Code heading](target.md#in-code)\n"
        "[Broken reference][bad]\n\n"
        "> [bad]: missing-reference.md\n"
        "\n[![Badge](missing-image.svg)](target.md#actual)\n",
    )
    assert hygiene.check_hygiene(repo) == [
        "README.md:2: broken relative link 'missing.md'",
        "README.md:3: missing heading anchor in 'target.md#typo'",
        "README.md:4: missing heading anchor in 'target.md#in-code'",
        "README.md:7: broken relative link 'missing-reference.md'",
        "README.md:9: broken relative link 'missing-image.svg'",
    ]


def test_valid_markdown_is_not_reported(repo: Path) -> None:
    track(repo, "notes.txt", "one\ntwo\n")
    track(
        repo, "README.md",
        "# Notes\n\n"
        "[^1]: Footnote text\n"
        "[A]: exact from first principles\n"
        "[Line](notes.txt#L2) [Range](notes.txt#L1-L2) [Root](/notes.txt)\n"
        "[Generic](#if-params20-and-a--b-then-c--3) [Power](#security-2-classical) [Id](#tagged)\n\n"
        "## If `Params<20>` and `a < b` then c > 3\n"
        "## Security 2¹²⁸ classical\n"
        '<h2 id="tagged">Tagged</h2>\n',
    )
    assert hygiene.check_hygiene(repo) == []


def test_broken_links_are_not_hidden_by_surrounding_markdown(repo: Path) -> None:
    track(repo, "target.txt", "one\ntwo\n")
    track(
        repo, "README.md",
        "```inline``` is not a fence\n"
        "Literal `<!--` marker\n"
        "Stray ` tick\n\n"
        "[After](missing.md) and `code`\n"
        "[Root](/missing.md)\n"
        "[Past end](target.txt#L3)\n"
        '<img src="missing.svg" alt="Chart">\n',
    )
    assert hygiene.check_hygiene(repo) == [
        "README.md:5: broken relative link 'missing.md'",
        "README.md:6: broken relative link '/missing.md'",
        "README.md:7: missing line in 'target.txt#L3'",
        "README.md:8: broken relative link 'missing.svg'",
    ]


def test_placeholders_fail_outside_code(repo: Path) -> None:
    track(
        repo, "README.md",
        "Status: TBD\n"
        "`TODO` in code\n"
        "```sh\nexport KEY=<YOUR_KEY>\n```\n"
        "Contact {{ owner }}\n"
        "Use <YOUR-TEAM-ID>\n",
    )
    assert hygiene.check_hygiene(repo) == [
        f"README.md:{line}: unreplaced placeholder" for line in (1, 6, 7)
    ]


def test_stale_profile_table_is_detected(repo: Path) -> None:
    track(
        repo, "README.md",
        "| Profile | `S` | m_max | Max sig (B) | Notes |\n"
        "| --- | ---: | ---: | ---: | --- |\n"
        "| `S1-20-160` | 1,210 | **131** | 3,723 | current |\n"
        "| S1-20-160-STARK | 1210 | 131 | 3,723 | old S |\n"
        "| Other scheme | 1 | 2 | 3 | not canonical |\n",
    )
    assert hygiene.check_hygiene(repo) == [
        "README.md:4: stale S for S1-20-160-STARK (found 1210, expected 1243)",
    ]


def test_link_cannot_leave_repository(repo: Path) -> None:
    (repo.parent / "outside.md").write_text("# Outside\n", encoding="utf-8")
    track(repo, "README.md", "[Outside](../../outside.md#outside)\n")
    assert hygiene.check_hygiene(repo) == [
        "README.md:1: broken relative link '../../outside.md#outside'",
    ]


@pytest.mark.parametrize("directory", ["Users", "home"])
def test_forbidden_path_fails_without_echoing_it(repo: Path, monkeypatch, capsys, directory: str) -> None:
    path = f"/{directory}/demo/build"
    track(repo, "notes.txt", "clean\n")
    (repo / "notes.txt").write_text(f"clean\nbuild: {path}\n", encoding="utf-8")
    monkeypatch.setattr(hygiene, "ROOT", repo)
    assert hygiene.main() == 1
    stdout, stderr = capsys.readouterr()
    assert stdout == ""
    assert stderr == "notes.txt:2: forbidden local path\n"
    assert path not in stderr


# Fixtures are assembled so that this file passes the check it tests.
USERS = "Users"


@pytest.mark.parametrize(
    ("line", "kind"),
    [
        (f"-I/{USERS}/demo/include", "forbidden local path"),
        (f"/mnt/c/{USERS}/demo", "forbidden local path"),
        (f"/System/Volumes/Data/{USERS}/demo", "forbidden local path"),
        (f"file:///{USERS}/demo", "forbidden local path"),
        (f"file://localhost/{USERS}/demo", "forbidden local path"),
        (f"C:\\{USERS}\\demo", "forbidden local path"),
        (f'"\\/{USERS}\\/demo"', "forbidden local path"),
        (f"%2F{USERS}%2Fdemo", "forbidden local path"),
        ("/" + "private/tmp/demo", "forbidden local path"),
        ("/" + "var/folders/ab/demo", "forbidden local path"),
        ("0123abcd-" + "4567-89ab-cdef-0123456789ab", "internal identifier"),
        ("session_" + "01Ab" * 6, "internal identifier"),
    ],
)
def test_leak_variants_are_detected(repo: Path, line: str, kind: str) -> None:
    track(repo, "notes.txt", f"{line}\n")
    assert hygiene.check_hygiene(repo) == [f"notes.txt:1: {kind}"]


def test_lookalikes_are_not_leaks(repo: Path) -> None:
    track(
        repo, "notes.txt",
        "git clone git@github.com:org/repo.git\n"
        "git clone ssh://git@github.com/org/repo.git\n"
        "icon@2x.png actions/checkout@v4.2.2\n"
        "https://example.test/home/page assets/home/index.md\n"
        "leaf/root/path ADRS{0x00} 2^-h session_key S1-20-160L-TIGHT\n",
    )
    assert hygiene.check_hygiene(repo) == []


def test_ci_workflow_is_checked(repo: Path) -> None:
    name = ".github/workflows/pors-s1-ci.yml"
    track(repo, name, f"run: /{USERS}/demo/build\n")
    assert hygiene.check_hygiene(repo) == [f"{name}:1: forbidden local path"]


def test_email_matches_in_names_and_content_are_redacted(repo: Path) -> None:
    email = "dev" + "@" + "example.test"
    track(repo, f"{email}.txt", f"Contact: {email}\n")
    assert hygiene.check_hygiene(repo) == [
        "****: email address in tracked filename",
        "****:1: email address",
    ]


def test_only_tracked_internal_files_fail(repo: Path) -> None:
    internal_doc = "subdir/CL" + "AUDE.md"
    track(repo, internal_doc, "internal\n")
    track(repo, ".agents/plan.txt", "internal\n")
    (repo / "AGENTS.md").write_text("untracked\n", encoding="utf-8")
    assert hygiene.check_hygiene(repo) == [
        ".agents/plan.txt: forbidden internal file",
        f"{internal_doc}: forbidden internal file",
    ]


@pytest.mark.parametrize(
    ("before", "after", "diagnostic"),
    [
        ("8 => 3,", "8 => 4,", "profile 8 top_digit_cap mismatch"),
        ("_ => self.l,", "_ => 27,", "profile 3 top_digit_cap mismatch"),
        ("_ => 0,", "_ => 1,", "profile 1 short_chains mismatch"),
        ("64);\n                2", "64);\n                1", "profile 8 short_chains mismatch"),
        ("_ => self.l,", "_ => other,", "cannot read top_digit_cap accessor"),
        ("S1_20_160: Params<20>", "S1_20_160: Params<19>", "profile 1 n mismatch"),
        ('name: "S1-20-160"', 'name: "S1-20-159"', "profile 1 name mismatch"),
        ("xmss_height: 15", "xmss_height: 14", "profile 1 xmss_height mismatch"),
        ("pors_height: 16", "pors_height: 15", "profile 1 pors_height mismatch"),
        ("k: 12", "k: 11", "profile 1 k mismatch"),
        ("z: 14", "z: 13", "profile 1 z mismatch"),
        ("w: 64", "w: 32", "profile 1 w mismatch"),
        ("l: 27", "l: 28", "profile 1 l mismatch"),
        ("s: 1210", "s: 1211", "profile 1 s mismatch"),
        ("m_max: 131", "m_max: 132", "profile 1 m_max mismatch"),
        ("id: 7", "id: 9", "missing [7], extra [9]"),
        ("id: 7", "id: 6", "duplicate profile ID 6"),
        ("id: 7", "id: 8", "duplicate profile ID 8"),
        ("S1_20_160_V2: Params<20>", "S1_20_160_V2: Params<19>", "profile 8 n mismatch"),
    ],
)
def test_changed_rust_profile_is_detected(repo: Path, before: str, after: str, diagnostic: str) -> None:
    path = repo / hygiene.RUST_PARAMS
    baseline = path.read_text(encoding="utf-8")
    assert before in baseline
    assert hygiene.check_hygiene(repo) == []
    path.write_text(baseline.replace(before, after, 1), encoding="utf-8")
    issues = hygiene.check_hygiene(repo)
    assert any(diagnostic in issue for issue in issues)
    assert all(issue.startswith(f"{hygiene.RUST_PARAMS}: ") for issue in issues)
    if "mismatch" in diagnostic:
        assert len(issues) == 1 or before.startswith("_ =>") or before == "l: 27"


@pytest.mark.parametrize("value", [
    f"site/{USERS}/name", "pors_s1" + "/old", "PAL" + "ETTI", "Calendar-" + "SHRINCS v2",
    "PorsS1S" + "printTest", "_s" + "printS120Setup", "S" + "PRINT_KAT_PATH",
    "pors_s1_s" + "print_kats.json", "CAL" + "SHRINCS:P-extra", "xCAL" + "SHRINCS:P",
])
def test_retired_names_in_path_and_raw_content(repo, value):
    track(repo, value + ".md", f"```\nhttps://example.test/{value}\n```\n")
    filename, content = hygiene.check_hygiene(repo)
    assert "in tracked filename" in filename
    assert ":2:" in content


def test_exact_wire_tags_and_same_line(repo):
    prefix = "CAL" + "SHRINCS:"
    tags = " ".join(prefix + suffix for suffix in ("P", "EPK1", "T1", "PORS-S1:SHA256:V2"))
    track(repo, "notes.txt", tags + " isprintable()\n")
    assert hygiene.check_hygiene(repo) == []
    track(repo, "notes.txt", tags + " PAL" + "ETTI\n")
    assert hygiene.check_hygiene(repo) == ["notes.txt:1: retired name"]


@pytest.mark.parametrize("name", ["README.md", "SECURITY.md"])
def test_contact_exception_is_root_only(repo, name):
    email = "bernalli" + "@proton.me"
    track(repo, name, f"{email}\n{email} other{email}\n")
    track(repo, f"docs/{name}", email)
    assert hygiene.check_hygiene(repo) == [
        f"{name}:2: email address", f"docs/{name}:1: email address",
    ]


def test_promoted_signature_and_combined_height_columns(repo):
    track(repo, "README.md",
          "| Profile | Max signature | `h` (`Q_max`) |\n"
          "| --- | --- | --- |\n"
          "| S1-20-160 | 3,723 B | `15` (2,048) |\n"
          "| S1-20-160 | 3,700 B | `15` (2,049) |\n")
    size, height = hygiene.check_hygiene(repo)
    assert "README.md:4: stale Max signature" in size
    assert "README.md:4: stale h" in height
