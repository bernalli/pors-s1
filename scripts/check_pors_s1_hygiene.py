#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check tracked PORS-S1 files and the Rust reference parameter profiles."""

import os
import re
import subprocess
import sys
import unicodedata
from collections.abc import Iterator
from html import unescape
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
RUST_PARAMS = Path("rust/src/params.rs")
PYTHON_PARAMS = "scripts/pors_s1_security_dp.py"
PROFILE_IDS = set(range(1, 9))
MARKDOWN_SUFFIXES = {".md", ".markdown"}
INTERNAL_NAMES = {
    ".agents", ".agy", ".antigravity", ".claude", ".codex", ".gemini", ".mcp.json",
    ".opencode", "agents.md", "claude.md", "codex.md", "gemini.md", "orchestration.md",
}
TRACKED_PATHS = (".",)
EMAIL_CHAR = r"[\w.!#$%&'*+/=?^_~+-]"
WIRE_TAG = re.compile(
    r"(?<![\w:-])CAL[S]HRINCS:(?:PORS-S1:SHA256:V2|EPK1|T1|P)(?![\w:-])"
)
CONTACT = "bernalli" + "@proton.me"
CONTACT_DOCS = {Path("README.md"), Path("SECURITY.md")}
LEAK_PATTERNS = {
    "legacy project path": re.compile(r"pors_s1[/]"),
    "retired name": re.compile(r"PAL[E]TTI|CAL(?:ENDAR[-_ ]?)?[S]HRINCS", re.IGNORECASE),
    "retired label": re.compile(r"[S]print|(?<![A-Za-z0-9])(?:[s]print|[S]PRINT)(?![a-z])"),
    # The lookbehinds skip URL and repository paths, but still catch compiler
    # flags, file URLs and mounted volumes. JSON may escape the slashes.
    "forbidden local path": re.compile(
        r"[/]Users[/]|(?:(?<![\w./-])|(?<=file://)|(?<=file://localhost)|(?<=-[FIL])"
        r"|(?<=/mnt/[a-z])|(?<=/Volumes/Data))"
        r"/(?:(?:Users|home)\\?/|private/(?:tmp|var)/|var/folders/)"
        r"|\b[A-Za-z]:[\\/]{1,2}Users[\\/]|%2F(?:Users|home)%2F"
    ),
    # SSH remotes (git@host) and image scale suffixes (icon@2x.png) are not emails.
    "email address": re.compile(
        rf"(?<!{EMAIL_CHAR})(?!(?:{EMAIL_CHAR}*/)?git@){EMAIL_CHAR}+"
        r"@(?!\dx\.)(?:[\w-]+\.)+[a-z]{2,}\b",
        re.IGNORECASE,
    ),
    "internal identifier": re.compile(
        r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"
        r"|\bsession_(?=[a-z]*\d)[0-9a-z]{20,}\b",
        re.IGNORECASE,
    ),
}
PLACEHOLDER = re.compile(
    r"\b(?:TODO|FIXME|TBD|XXX|CHANGEME|PLACEHOLDER)\b|\{\{[^{}\n]*\}\}"
    r"|<(?:YOUR|INSERT|REPLACE)[ _-][^<>\n]*>"
)

# Column titles, without code marks and units, that restate a canonical parameter.
TABLE_COLUMNS = {
    "ID": "id", "param_id": "id", "n": "n", "N": "n",
    "h": "h", "XMSS h": "h", "XMSS height": "h",
    "H": "H", "PORS H": "H", "PORS height": "H",
    "k": "k", "z": "z", "w": "w", "L": "L", "WOTS+C L": "L",
    "S": "S", "WOTS+C S": "S", "WOTS+C sum": "S",
    "m_max": "m_max", "Octopus cap": "m_max", "Q_max": "q_max",
    "Max signature": "max_bytes", "Max bytes": "max_bytes", "Max sig": "max_bytes", "Max sig B": "max_bytes",
    "L0 slots": "l0_slots",
}
TABLE_RULE = re.compile(r"[ \t>|:-]*-[ \t|:-]*")

# The info string of a backtick fence cannot contain backticks.
FENCE = re.compile(r"^ {0,3}(`{3,}(?!.*`)|~{3,})(.*)$")
# Code spans cannot cross a blank line, so a stray backtick stays local.
CODE_SPAN = r"(?<!`)(?P<ticks>`+)(?!`)(?:(?!\n[ \t]*\n).)*?(?<!`)(?P=ticks)(?!`)"
LABEL = r"\[(?:\\.|[^\[\]\\]|\[(?:\\.|[^\[\]\\])*\])*\]"
PATH_CHAR = r"(?:\\.|[^\s()<>\\])"
PARENS = rf"\((?:{PATH_CHAR}|\({PATH_CHAR}*\))*\)"
DESTINATION = rf"<[^<>\n]*>|(?:{PATH_CHAR}|{PARENS})*"
TITLE = r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\((?:\\.|[^)\\])*\))"""
LINK = re.compile(
    rf"(?<!\\)(?P<label>{LABEL})\([ \t\n]*(?P<inline>{DESTINATION})"
    rf"(?:[ \t\n]+{TITLE})?[ \t\n]*\)"
    # A definition ends its line. Footnotes and prose such as "[A]: exact bound" do not count.
    rf"|^(?: {{0,3}}>[ \t]?)* {{0,3}}(?!\[\^){LABEL}:[ \t]*(?:\n[ \t]*)?(?P<reference>{DESTINATION})"
    rf"(?:[ \t]+{TITLE})?[ \t\r]*$"
    r"""|<(?i:a|img)\b[^<>]*?\s(?i:href|src)\s*=\s*(?P<quote>["'])(?P<html>[^"'\n]*)(?P=quote)"""
    rf"|{CODE_SPAN}",
    re.MULTILINE | re.DOTALL,
)
ATX_HEADING = re.compile(r"^ {0,3}#{1,6}(?:[ \t]+(.*)|$)")
SETEXT_UNDERLINE = re.compile(r"^ {0,3}(?:=+|-+)[ \t]*$")
HEADING_EMPHASIS = re.compile(
    rf"{CODE_SPAN}|(?<![\w\\])(?P<mark>_{{1,3}})(?=\S)(?P<emphasis>.+?)(?<=\S)(?P=mark)(?!\w)"
)
HTML_ANCHOR = re.compile(
    r"""<[a-z][a-z0-9]*\b[^>]*?\s(?:name|id)\s*=\s*(['"])(.*?)\1""", re.IGNORECASE
)
LINE_FRAGMENT = re.compile(r"L(\d+)(?:C\d+)?(?:-L(\d+)(?:C\d+)?)?")
RUST_PROFILE = re.compile(
    r"\bpub\s+const\s+(\w+)\s*:\s*Params\s*<\s*(\d+)\s*>\s*=\s*Params\s*\{([^}]*)\}\s*;"
)


def safe_label(value: str) -> str:
    decoded = WIRE_TAG.sub(blank, unquote(value))
    if any(pattern.search(decoded) for pattern in LEAK_PATTERNS.values()):
        return "****"
    return repr(value)[1:-1]


def private_file(path: Path) -> bool:
    return any(
        part.casefold() in INTERNAL_NAMES
        or part.casefold() in {".git", ".env"}
        or part.casefold().startswith(".env.")
        for part in path.parts
    )


def blank(match: re.Match[str]) -> str:
    return re.sub(r"[^\n]", " ", match[0])


def markdown_body(source: str) -> str:
    """Blank fenced blocks and comments while preserving line numbers."""
    lines = []
    fence = ""
    for line in source.splitlines(keepends=True):
        match = FENCE.match(line)
        if fence:
            lines.append("\n")
            if match and match[1].startswith(fence) and not match[2].strip():
                fence = ""
        elif match:
            lines.append("\n")
            fence = match[1]
        else:
            lines.append(line)
    # A comment marker quoted in a code span does not open a comment.
    return re.sub(
        rf"{CODE_SPAN}|<!--.*?(?:-->|\Z)",
        lambda match: match[0] if match["ticks"] else blank(match),
        "".join(lines), flags=re.DOTALL,
    )


def heading_anchors(body: str) -> set[str]:
    headings = []
    preceding = ""
    for line in body.splitlines():
        quote_free = re.sub(r"^(?: {0,3}>[ \t]?)+", "", line)
        match = ATX_HEADING.fullmatch(quote_free)
        if match:
            headings.append(re.sub(r"[ \t]+#+[ \t]*$", "", match[1] or ""))
        elif preceding and SETEXT_UNDERLINE.fullmatch(quote_free):
            headings.append(preceding)
        preceding = "" if match else quote_free.strip()

    anchors = set()
    for heading in headings:
        heading = re.sub(rf"!?(?P<label>{LABEL})\([^)]*\)", r"\g<label>", heading)
        heading = HEADING_EMPHASIS.sub(lambda match: match["emphasis"] or match[0], heading)
        # Drop HTML tags, but keep comparisons and generics such as `Params<20>`.
        heading = re.sub(
            rf"{CODE_SPAN}|</?[A-Za-z][^>]*>",
            lambda match: match[0] if match["ticks"] else "", heading.strip(),
        )
        heading = unescape(heading).lower()
        # GitHub keeps hyphens and underscores, drops punctuation and superscript
        # digits, and uses one hyphen per space, including spaces on either side
        # of punctuation.
        slug = "".join(
            "-" if char == " " else char
            for char in heading
            if char in " -_"
            or unicodedata.category(char)[0] in "LM"
            or unicodedata.category(char) in {"Nd", "Nl", "Pc"}
        )
        anchor = slug
        counter = 1
        while anchor in anchors:
            anchor = f"{slug}-{counter}"
            counter += 1
        anchors.add(anchor)
    anchors.update(unescape(match[2]) for match in HTML_ANCHOR.finditer(body))
    return anchors


def link_destinations(body: str, offset: int = 0) -> Iterator[tuple[int, str]]:
    for match in LINK.finditer(body):
        destination = match["inline"] or match["reference"] or match["html"]
        if destination:
            yield offset + match.start(), destination
        if match["label"]:
            # Linked images carry a destination inside the enclosing link label.
            yield from link_destinations(match["label"], offset + match.start("label"))


def check_links(root: Path, source: Path, body: str, anchors: dict[Path, set[str]]) -> list[str]:
    issues = []
    for offset, destination in link_destinations(body):
        destination = unescape(re.sub(r"\\([!-/:-@\[-`{-~])", r"\1", destination.strip("<>")))
        line = body.count("\n", 0, offset) + 1
        location = f"{safe_label(source.as_posix())}:{line}"
        label = safe_label(destination)
        try:
            link = urlsplit(destination)
            path = unquote(link.path)
            if link.scheme or link.netloc:
                continue
            if path.startswith("/"):
                # GitHub resolves a leading slash from the repository root.
                target = Path(path.lstrip("/"))
            else:
                target = source.parent / path if path else source
            absolute = (root / target).resolve(strict=True)
            relative = absolute.relative_to(root)
            if private_file(relative):
                raise ValueError
        except (OSError, RuntimeError, ValueError):
            issues.append(f"{location}: broken relative link {label!r}")
            continue
        if not link.fragment:
            continue
        fragment = unquote(link.fragment)
        missing = "heading anchor"
        try:
            if absolute.suffix.lower() in MARKDOWN_SUFFIXES:
                if relative not in anchors:
                    anchors[relative] = heading_anchors(
                        markdown_body(absolute.read_text(encoding="utf-8"))
                    )
                if fragment in anchors[relative]:
                    continue
            elif lines := LINE_FRAGMENT.fullmatch(fragment):
                missing = "line"
                first, last = int(lines[1]), int(lines[2] or lines[1])
                if 1 <= first <= last <= len(absolute.read_text(encoding="utf-8").splitlines()):
                    continue
        except (OSError, UnicodeError):
            pass
        issues.append(f"{location}: missing {missing} in {label!r}")
    return issues


def check_placeholders(source: Path, body: str) -> list[str]:
    prose = re.sub(CODE_SPAN, blank, body, flags=re.DOTALL)
    return [
        f"{safe_label(source.as_posix())}:{number}: unreplaced placeholder"
        for number, line in enumerate(prose.split("\n"), 1)
        if PLACEHOLDER.search(line)
    ]


def table_cells(line: str) -> list[str]:
    return [cell.strip() for cell in re.split(r"(?<!\\)\|", line.strip(" \t\r>").strip("|"))]


def check_tables(source: Path, body: str, profiles: tuple) -> list[str]:
    """Compare parameter columns of Markdown profile tables with the canonical values."""
    canonical = {
        profile.name: {
            "id": profile.profile_id, "n": profile.params.n, "h": profile.params.h,
            "H": profile.params.H, "k": profile.params.k, "z": profile.params.z,
            "w": profile.params.w, "L": profile.params.L, "S": profile.params.S,
            "m_max": profile.m_max, "q_max": profile.params.q_max,
            "max_bytes": profile.max_sig_bytes, "l0_slots": profile.l0_slots,
        }
        for profile in profiles
    }
    issues = []
    titles = []
    combined_height = False
    lines = body.split("\n")
    for number, line in enumerate(lines, 1):
        if "|" not in line:
            titles = []
            continue
        cells = table_cells(line)
        following = lines[number].rstrip("\r") if number < len(lines) else ""
        if "|" in following and TABLE_RULE.fullmatch(following):
            combined_height = any(cell.replace("`", "") == "h (Q_max)" for cell in cells)
            titles = [re.sub(r"[`*]|\s*\([^)]*\)", "", cell).strip() for cell in cells]
            continue
        row = dict(zip(titles, (cell.strip("`* ") for cell in cells), strict=False))
        expected = canonical.get(row.get("Profile", ""))
        if expected is None:
            continue
        for title, cell in row.items():
            field = TABLE_COLUMNS.get(title)
            if field == "h" and combined_height:
                height, separator, budget = cell.partition(" (")
                if separator and budget.rstrip(")").replace(",", "") == str(expected["q_max"]):
                    cell = height.strip("`")
            if field == "max_bytes":
                cell = cell.removesuffix(" B")
            if field and cell.replace(",", "") != str(expected[field]):
                issues.append(
                    f"{safe_label(source.as_posix())}:{number}: stale {title} for {row['Profile']} "
                    f"(found {safe_label(cell)}, expected {expected[field]})"
                )
    return issues


def accessor_arms(source: str, name: str) -> dict[str, str]:
    """Parse only the complete production match used by Params accessors."""
    method = re.search(
        rf"\bfn\s+{name}\(self\)\s*->\s*usize\s*\{{\s*match\s+self\.id\s*\{{"
        r"((?:[^{}]|\{[^{}]*\})*)\}\s*\}", source,
    )
    if not method:
        raise ValueError
    body = re.sub(r"#\[cfg\(test\)\]\s*TEST_CAPPED_ID\s*=>\s*0,", "", method[1])
    arm = re.compile(
        r"(\d+|_)\s*=>\s*(?:(self\.l|\d+)\s*,|"
        r"\{\s*assert!\([^{};]+\);\s*(\d+)\s*\}\s*,?)\s*"
    )
    values = {}
    body = body.strip()
    while body:
        match = arm.match(body)
        if not match or match[1] in values or "_" in values:
            raise ValueError
        values[match[1]] = match[2] or match[3]
        body = body[match.end():]
    if "_" not in values:
        raise ValueError
    return values


def check_parameters(rust_source: str, profiles: tuple, limits: dict) -> list[str]:
    rust_profiles = {}
    issues = []
    rust_source = re.sub(r"//[^\n]*|/\*.*?\*/", "", rust_source, flags=re.DOTALL)
    for constant, width, body in RUST_PROFILE.findall(rust_source):
        try:
            fields = {}
            for field in body.split(","):
                if field.strip():
                    key, value = (part.strip() for part in field.split(":", 1))
                    fields[key] = value[1:-1] if key == "name" else int(value.replace("_", ""), 0)
            profile_id = fields.pop("id")
        except (KeyError, ValueError):
            issues.append(f"{RUST_PARAMS}: cannot read profile {safe_label(constant)}")
            continue
        if profile_id in rust_profiles:
            issues.append(f"{RUST_PARAMS}: duplicate profile ID {profile_id}")
        rust_profiles[profile_id] = {"n": int(width), **fields}

    for field in ("top_digit_cap", "short_chains"):
        try:
            arms = accessor_arms(rust_source, field)
        except ValueError:
            issues.append(f"{RUST_PARAMS}: cannot read {field} accessor")
            continue
        for profile_id, fields in rust_profiles.items():
            value = arms.get(str(profile_id), arms["_"])
            fields[field] = fields.get("l") if value == "self.l" else int(value)

    if set(rust_profiles) != PROFILE_IDS:
        missing = sorted(PROFILE_IDS - rust_profiles.keys())
        extra = sorted(rust_profiles.keys() - PROFILE_IDS)
        issues.append(f"{RUST_PARAMS}: expected profile IDs 1 through 8 (missing {missing}, extra {extra})")
    for profile in profiles:
        params = profile.params
        rust = rust_profiles.get(profile.profile_id)
        if rust is None:
            continue
        expected = {
            "name": params.name, "n": params.n, "xmss_height": params.h,
            "pors_height": params.H, "k": params.k, "z": params.z, "w": params.w,
            "l": params.L, "s": params.S, "m_max": profile.m_max,
        }
        expected["top_digit_cap"], expected["short_chains"] = limits[profile.profile_id]
        for field, value in expected.items():
            if rust.get(field) != value:
                actual = safe_label(repr(rust.get(field)))
                wanted = safe_label(repr(value))
                issues.append(
                    f"{RUST_PARAMS}: profile {profile.profile_id} {field} mismatch "
                    f"(Rust {actual}, Python {wanted})"
                )
    return issues


def check_hygiene(root: Path) -> list[str]:
    try:
        listing = subprocess.run(
            ["git", "ls-files", "-z", "--", *TRACKED_PATHS],
            cwd=root, capture_output=True, check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return ["Unable to list tracked PORS-S1 files with git"]

    issues = []
    markdown = {}
    rust_source = None
    for name in sorted(set(listing.split(b"\0")) - {b""}):
        path = Path(os.fsdecode(name))
        filename = WIRE_TAG.sub(blank, f"/{path.as_posix()}")
        label = safe_label(filename).removeprefix("/")
        for kind, pattern in LEAK_PATTERNS.items():
            if pattern.search(filename):
                issues.append(f"{label}: {kind} in tracked filename")
        if private_file(path):
            issues.append(f"{label}: forbidden internal file")
            continue
        try:
            absolute = (root / path).resolve(strict=True)
            if private_file(absolute.relative_to(root)):
                raise ValueError
            if (root / path).is_symlink():
                # The symlink itself is the tracked content.
                source = os.readlink(root / path)
            else:
                source = absolute.read_bytes().decode("utf-8", errors="replace")
        except (OSError, RuntimeError, ValueError):
            issues.append(f"{label}: cannot read tracked file inside the repository")
            continue
        for number, line in enumerate(source.splitlines(), 1):
            line = WIRE_TAG.sub(blank, line)
            if path in CONTACT_DOCS:
                line = LEAK_PATTERNS["email address"].sub(
                    lambda match: blank(match) if match[0] == CONTACT else match[0], line
                )
            for kind, pattern in LEAK_PATTERNS.items():
                if pattern.search(line):
                    issues.append(f"{label}:{number}: {kind}")
        if path.suffix.lower() in MARKDOWN_SUFFIXES:
            markdown[path] = markdown_body(source)
        if path == RUST_PARAMS:
            rust_source = source

    anchors = {path: heading_anchors(body) for path, body in markdown.items()}
    for path, body in markdown.items():
        issues.extend(check_links(root, path, body, anchors))
        issues.extend(check_placeholders(path, body))
    if rust_source is None:
        issues.append(f"{RUST_PARAMS}: missing tracked parameter table")

    # The DP table contains experimental rows too. The existing canonical
    # profiles supply the wire IDs and m_max where the DP row omits it.
    try:
        from pors_s1_security_dp import ParamSet
        from pors_s1_t3_degradation import PROFILES_7, CanonicalProfile
        from pors_s1_v2_unified_dp import PROFILES_V2

        # ID 8 is also used by the standalone SHA-256 engine and design probes.
        (v2,) = (p for p in PROFILES_V2 if p.track == "unified-evm-core")
        limits = {p.profile_id: (p.params.L, 0) for p in PROFILES_7}
        limits[v2.param_id] = (
            v2.L if v2.top_digit_cap is None else v2.top_digit_cap, v2.short_chains
        )
        params = ParamSet(v2.name, v2.n, v2.h, v2.q_max, v2.H, v2.k, v2.z, v2.w, v2.L, v2.S)
        profiles = (*PROFILES_7, CanonicalProfile(v2.param_id, params, v2.m_max))
    except (ImportError, KeyError, RuntimeError, SyntaxError, TypeError, ValueError):
        return [*issues, f"{PYTHON_PARAMS}: cannot load the canonical Python parameter table"]
    if sorted(profile.profile_id for profile in profiles) != sorted(PROFILE_IDS):
        return [*issues, f"{PYTHON_PARAMS}: reference profile IDs must be exactly 1 through 8"]

    if rust_source is not None:
        issues.extend(check_parameters(rust_source, profiles, limits))
    for path, body in markdown.items():
        issues.extend(check_tables(path, body, profiles))
    return issues


def main() -> int:
    issues = check_hygiene(ROOT)
    if issues:
        print("\n".join(issues), file=sys.stderr)
        return 1
    print("PORS-S1 hygiene checks passed (Markdown links and tables, tracked files, profiles 1–8).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
