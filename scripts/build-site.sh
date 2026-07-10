#!/usr/bin/env bash
# scripts/build-site.sh
# Assemble the GitHub Pages site into site/.
# Output: site/index.html is the current-status homepage. Frozen design records
# are published only under site/historical/.
# Run locally: bash scripts/build-site.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPOSITORY="${GITHUB_REPOSITORY:-NikolayS/pg_brakes}"
REVISION="${GITHUB_SHA:-$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || printf '%s' main)}"

copy_markdown_for_pages() {
  local source_path="$1"
  local destination_path="$2"

  python3 - "${source_path}" "${destination_path}" "${REPO_ROOT}" \
    "https://github.com/${REPOSITORY}/blob/${REVISION}" <<'PY'
import posixpath
import re
import sys
from pathlib import Path
from urllib.parse import quote

source = Path(sys.argv[1]).resolve()
destination = Path(sys.argv[2])
repository_root = Path(sys.argv[3]).resolve()
blob_root = sys.argv[4].rstrip("/")
source_directory = source.relative_to(repository_root).parent.as_posix()


def absolute_repository_link(raw_destination: str) -> str:
    leading = raw_destination[: len(raw_destination) - len(raw_destination.lstrip())]
    trailing = raw_destination[len(raw_destination.rstrip()) :]
    value = raw_destination.strip()
    if not value:
        return raw_destination

    wrapped = value.startswith("<") and ">" in value
    if wrapped:
        closing = value.index(">")
        link = value[1:closing]
        suffix = value[closing + 1 :]
    else:
        link, separator, title = value.partition(" ")
        suffix = f"{separator}{title}" if separator else ""

    if (
        link.startswith(("#", "/", "//"))
        or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", link)
    ):
        return raw_destination

    path, fragment_separator, fragment = link.partition("#")
    normalized = posixpath.normpath(posixpath.join(source_directory, path))
    if normalized == ".." or normalized.startswith("../"):
        raise SystemExit(f"Markdown link escapes repository: {source}: {link}")
    encoded_path = quote(normalized, safe="/@:+~")
    absolute = f"{blob_root}/{encoded_path}"
    if fragment_separator:
        absolute += f"#{fragment}"
    rendered = f"<{absolute}>" if wrapped else absolute
    return f"{leading}{rendered}{suffix}{trailing}"


text = source.read_text(encoding="utf-8")
text = re.sub(
    r"(!?\[[^\]]*\]\()([^)]+)(\))",
    lambda match: (
        match.group(1)
        + absolute_repository_link(match.group(2))
        + match.group(3)
    ),
    text,
)
text = re.sub(
    r"(?m)^(\s{0,3}\[[^\]]+\]:\s*)(\S+)(.*)$",
    lambda match: (
        match.group(1)
        + absolute_repository_link(match.group(2))
        + match.group(3)
    ),
    text,
)
destination.write_text(text, encoding="utf-8")
PY
}

echo "Building site from ${REPO_ROOT} ..."

python3 "${REPO_ROOT}/scripts/check-capabilities.py"

rm -rf "${REPO_ROOT}/site"
mkdir -p "${REPO_ROOT}/site/historical"

cp "${REPO_ROOT}/docs/index.html"         "${REPO_ROOT}/site/index.html"
copy_markdown_for_pages "${REPO_ROOT}/README.md" "${REPO_ROOT}/site/CURRENT.md"
cp "${REPO_ROOT}/capabilities.json"        "${REPO_ROOT}/site/capabilities.json"
copy_markdown_for_pages "${REPO_ROOT}/docs/capabilities.md" "${REPO_ROOT}/site/capabilities.md"
cp "${REPO_ROOT}/docs/spec/brief.html"     "${REPO_ROOT}/site/historical/brief.html"
copy_markdown_for_pages "${REPO_ROOT}/docs/spec/brief.md" "${REPO_ROOT}/site/historical/brief.md"
copy_markdown_for_pages "${REPO_ROOT}/docs/spec/SPEC.md" "${REPO_ROOT}/site/historical/SPEC.md"
copy_markdown_for_pages "${REPO_ROOT}/docs/spec/decisions.md" "${REPO_ROOT}/site/historical/decisions.md"

touch "${REPO_ROOT}/site/.nojekyll"

python3 - "${REPO_ROOT}/site" <<'PY'
from html.parser import HTMLParser
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

site = Path(sys.argv[1]).resolve()
errors = []

for markdown in site.rglob("*.md"):
    text = markdown.read_text(encoding="utf-8")
    destinations = re.findall(r"!?\[[^\]]*\]\(([^)]+)\)", text)
    destinations += re.findall(r"(?m)^\s{0,3}\[[^\]]+\]:\s*(\S+)", text)
    for raw_destination in destinations:
        value = raw_destination.strip()
        if value.startswith("<") and ">" in value:
            value = value[1 : value.index(">")]
        else:
            value = value.split(" ", 1)[0]
        if not urlsplit(value).scheme and not value.startswith(("#", "//")):
            errors.append(f"{markdown.relative_to(site)}: local Markdown link {value}")


class HtmlLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.destinations = []

    def handle_starttag(self, _tag, attributes) -> None:
        self.destinations.extend(
            value
            for key, value in attributes
            if key in {"href", "src"} and value is not None
        )


for html in site.rglob("*.html"):
    parser = HtmlLinks()
    parser.feed(html.read_text(encoding="utf-8"))
    for destination in parser.destinations:
        parsed = urlsplit(destination)
        if parsed.scheme or destination.startswith(("#", "//")) or not parsed.path:
            continue
        path = unquote(parsed.path)
        target = site / path.lstrip("/") if path.startswith("/") else html.parent / path
        if not target.exists():
            errors.append(f"{html.relative_to(site)}: missing HTML target {destination}")

if errors:
    raise SystemExit("Pages link audit failed:\n" + "\n".join(errors))
print("Pages link audit passed")
PY

echo "Site built:"
ls -lh "${REPO_ROOT}/site"
