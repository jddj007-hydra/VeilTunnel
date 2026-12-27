"""Check local links, heading fragments and JSON examples without opening remote URLs."""
import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt


def reject_constant(value):
    # Python accepts NaN and Infinity by default. The example configs must be JSON.
    raise ValueError(f"unexpected constant {value}")


def heading_ids(tokens):
    ids = set()
    for index, token in enumerate(tokens):
        if token.type != "heading_open":
            continue
        text = "".join(child.content for child in tokens[index + 1].children)
        base = re.sub(r"[^\w\s-]", "", text.strip().lower()).replace(" ", "-")
        name, suffix = base, 0
        while name in ids:
            suffix += 1
            name = f"{base}-{suffix}"
        ids.add(name)
    return ids


def check(root, package):
    if package:
        pages = sorted(root.glob("*.md"))
        if not (root / "gateways.md").is_file():
            raise SystemExit(f"Missing gateway entry point in {root}")
    else:
        pages = [root / "README.md", root / "src/Veil.Server/PACKAGE.md", *sorted((root / "docs").rglob("*.md"))]
    parser = MarkdownIt().enable("table")
    documents = {page: parser.parse(page.read_text(encoding="utf-8")) for page in pages}
    anchors = {page: heading_ids(tokens) for page, tokens in documents.items()}
    errors = []
    links = blocks = 0
    for page, tokens in documents.items():
        for token in tokens:
            if token.type == "fence" and token.info.strip().lower() == "json":
                blocks += 1
                try:
                    json.loads(token.content, parse_constant=reject_constant)
                except json.JSONDecodeError as exc:
                    line = token.map[0] + 1 + exc.lineno
                    errors.append(f"{page.relative_to(root)}:{line} - invalid JSON: {exc.msg}")
                except ValueError as exc:
                    errors.append(f"{page.relative_to(root)}:{token.map[0]+1} - invalid JSON: {exc}")
            if token.type != "inline":
                continue
            for item in token.children:
                if item.type not in ("link_open", "image"):
                    continue
                href = item.attrGet("href" if item.type == "link_open" else "src")
                url = urlsplit(href)
                if url.scheme or url.netloc:
                    continue
                links += 1
                target = (page.parent / unquote(url.path)).resolve() if url.path else page
                location = f"{page.relative_to(root)}:{token.map[0] + 1}"
                if not target.is_relative_to(root) or not target.exists():
                    errors.append(f"{location} - missing local target: {href}")
                elif target in anchors and url.fragment and unquote(url.fragment) not in anchors[target]:
                    errors.append(f"{location} - unknown heading: {href}")
    for error in errors:
        print(error, file=sys.stderr)
    print(f"{root.name}: {len(pages)} documents, {links} local links, {blocks} JSON blocks, {len(errors)} errors")
    return int(bool(errors))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--package", type=Path, help="Directory containing an unpacked gateway's gateways.md")
    args = cli.parse_args()
    base = args.package.resolve() if args.package else Path(__file__).resolve().parents[1]
    raise SystemExit(check(base, args.package is not None))
