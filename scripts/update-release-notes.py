"""Replace the generated container section while preserving maintainer release notes."""

import json
import re
import sys
from pathlib import Path


def merge(body: str, section: str) -> str:
    start = "<!-- hc-container-images -->"
    end = "<!-- /hc-container-images -->"
    markers = list(re.finditer(r"^<!-- /?hc-container-images -->(?=\r?$)", body, re.M))
    newline = "\r\n" if "\r\n" in body else "\n"
    section = section.rstrip("\n").replace("\n", newline)
    if not markers:
        if body and not body.endswith("\n"):
            body += newline
        return body + (newline if body else "") + section + newline
    if [m.group() for m in markers] != [start, end]:
        raise ValueError("expected a single complete container image section in release notes")
    return body[: markers[0].start()] + section + body[markers[1].end() :]


if __name__ == "__main__":
    release = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    section = Path(sys.argv[2]).read_text(encoding="utf-8")
    try:
        sys.stdout.write(merge(release["body"] or "", section))
    except ValueError as error:
        sys.exit(str(error))
