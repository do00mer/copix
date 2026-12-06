"""Reflection-context analysis: distinguish executable injection from inert reflection.

Parses the probe response with the standard-library HTML parser and classifies
where a unique marker actually lands in the document structure. A substring match
alone is never treated as executable XSS.
"""
from __future__ import annotations

from html.parser import HTMLParser

INERT_CONTAINERS = {"textarea", "title", "style", "template", "noscript", "xmp", "iframe"}
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
             "meta", "param", "source", "track", "wbr"}
EXECUTABLE_CONTEXTS = {"element", "event_attribute", "javascript_url"}
INERT_CONTEXTS = {"attribute", "text", "comment", "inert_container", "encoded"}


class ReflectionParser(HTMLParser):
    def __init__(self, token: str, marker_tag: str):
        super().__init__(convert_charrefs=True)
        self.token = token
        self.marker_tag = marker_tag.lower()
        self.contexts: list[dict] = []
        self._stack: list[str] = []

    def _parent(self) -> str | None:
        return self._stack[-1] if self._stack else None

    def handle_starttag(self, tag, attrs):
        if tag == self.marker_tag:
            parent = self._parent()
            if parent in INERT_CONTAINERS or parent == "script":
                self.contexts.append({"context": "inert_container",
                                      "detail": f"marker tag inside <{parent}>"})
            else:
                self.contexts.append({"context": "element",
                                      "detail": f"<{tag}> parsed as a real element"
                                                + (f" inside <{parent}>" if parent else "")})
        for name, value in attrs:
            if value and self.token in value:
                lowered = name.lower()
                if lowered.startswith("on"):
                    context = "event_attribute"
                elif lowered in ("href", "src", "action", "formaction", "xlink:href") \
                        and value.strip().lower().startswith("javascript:"):
                    context = "javascript_url"
                else:
                    context = "attribute"
                self.contexts.append({"context": context,
                                      "detail": f"token in {name} attribute of <{tag}>"})
        if tag not in VOID_TAGS:
            self._stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID_TAGS and self._stack and self._stack[-1] == tag:
            self._stack.pop()

    def handle_endtag(self, tag):
        if tag in self._stack:
            while self._stack and self._stack[-1] != tag:
                self._stack.pop()
            if self._stack:
                self._stack.pop()

    def handle_data(self, data):
        if self.token not in data:
            return
        parent = self._parent()
        if parent == "script":
            self.contexts.append({"context": "script",
                                  "detail": "token inside script data (JS context unproven)"})
        elif parent in INERT_CONTAINERS:
            self.contexts.append({"context": "inert_container",
                                  "detail": f"token inside <{parent}>"})
        else:
            self.contexts.append({"context": "text",
                                  "detail": "token present as text (encoded or non-structural)"})

    def handle_comment(self, data):
        if self.token in data:
            self.contexts.append({"context": "comment", "detail": "token inside an HTML comment"})


def classify_reflection(html: str, token: str, marker_tag: str) -> list[dict]:
    parser = ReflectionParser(token, marker_tag)
    try:
        parser.feed(html[:400_000])
        parser.close()
    except Exception:  # noqa: BLE001 - malformed HTML must not abort verification
        pass
    return parser.contexts


def strongest_context(contexts: list[dict]) -> str:
    """Return the strongest observed context: executable > script > inert > none."""
    kinds = {c["context"] for c in contexts}
    if kinds & EXECUTABLE_CONTEXTS:
        return "executable"
    if "script" in kinds:
        return "script"
    if kinds & INERT_CONTEXTS:
        return "inert"
    return "none"