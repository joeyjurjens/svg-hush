from __future__ import annotations

import re
import time

import pytest
import svg_hush
from svg_hush import InvalidSvgError, NotSvgError, SvgHushError

SVG = 'xmlns="http://www.w3.org/2000/svg"'
XLINK = 'xmlns:xlink="http://www.w3.org/1999/xlink"'

# Every payload here must come out without anything that can run script or
# call a third party. The marker regex is what must never survive.
UNSAFE = re.compile(
    r"<script|javascript:|vbscript:|\bon[a-z]+\s*=|<iframe|<foreignObject|"
    r"@import|=\s*[\"']https?://evil|url\(\s*[\"']?https?://|<!ENTITY|<!\[CDATA\[|"
    r"xhtml",
    re.IGNORECASE,
)

ATTACKS = {
    "script element": f"<svg {SVG}><script>alert(1)</script><rect/></svg>",
    "mixed case script": f"<svg {SVG}><ScRiPt>alert(1)</ScRiPt></svg>",
    "onload attribute": f'<svg {SVG} onload="alert(1)"><rect/></svg>',
    "onclick on child": f'<svg {SVG}><rect onclick="alert(1)"/></svg>',
    "javascript link": (
        f'<svg {SVG} {XLINK}><a xlink:href="javascript:alert(1)"><text>x</text></a>'
        "</svg>"
    ),
    "javascript href": f'<svg {SVG}><a href="javascript:alert(1)"><text>x</text></a></svg>',
    "svg in data url": (
        f'<svg {SVG}><use href="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+"/>'
        "</svg>"
    ),
    "html in data url": (
        f'<svg {SVG}><image href="data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="/>'
        "</svg>"
    ),
    "foreignObject iframe": (
        f'<svg {SVG}><foreignObject><iframe src="javascript:alert(1)"></iframe>'
        "</foreignObject></svg>"
    ),
    "foreignObject body": (
        f'<svg {SVG}><foreignObject><body onload="alert(1)"/></foreignObject></svg>'
    ),
    "css import": f"<svg {SVG}><style>@import url(https://evil/x.css);</style><rect/></svg>",
    "css url in style attribute": (
        f'<svg {SVG}><rect style="fill:url(https://evil/x)"/></svg>'
    ),
    "external image": f'<svg {SVG}><image href="https://evil/track.png"/></svg>',
    "external use": f'<svg {SVG}><use href="https://evil/x.svg#a"/></svg>',
    "xhtml namespace script": (
        f'<svg {SVG} xmlns:x="http://www.w3.org/1999/xhtml">'
        "<x:script>alert(1)</x:script></svg>"
    ),
    "entity expansion": (
        f'<!DOCTYPE svg [<!ENTITY x "<script>alert(1)</script>">]><svg {SVG}>&x;</svg>'
    ),
    "cdata script": f"<svg {SVG}><![CDATA[<script>alert(1)</script>]]><rect/></svg>",
    "animate event handler": (
        f'<svg {SVG}><rect><animate attributeName="onclick" to="alert(1)"/></rect></svg>'
    ),
}


@pytest.mark.parametrize("name", ATTACKS)
def test_attack_is_neutralised(name: str) -> None:
    try:
        cleaned = svg_hush.sanitize(ATTACKS[name])
    except InvalidSvgError:
        return  # refusing the input is also a safe outcome
    assert not UNSAFE.search(cleaned), cleaned


def test_href_set_by_animation_is_inert() -> None:
    # The `set` element is kept, but without attributeName it changes nothing.
    cleaned = svg_hush.sanitize(
        f'<svg {SVG}><a href="#"><set attributeName="href" to="javascript:x"/>'
        "<text>x</text></a></svg>"
    )
    assert "attributeName" not in cleaned


def test_external_urls_are_not_left_pointing_at_other_hosts() -> None:
    cleaned = svg_hush.sanitize(f'<svg {SVG}><image href="https://evil/t.png"/></svg>')
    assert "evil" not in cleaned


def test_legitimate_drawing_is_unchanged() -> None:
    logo = (
        f'<svg {SVG} viewBox="0 0 10 10"><defs><linearGradient id="g">'
        '<stop offset="0" stop-color="red"/></linearGradient></defs>'
        '<rect width="10" height="10" fill="url(#g)"/><use href="#g"/></svg>'
    )
    cleaned = svg_hush.sanitize(logo)
    for part in (
        'viewBox="0 0 10 10"',
        '<linearGradient id="g">',
        'stop-color="red"',
        'fill="url(#g)"',
        'href="#g"',
    ):
        assert part in cleaned


class TestDataUrls:
    PNG = f'<svg {SVG}><image href="data:image/png;base64,iVBORw0KGgo="/></svg>'
    WEBP = f'<svg {SVG}><image href="data:image/webp;base64,UklGRg=="/></svg>'

    def test_standard_images_are_kept_by_default(self) -> None:
        assert "data:image/png" in svg_hush.sanitize(self.PNG)

    def test_unlisted_types_are_dropped_by_default(self) -> None:
        assert "data:" not in svg_hush.sanitize(self.WEBP)

    def test_extra_type_can_be_allowed(self) -> None:
        cleaned = svg_hush.sanitize(
            self.WEBP, data_url_types=svg_hush.STANDARD_IMAGE_TYPES | {"image/webp"}
        )
        assert "data:image/webp" in cleaned

    def test_empty_collection_drops_every_data_url(self) -> None:
        assert "data:" not in svg_hush.sanitize(self.PNG, data_url_types=())

    def test_type_matching_ignores_case(self) -> None:
        assert "data:" in svg_hush.sanitize(self.PNG, data_url_types=["IMAGE/PNG"])

    def test_single_string_is_a_clear_type_error(self) -> None:
        with pytest.raises(TypeError, match="collection of MIME types"):
            svg_hush.sanitize(self.PNG, data_url_types="image/png")

    @pytest.mark.parametrize("bad", ["png", "image/*", "", "image/", "/png", 5])
    def test_malformed_type_is_a_clear_value_error(self, bad: object) -> None:
        with pytest.raises(ValueError, match="expected 'type/subtype'"):
            svg_hush.sanitize(self.PNG, data_url_types=[bad])  # ty: ignore[no-matching-overload]


class TestInputsAndOutputs:
    def test_str_in_str_out(self) -> None:
        assert isinstance(svg_hush.sanitize(f"<svg {SVG}/>"), str)

    def test_bytes_in_bytes_out(self) -> None:
        assert isinstance(svg_hush.sanitize(f"<svg {SVG}/>".encode()), bytes)

    def test_bytearray_and_memoryview_are_accepted(self) -> None:
        raw = f"<svg {SVG}/>".encode()
        assert isinstance(svg_hush.sanitize(bytearray(raw)), bytes)
        assert isinstance(svg_hush.sanitize(memoryview(raw)), bytes)

    def test_non_ascii_text_survives(self) -> None:
        cleaned = svg_hush.sanitize(f"<svg {SVG}><text>Zoë \u2013 日本語</text></svg>")
        assert "Zoë \u2013 日本語" in cleaned

    def test_str_with_a_non_utf8_declaration_keeps_its_characters(self) -> None:
        declared = f'<?xml version="1.0" encoding="ISO-8859-1"?><svg {SVG}><text>café</text></svg>'
        assert "café" in svg_hush.sanitize(declared)

    def test_bytes_are_decoded_with_their_declared_encoding(self) -> None:
        declared = f'<?xml version="1.0" encoding="ISO-8859-1"?><svg {SVG}><text>café</text></svg>'
        assert "café" in svg_hush.sanitize(declared.encode("latin-1")).decode()

    def test_utf16_input(self) -> None:
        raw = f"<svg {SVG}><text>café</text></svg>".encode("utf-16")
        assert "café" in svg_hush.sanitize(raw).decode()

    def test_output_is_stable_when_sanitized_again(self) -> None:
        once = svg_hush.sanitize(ATTACKS["onload attribute"])
        assert svg_hush.sanitize(once) == once


class TestErrors:
    def test_malformed_xml_says_where(self) -> None:
        with pytest.raises(InvalidSvgError, match=r"XML parsing error: 1:\d+ "):
            svg_hush.sanitize(f"<svg {SVG}><rect></svg>")

    @pytest.mark.parametrize("text", ["", "hello", "<svg"])
    def test_garbage_is_invalid_svg(self, text: str) -> None:
        with pytest.raises(InvalidSvgError):
            svg_hush.sanitize(text)

    @pytest.mark.parametrize(
        "text",
        [
            "<html><body><p>hi</p></body></html>",
            '<svg xmlns="http://www.w3.org/1999/xhtml"><script>x</script></svg>',
        ],
    )
    def test_xml_that_is_not_svg(self, text: str) -> None:
        # Pins the upstream error text we translate, see _NO_SVG_ELEMENTS.
        with pytest.raises(NotSvgError, match="not an SVG image"):
            svg_hush.sanitize(text)

    def test_root_element_that_is_not_svg(self) -> None:
        with pytest.raises(NotSvgError, match="not an SVG image"):
            svg_hush.sanitize(f"<g {SVG}><rect/></g>")

    def test_hierarchy(self) -> None:
        assert issubclass(NotSvgError, InvalidSvgError)
        assert issubclass(InvalidSvgError, SvgHushError)
        assert issubclass(InvalidSvgError, ValueError)

    def test_no_traceback_noise_from_the_rust_layer(self) -> None:
        with pytest.raises(InvalidSvgError) as excinfo:
            svg_hush.sanitize("hello")
        assert excinfo.value.__cause__ is None
        assert excinfo.value.__suppress_context__


class TestRobustness:
    def test_nested_entity_expansion_is_not_a_denial_of_service(self) -> None:
        lol = (
            '<!DOCTYPE svg [<!ENTITY a "aaaaaaaaaa">'
            '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
            '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">'
            '<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">]>'
            f"<svg {SVG}><text>&d;</text></svg>"
        )
        start = time.monotonic()
        try:
            cleaned = svg_hush.sanitize(lol)
        except InvalidSvgError:
            cleaned = ""
        assert time.monotonic() - start < 5
        assert len(cleaned) < 100_000

    def test_large_document(self) -> None:
        body = "<rect width='1' height='1'/>" * 50_000
        cleaned = svg_hush.sanitize(f"<svg {SVG}>{body}</svg>")
        assert cleaned.count("<rect") == 50_000

    def test_runs_in_threads(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        def work(_: int) -> bool:
            return "<script" not in svg_hush.sanitize(ATTACKS["script element"])

        with ThreadPoolExecutor(8) as pool:
            assert all(pool.map(work, range(200)))


def test_version_is_exposed() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", svg_hush.__version__)
