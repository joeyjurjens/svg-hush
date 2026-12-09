"""Make untrusted SVG files safe to host.

Python bindings for Cloudflare's `svg-hush`_ (Rust). It removes scripts, event
handlers, external references and other abusable features, and keeps everything
that is needed to draw the image.

>>> import svg_hush
>>> dirty = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect/></svg>'
>>> b"<script" in svg_hush.sanitize(dirty)
False

.. _svg-hush: https://github.com/cloudflare/svg-hush
"""

import re
from collections.abc import Iterable
from typing import overload

from . import _core

__all__ = [
    "STANDARD_IMAGE_TYPES",
    "InvalidSvgError",
    "NotSvgError",
    "SvgHushError",
    "__version__",
    "sanitize",
]

__version__: str = _core.__version__


class SvgHushError(Exception):
    """Base class for every error raised by this package."""


class InvalidSvgError(SvgHushError, ValueError):
    """The input is not well-formed XML, so it can't be sanitized.

    Also a :class:`ValueError`, so Django forms and DRF serializers can catch it
    like any other validation failure. The message says where parsing failed,
    for example ``XML parsing error: 1:23 Unexpected end of stream``.
    """


class NotSvgError(InvalidSvgError):
    """The input is well-formed XML, but nothing SVG is left after sanitizing.

    For example an HTML page, or an XML file whose root element isn't ``svg``.
    """


STANDARD_IMAGE_TYPES: frozenset[str] = frozenset(
    {"image/jpeg", "image/png", "image/gif"}
)
"""``data:`` URL types kept by default. Same as Cloudflare's own preset.

Only add types that browsers *render*: an unrecognised type in a ``data:`` URL
makes the browser download it instead.
"""

_MIME_TYPE = re.compile(r"^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$")
_XML_ENCODING = re.compile(r"\A(\s*<\?xml[^>]*?\bencoding\s*=\s*)([\"'])[^\"']*\2")
_SVG_ROOT = re.compile(rb"\A\s*(?:<\?xml[^>]*\?>\s*)?<(?:[A-Za-z_][\w.-]*:)?svg[\s/>]")

# Upstream's wording for XML that holds nothing SVG. The tests pin it, so a
# changed message fails the dependency bump instead of changing behaviour.
_NO_SVG_ELEMENTS = "No acceptable SVG elements found"
_NOT_SVG = "the input is not an SVG image: no <svg> content is left after sanitizing"


def _mime_types(data_url_types: Iterable[str]) -> list[str]:
    if isinstance(data_url_types, str | bytes):
        raise TypeError(
            "data_url_types must be a collection of MIME types such as "
            f"{{'image/png'}}, not a single {type(data_url_types).__name__}: "
            f"{data_url_types!r}"
        )

    mime_types = []
    for mime_type in data_url_types:
        cleaned = mime_type.strip().lower() if isinstance(mime_type, str) else ""
        if not _MIME_TYPE.match(cleaned):
            raise ValueError(
                f"invalid data URL type {mime_type!r}: expected 'type/subtype', "
                "for example 'image/png' (wildcards like 'image/*' are not "
                "supported, list every type you want to keep)"
            )
        mime_types.append(cleaned)
    return mime_types


@overload
def sanitize(
    svg: str, *, data_url_types: Iterable[str] = STANDARD_IMAGE_TYPES
) -> str: ...
@overload
def sanitize(
    svg: bytes | bytearray | memoryview,
    *,
    data_url_types: Iterable[str] = STANDARD_IMAGE_TYPES,
) -> bytes: ...
def sanitize(
    svg: str | bytes | bytearray | memoryview,
    *,
    data_url_types: Iterable[str] = STANDARD_IMAGE_TYPES,
) -> str | bytes:
    """Return a safe version of ``svg``.

    ``str`` in gives ``str`` out, bytes-like in gives ``bytes`` out. The GIL is
    released while sanitizing, so it can run in threads.

    Args:
        svg: The untrusted SVG document.
        data_url_types: MIME types of ``data:`` URLs to keep, for example images
            embedded in the SVG. All other ``data:`` URLs are removed. Defaults to
            :data:`STANDARD_IMAGE_TYPES`; pass ``()`` to remove every ``data:`` URL.

    Raises:
        InvalidSvgError: ``svg`` is not well-formed XML.
        NotSvgError: ``svg`` is XML, but not an SVG image.
        TypeError: ``data_url_types`` is a single string instead of a collection.
        ValueError: ``data_url_types`` contains something that isn't ``type/subtype``.
    """
    mime_types = _mime_types(data_url_types)
    if isinstance(svg, str):
        # A str is already decoded. We encode it as UTF-8, so a declaration that
        # says anything else would make the parser misread every non-ASCII character.
        data = _XML_ENCODING.sub(r"\1\2utf-8\2", svg, count=1).encode()
    else:
        data = bytes(svg)

    try:
        cleaned = _core.sanitize(data, mime_types)
    except ValueError as error:
        if _NO_SVG_ELEMENTS in str(error):
            raise NotSvgError(_NOT_SVG) from None
        raise InvalidSvgError(str(error)) from None

    # The filter refuses input without SVG elements. This catches a document
    # whose root element is something else, such as a bare <g>.
    if not _SVG_ROOT.match(cleaned):
        raise NotSvgError(_NOT_SVG)

    return cleaned.decode() if isinstance(svg, str) else cleaned
