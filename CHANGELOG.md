# Changelog

Versions of these bindings are independent of the svg-hush crate they wrap. The
crate version inside each release is listed here.

## 0.1.0 - 2026-12-09

First release. Wraps svg-hush 0.9.7.

- `sanitize()` for `str` and bytes-like input.
- `data:` URL policy: `STANDARD_IMAGE_TYPES` by default, configurable per call.
- Readable errors: `InvalidSvgError` (malformed XML, with line and column) and
  `NotSvgError` (XML that is not an SVG).
- One `abi3` wheel per platform for CPython 3.11 and newer. The GIL is released
  while sanitizing.
