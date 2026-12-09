# svg-hush

Make untrusted SVG files safe to host.

An SVG is a document that can run script. If users can upload SVGs and you serve
them from your own domain, an uploaded file can steal sessions. `svg-hush`
removes scripts, event handlers, external references and other abusable
features, and keeps what is needed to draw the image.

Python bindings for Cloudflare's [svg-hush](https://github.com/cloudflare/svg-hush)
(Rust).

```console
pip install svg-hush
```

One wheel per platform for every Python from 3.11. No Rust needed.

```python
import svg_hush

dirty = '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect/></svg>'
print(svg_hush.sanitize(dirty))
# <?xml version="1.0" encoding="utf-8"?>
# <svg xmlns="http://www.w3.org/2000/svg">
#   <rect/>
# </svg>
```

`str` in gives `str` out, bytes in gives `bytes` out.

## Errors

- `InvalidSvgError`: not well-formed XML. The message says where, for example
  `XML parsing error: 1:52 Unexpected closing tag`.
- `NotSvgError`: valid XML, but not an SVG (an HTML page, for example).

Both are `ValueError`s, so they work as Django or DRF validation errors, and both
derive from `SvgHushError`.

## `data:` URLs

SVGs can embed images as `data:` URLs, which can carry any file type. Only JPEG,
PNG and GIF are kept by default; everything else is removed.

```python
svg_hush.sanitize(svg, data_url_types=svg_hush.STANDARD_IMAGE_TYPES | {"image/webp"})
svg_hush.sanitize(svg, data_url_types=())  # remove every data: URL
```

## Limits

This is one layer, not the whole defence. Sanitize on upload, and still serve user
uploads with `X-Content-Type-Options: nosniff`.

## Development

```console
uv sync && uv run pytest
```

Cloudflare's crate is pinned in `Cargo.lock`; Dependabot opens a PR for each new
release and CI runs the tests against it. To release, bump the version in
`Cargo.toml`, add an entry to `CHANGELOG.md`, and push a `vX.Y.Z` tag. Publishing
uses PyPI trusted publishing (workflow `publish.yml`, environment `pypi`).

MIT licensed.
