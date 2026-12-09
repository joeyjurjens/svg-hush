//! Thin PyO3 layer over the `svg-hush` crate.
//!
//! Everything user facing (types, errors, defaults) lives in
//! `python/svg_hush`. This file only does what Python can't: run the Rust
//! filter, without holding the GIL, and report failures as readable messages.

use std::collections::HashSet;
use std::error::Error;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use svg_hush::data_url_filter::{DataUrl, DataUrlFilterResult};
use svg_hush::Filter;

/// "XML parsing error: 3:14 Unexpected token ..." instead of just the outer error.
fn describe(err: &dyn Error) -> String {
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

/// Sanitize `data`. `allowed_data_url_types` is a list of `type/subtype` MIME
/// types whose `data:` URLs are kept; every other `data:` URL is dropped.
///
/// Raises `ValueError` with a readable message when the input is not
/// well-formed XML. The Python wrapper turns that into `InvalidSvgError`.
#[pyfunction]
fn sanitize<'py>(
    py: Python<'py>,
    data: &[u8],
    allowed_data_url_types: Vec<String>,
) -> PyResult<Bound<'py, PyBytes>> {
    let allowed: HashSet<String> = allowed_data_url_types
        .into_iter()
        .map(|mime| mime.to_ascii_lowercase())
        .collect();

    let output = py
        .detach(move || {
            let mut filter = Filter::new();
            filter.set_data_url_filter(move |url: &DataUrl| {
                let mime = url.mime_type();
                if allowed.contains(&format!("{}/{}", mime.type_, mime.subtype)) {
                    DataUrlFilterResult::Keep
                } else {
                    DataUrlFilterResult::Drop
                }
            });

            let mut output = Vec::with_capacity(data.len());
            filter
                .filter(data, &mut output)
                .map(|()| output)
                .map_err(|err| describe(&err))
        })
        .map_err(PyValueError::new_err)?;

    Ok(PyBytes::new(py, &output))
}

#[pymodule]
fn _core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(sanitize, module)?)?;
    module.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
