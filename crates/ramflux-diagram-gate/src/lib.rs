// SPDX-License-Identifier: BSD-3-Clause
//! Size-gate probe. Calls one flowchart layout and one mindmap layout so the
//! linker cannot drop merman.

/// Flowchart source. Dagre is the layout when `layout-elk` is not enabled.
const FLOWCHART: &str = "flowchart LR\n  A[Start] --> B[End]\n";

/// Mindmap source. The tidy-tree layout ships with `diagram-mindmap`.
const MINDMAP: &str = "mindmap\n  root((Gate))\n    Child\n";

/// Lays out one flowchart and one mindmap.
///
/// The returned byte count is consumed by the SDK export so LTO keeps both
/// layout paths in the linked library.
///
/// # Errors
///
/// Returns the renderer error when either source fails to parse or lay out.
#[must_use = "the byte count keeps both layouts linked"]
pub fn layout_bytes() -> Result<u64, merman::RenderError> {
    let flow = render_len(FLOWCHART)?;
    let mind = render_len(MINDMAP)?;
    Ok(flow.saturating_add(mind))
}

fn render_len(source: &str) -> Result<u64, merman::RenderError> {
    let output = merman::Renderer::new().render(merman::RenderRequest::svg(
        source,
        merman::OperationControl::new(),
        merman::SvgRequest::default(),
    ))?;
    let len = match &output {
        merman::RenderOutput::Svg(Some(svg)) => svg.svg().len(),
        _ => 0,
    };
    let bytes = u64::try_from(len).unwrap_or(u64::MAX);
    Ok(std::hint::black_box(bytes))
}
