//! admin ui boundary extracted from the application composition root.
use std::borrow::Cow;

use super::*;

pub(super) async fn admin_ui_index(State(state): State<Arc<AppState>>) -> Response {
    record_request(ADMIN_UI_ROUTE);
    admin_ui_index_response(
        &state.routes.admin,
        &state.csrf_cookie_name,
        &state.csrf_header_name,
    )
}

pub(super) async fn admin_ui_asset(
    State(state): State<Arc<AppState>>,
    Path(path): Path<String>,
    headers: HeaderMap,
) -> Response {
    record_request(ADMIN_UI_ROUTE);

    let asset_path = path.trim_start_matches('/');
    if !asset_path.is_empty() {
        if let Some(asset) = AdminUiAssets::get(asset_path) {
            return embedded_asset_response(asset_path, asset, &headers);
        }
    }

    admin_ui_index_response(
        &state.routes.admin,
        &state.csrf_cookie_name,
        &state.csrf_header_name,
    )
}

pub(super) fn admin_ui_index_response(
    routes: &AdminRoutes,
    csrf_cookie_name: &str,
    csrf_header_name: &str,
) -> Response {
    match AdminUiAssets::get(ADMIN_UI_INDEX) {
        Some(asset) => admin_ui_html_response(routes, csrf_cookie_name, csrf_header_name, asset),
        None => internal_server_error("admin UI index not embedded"),
    }
}

pub(super) fn admin_ui_html_response(
    routes: &AdminRoutes,
    csrf_cookie_name: &str,
    csrf_header_name: &str,
    asset: rust_embed::EmbeddedFile,
) -> Response {
    let html = match std::str::from_utf8(asset.data.as_ref()) {
        Ok(html) => rewrite_admin_ui_index(html, routes, csrf_cookie_name, csrf_header_name),
        Err(err) => {
            tracing::error!(error = %err, "embedded admin UI index is not UTF-8");
            return internal_server_error("admin UI index is not valid UTF-8");
        }
    };

    (
        [
            (header::CONTENT_TYPE, content_type_for_path(ADMIN_UI_INDEX)),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(ADMIN_UI_CONTENT_SECURITY_POLICY),
            ),
            // The console opens no window and expects none to open it, so no
            // other page may keep a handle on it.
            (
                HeaderName::from_static("cross-origin-opener-policy"),
                HeaderValue::from_static("same-origin"),
            ),
            (
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static(middleware::headers::PERMISSIONS_POLICY),
            ),
        ],
        html,
    )
        .into_response()
}

pub(super) fn rewrite_admin_ui_index(
    html: &str,
    routes: &AdminRoutes,
    csrf_cookie_name: &str,
    csrf_header_name: &str,
) -> String {
    let admin_base_with_slash = format!("{}/", routes.ui_prefix);
    let html = html.replace("/admin/", &admin_base_with_slash);
    let config_meta = format!(
        r#"    <meta name="greengateway-admin-base" content="{}" />
    <meta name="greengateway-admin-api-base" content="{}" />
    <meta name="greengateway-csrf-cookie-name" content="{}" />
    <meta name="greengateway-csrf-header-name" content="{}" />
"#,
        html_attribute_value(&routes.ui_prefix),
        html_attribute_value(&routes.api_prefix),
        html_attribute_value(csrf_cookie_name),
        html_attribute_value(csrf_header_name),
    );

    html.replacen("  </head>", &format!("{config_meta}  </head>"), 1)
}

pub(super) fn html_attribute_value(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The encodings `admin-ui/vite.config.ts` stores beside each script and
/// stylesheet, smallest first.
const PRECOMPRESSED: [(&str, &str); 2] = [("br", ".br"), ("gzip", ".gz")];

pub(super) fn embedded_asset_response(
    path: &str,
    asset: rust_embed::EmbeddedFile,
    request_headers: &HeaderMap,
) -> Response {
    let encoded = PRECOMPRESSED
        .into_iter()
        .filter(|(encoding, _)| accepts_encoding(request_headers, encoding))
        .find_map(|(encoding, suffix)| {
            AdminUiAssets::get(&format!("{path}{suffix}")).map(|asset| (encoding, asset))
        });
    let (encoding, asset) = match encoded {
        Some((encoding, asset)) => (Some(encoding), asset),
        None => (None, asset),
    };
    let body = match asset.data {
        Cow::Borrowed(data) => Bytes::from_static(data),
        Cow::Owned(data) => Bytes::from(data),
    };

    let mut response = (
        [
            (header::CONTENT_TYPE, content_type_for_path(path)),
            (header::VARY, HeaderValue::from_static("accept-encoding")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(ADMIN_UI_CONTENT_SECURITY_POLICY),
            ),
            (
                HeaderName::from_static("permissions-policy"),
                HeaderValue::from_static(middleware::headers::PERMISSIONS_POLICY),
            ),
        ],
        body,
    )
        .into_response();
    if let Some(encoding) = encoding {
        response
            .headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
    }
    // The build puts a hash of the content in the name of everything under
    // `assets/`, so a name never changes meaning. `index.html`, which names
    // them, is never stored.
    if path.starts_with("assets/") {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=31536000, immutable"),
        );
    }
    response
}

/// Whether the request names `encoding` in `Accept-Encoding` without refusing
/// it (`q=0`). A wildcard or an unreadable header gets the plain file, which
/// every client can read.
fn accepts_encoding(headers: &HeaderMap, encoding: &str) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| {
            let mut parts = item.split(';').map(str::trim);
            parts
                .next()
                .is_some_and(|name| name.eq_ignore_ascii_case(encoding))
                && parts.all(|parameter| {
                    parameter
                        .split_once('=')
                        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
                        .and_then(|(_, weight)| weight.trim().parse::<f32>().ok())
                        .is_some_and(|weight| weight > 0.0)
                })
        })
}

pub(super) fn content_type_for_path(path: &str) -> HeaderValue {
    HeaderValue::from_str(mime_guess::from_path(path).first_or_octet_stream().as_ref())
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"))
}
