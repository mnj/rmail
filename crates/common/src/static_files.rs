//! Built frontend files, served by the admin console and webmail.
//!
//! `bun run build` leaves a `.br` and a `.gz` copy next to each text file
//! (`scripts/precompress.mjs`), so nothing is compressed while serving, and
//! only these public files ever are: API responses can mix secrets with text
//! an attacker chose, which compression would leak through their length
//! (BREACH). A directory without the copies works too, uncompressed.

use std::path::{Path, PathBuf};

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};

/// Vite puts a hash of the contents in these names, so a name never changes
/// meaning and browsers need not ask again.
const IMMUTABLE: &str = "public, max-age=31536000, immutable";
/// Everything else is checked with its ETag on every use.
const REVALIDATE: &str = "no-cache";

/// Serve `path` (from the request line) out of `dir`, answering unknown paths
/// with `index.html` for client routes. `None` when the frontend is not
/// installed there. A missing file under `/assets/` is a 404: a page from
/// before an upgrade must not get HTML where it asked for a script.
pub fn serve(dir: &Path, path: &str, headers: &HeaderMap) -> Option<Response> {
    if !dir.is_dir() {
        return None;
    }
    let relative = path.trim_start_matches('/');
    let safe = !relative
        .split('/')
        .any(|segment| segment.is_empty() || segment.starts_with('.') || segment.contains('\\'));
    if safe && let Some(response) = respond(&dir.join(relative), relative, headers) {
        return Some(response);
    }
    if safe && relative.starts_with("assets/") {
        return Some(StatusCode::NOT_FOUND.into_response());
    }
    respond(&dir.join("index.html"), "index.html", headers)
}

fn respond(file: &Path, relative: &str, headers: &HeaderMap) -> Option<Response> {
    if !file.is_file() {
        return None;
    }
    let (body, encoding) =
        compressed(file, headers).or_else(|| std::fs::read(file).ok().map(|body| (body, None)))?;
    let etag = HeaderValue::from_str(&etag(&body)).ok()?;
    let matches = headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|tag| tag.trim().trim_start_matches("W/"))
        .any(|tag| tag == "*" || tag.as_bytes() == etag.as_bytes());
    let mut response = if matches {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let content_type = HeaderValue::from_static(content_type(file));
        let mut response = ([(header::CONTENT_TYPE, content_type)], body).into_response();
        if let Some(encoding) = encoding {
            response
                .headers_mut()
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
        }
        response
    };
    let cache = if is_hashed(relative) {
        IMMUTABLE
    } else {
        REVALIDATE
    };
    let headers = response.headers_mut();
    headers.insert(header::ETAG, etag);
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    Some(response)
}

/// The smallest copy of `file` the client accepts. One older than the file is
/// left over from another build and ignored.
fn compressed(file: &Path, headers: &HeaderMap) -> Option<(Vec<u8>, Option<&'static str>)> {
    let modified = |path: &Path| {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .ok()
    };
    let original = modified(file)?;
    [("br", ".br"), ("gzip", ".gz")]
        .into_iter()
        .filter(|(encoding, _)| accepts(headers, encoding))
        .find_map(|(encoding, extension)| {
            let mut name = file.as_os_str().to_os_string();
            name.push(extension);
            let copy = PathBuf::from(name);
            if modified(&copy)? < original {
                return None;
            }
            Some((std::fs::read(copy).ok()?, Some(encoding)))
        })
}

/// Whether Accept-Encoding names `encoding` without refusing it (`;q=0`).
fn accepts(headers: &HeaderMap, encoding: &str) -> bool {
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
                && parts
                    .filter_map(|part| part.strip_prefix("q="))
                    .all(|q| q.parse::<f32>().is_ok_and(|q| q > 0.0))
        })
}

/// Of the bytes sent, so each encoding has its own, as strong ETags must.
fn etag(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("\"{hex}\"")
}

/// Whether this is a Vite output name, `assets/<name>-<8 character hash>.<ext>`.
fn is_hashed(relative: &str) -> bool {
    let Some(name) = relative.strip_prefix("assets/") else {
        return false;
    };
    let stem = name.split('.').next().unwrap_or_default().as_bytes();
    stem.len() > 9
        && stem[stem.len() - 9] == b'-'
        && stem[stem.len() - 8..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|ext| ext.to_str()).unwrap_or("") {
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "html" => "text/html; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const SCRIPT: &str = "assets/index-DiwrgTda.js";

    fn site() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("assets")).unwrap();
        fs::write(dir.path().join("index.html"), "<p>app</p>").unwrap();
        for (extension, body) in [("", "plain"), (".br", "brotli"), (".gz", "gzip")] {
            fs::write(dir.path().join(format!("{SCRIPT}{extension}")), body).unwrap();
        }
        dir
    }

    fn get(dir: &Path, path: &str, request: &[(header::HeaderName, &str)]) -> Response {
        let mut headers = HeaderMap::new();
        for (name, value) in request {
            headers.append(name, HeaderValue::from_str(value).unwrap());
        }
        serve(dir, path, &headers).unwrap()
    }

    fn head(response: &Response, name: header::HeaderName) -> &str {
        response
            .headers()
            .get(name)
            .map_or("", |value| value.to_str().unwrap())
    }

    async fn body(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1024).await;
        String::from_utf8(bytes.unwrap().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn sends_the_best_copy_the_client_accepts() {
        let dir = site();
        let path = format!("/{SCRIPT}");
        for (accepted, encoding, expected) in [
            ("gzip, deflate, br, zstd", "br", "brotli"),
            ("gzip, br;q=0", "gzip", "gzip"),
            ("deflate", "", "plain"),
            ("", "", "plain"),
        ] {
            let response = get(dir.path(), &path, &[(header::ACCEPT_ENCODING, accepted)]);
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(head(&response, header::CONTENT_ENCODING), encoding);
            assert_eq!(head(&response, header::VARY), "Accept-Encoding");
            assert_eq!(
                head(&response, header::CONTENT_TYPE),
                "application/javascript; charset=utf-8"
            );
            assert_eq!(body(response).await, expected);
        }
    }

    #[tokio::test]
    async fn a_copy_older_than_its_file_is_ignored() {
        let dir = site();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for extension in [".br", ".gz"] {
            fs::File::options()
                .write(true)
                .open(dir.path().join(format!("{SCRIPT}{extension}")))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        let response = get(
            dir.path(),
            &format!("/{SCRIPT}"),
            &[(header::ACCEPT_ENCODING, "br, gzip")],
        );
        assert_eq!(head(&response, header::CONTENT_ENCODING), "");
        assert_eq!(body(response).await, "plain");
    }

    #[tokio::test]
    async fn only_hashed_names_are_immutable_and_the_rest_revalidate() {
        let dir = site();
        fs::write(dir.path().join("assets/app.js"), "x").unwrap();
        let hashed = get(dir.path(), &format!("/{SCRIPT}"), &[]);
        assert_eq!(head(&hashed, header::CACHE_CONTROL), IMMUTABLE);
        let plain = get(dir.path(), "/assets/app.js", &[]);
        assert_eq!(head(&plain, header::CACHE_CONTROL), REVALIDATE);

        let index = get(dir.path(), "/", &[]);
        assert_eq!(head(&index, header::CACHE_CONTROL), REVALIDATE);
        let tag = head(&index, header::ETAG).to_string();
        let again = get(
            dir.path(),
            "/",
            &[(header::IF_NONE_MATCH, &format!("\"other\", W/{tag}"))],
        );
        assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(head(&again, header::ETAG), tag);
        assert_eq!(body(again).await, "");

        fs::write(dir.path().join("index.html"), "<p>new</p>").unwrap();
        let changed = get(dir.path(), "/", &[(header::IF_NONE_MATCH, &tag)]);
        assert_eq!(changed.status(), StatusCode::OK);
        assert_eq!(body(changed).await, "<p>new</p>");
    }

    #[tokio::test]
    async fn client_routes_get_the_app_and_missing_assets_a_404() {
        let dir = site();
        fs::write(dir.path().join(".secret"), "no").unwrap();
        fs::write(dir.path().join("notices.txt"), "©").unwrap();
        let notices = get(dir.path(), "/notices.txt", &[]);
        assert_eq!(
            head(&notices, header::CONTENT_TYPE),
            "text/plain; charset=utf-8"
        );
        assert_eq!(body(notices).await, "©");
        for path in ["/", "/mail/INBOX", "/../index.html", "/.secret", "/a//b"] {
            assert_eq!(body(get(dir.path(), path, &[])).await, "<p>app</p>");
        }
        let missing = get(dir.path(), "/assets/index-AAAAAAAA.js", &[]);
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        assert!(serve(&dir.path().join("none"), "/", &HeaderMap::new()).is_none());
    }
}
