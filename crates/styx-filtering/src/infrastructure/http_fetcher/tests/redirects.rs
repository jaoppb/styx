use super::*;

pub fn found(location: &str) -> Answer {
    close(&format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n"
    ))
}

/// Answers `/hops/N` with a redirect to `/hops/N-1`, and `/hops/0` with the list.
fn countdown(path: &str) -> Answer {
    let hops: usize = path.trim_start_matches("/hops/").parse().unwrap();
    match hops.checked_sub(1) {
        Some(left) => found(&left.to_string()),
        None => ok("", BODY),
    }
}

#[tokio::test]
async fn five_redirects_are_followed_and_a_sixth_is_not() {
    let server = TestServer::start(countdown).await;
    let staged = fetch(&server.url("http", "/hops/5")).await.unwrap();
    assert_eq!(staged.bytes(), BODY.as_bytes());

    let fetched = fetch(&server.url("http", "/hops/6")).await;
    assert_failed_with(fetched, "/hops/6: more than 5 redirects");
    assert_eq!(server.requests().len(), 12);
}

#[tokio::test]
async fn every_redirect_status_is_followed() {
    for status in [301, 302, 303, 307, 308] {
        let server = TestServer::start(move |path| match path {
            "/new" => ok("", BODY),
            _ => close(&format!(
                "HTTP/1.1 {status} Moved\r\nLocation: /new\r\n\r\n"
            )),
        })
        .await;
        let staged = fetch(&server.url("http", "/old")).await;
        assert_eq!(staged.unwrap().bytes(), BODY.as_bytes(), "{status}");
    }
}

#[tokio::test]
async fn a_redirect_to_nowhere_fails() {
    let answer = close("HTTP/1.1 302 Found\r\n\r\n");
    assert_failed_with(fetch_answer(answer).await, "without a usable location");

    let error = fetch_answer(found("http://user:hunter2@example.com/")).await;
    assert!(!error.as_ref().unwrap_err().to_string().contains("hunter2"));
    assert_failed_with(error, "must not carry a user name");
}

#[tokio::test]
async fn a_redirect_to_a_url_without_a_path_asks_for_the_root() {
    let target = TestServer::start(|path| match path {
        "/?sig=1" => ok("", BODY),
        _ => close("HTTP/1.1 404 Not Found\r\n\r\n"),
    })
    .await;
    let location = target.url("http", "?sig=1");
    let server = TestServer::start(move |_| found(&location)).await;
    let staged = fetch(&server.url("http", "/list")).await.unwrap();
    assert_eq!(staged.bytes(), BODY.as_bytes());
}

#[tokio::test]
async fn a_location_cannot_flood_the_reason() {
    let port = format!("{}1", "0".repeat(60_000));
    let error = fetch_answer(found(&format!("http://127.0.0.1:{port}/"))).await;
    let error = error.unwrap_err().to_string();
    assert!(error.contains("http://127.0.0.1:1/: "), "{error}");
}

#[tokio::test]
async fn an_error_after_a_redirect_shows_neither_query() {
    let server = TestServer::start(|path| match path {
        "/list?token=hunter2" => found("/gone?signature=hunter3"),
        "/unusable?token=hunter2" => found("ftp://user:hunter3@example.com/?token=hunter3"),
        _ => close("HTTP/1.1 410 Gone\r\n\r\n"),
    })
    .await;
    for (path, reason) in [
        ("/list", "/gone?<hidden>: "),
        ("/unusable", "redirected, but"),
    ] {
        let url = server.url("http", &format!("{path}?token=hunter2"));
        let error = fetch(&url).await.unwrap_err();
        assert!(!format!("{error} {error:?}").contains("hunter"), "{error}");
        assert_failed_with(Err(error), reason);
    }
}

/// Each of the six requests is well within the limit, and all of them together are not.
#[tokio::test]
async fn the_time_limit_covers_all_the_redirects() {
    let server = TestServer::start(|path| {
        std::thread::sleep(Duration::from_millis(100));
        countdown(path)
    })
    .await;
    let url = server.url("http", "/hops/5");
    let fetched = fetch_within(Duration::from_millis(400), &url, BYTE_LIMIT).await;
    assert_eq!(fetched.unwrap_err(), FetchError::TimedOut);
}
