"""Exercise real Chromium cookies and preflight enforcement through the deployed proxy."""

import uuid


def check_browser(origin, username, password):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(args=[
            "--ignore-certificate-errors",
            "--disable-features=LocalNetworkAccessChecksWebSockets",
        ])
        try:
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            page.route(origin + "/browser-probe", lambda route: route.fulfill(
                status=200, content_type="text/html", body="<title>Browser probe</title>"))
            page.goto(origin + "/browser-probe")
            result = page.evaluate("""async ({username, password}) => {
                const response = await fetch('/api/v1/user/login', {
                    method: 'POST', credentials: 'include',
                    headers: {'Content-Type': 'application/json', 'X-Baihua-Session-Request': 'browser'},
                    body: JSON.stringify({username, password, credential_transport: 'browser'})
                });
                const body = await response.json();
                return {status: response.status, leaked: 'refresh_token' in (body.data || {})};
            }""", {"username": username, "password": password})
            assert result == {"status": 200, "leaked": False}, result
            cookies = context.cookies()
            assert len(cookies) == 2
            assert all(cookie["secure"] and cookie["httpOnly"] and cookie["sameSite"] == "Strict"
                       for cookie in cookies)
            assert {cookie["path"] for cookie in cookies} == {"/websocket", "/api/v1/user/session/refresh"}
            assert page.evaluate("document.cookie") == ""
            connected = page.evaluate("""() => new Promise((resolve, reject) => {
                const connection = new WebSocket(location.origin.replace('https:', 'wss:') + '/websocket');
                const timer = setTimeout(() => {connection.close(); reject(new Error('Socket timeout'));}, 5000);
                connection.onerror = () => {clearTimeout(timer); reject(new Error('Socket failed'));};
                connection.onmessage = event => {
                    const type = JSON.parse(event.data).type;
                    if (type === 'connected') {clearTimeout(timer); connection.close(); resolve(type);}
                };
            })""")
            assert connected == "connected"
            refreshed = page.evaluate("""async identifier => {
                const response = await fetch('/api/v1/user/session/refresh', {
                    method: 'POST', credentials: 'include',
                    headers: {'Content-Type': 'application/json', 'X-Baihua-Session-Request': 'browser'},
                    body: JSON.stringify({request_identifier: identifier})
                });
                return response.status;
            }""", str(uuid.uuid4()))
            assert refreshed == 200
            assert context.cookies() != cookies
            cleared = page.evaluate("""async () => (await fetch('/api/v1/user/session/clear-cookies', {
                method: 'POST', credentials: 'include', headers: {
                    'Content-Type': 'application/json', 'X-Baihua-Session-Request': 'browser'}, body: '{}'
            })).status""")
            assert cleared == 200
            assert not context.cookies()
            # A second port is a different origin even when it shares the same site.
            page.route("https://localhost:65500/probe", lambda route: route.fulfill(
                status=200, content_type="text/html", body="<title>Origin probe</title>"))
            page.goto("https://localhost:65500/probe")
            rejected = page.evaluate("""async ({origin, username, password}) => {
                try {
                    await fetch(origin + '/api/v1/user/login', {method: 'POST', credentials: 'include',
                        headers: {'Content-Type': 'application/json', 'X-Baihua-Session-Request': 'browser'},
                        body: JSON.stringify({username, password, credential_transport: 'browser'})});
                    return false;
                } catch (_) {return true;}
            }""", {"origin": origin, "username": username, "password": password})
            assert rejected
            assert not context.cookies()
        finally:
            browser.close()
