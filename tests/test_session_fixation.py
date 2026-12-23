import httpx

from webscout import SafeClient
from webscout.login import Login, log_in, session_fixation_check

URL = "http://127.0.0.1:3000/login"
FORM = ('<form method="post" action="/login"><input name="user" type="text">'
        '<input name="pw" type="password"><input type="submit"></form>')


def test_unchanged_session_id_is_flagged():
    found = session_fixation_check(URL, {"pre": {"sessionid": "ABC"}, "post": {"sessionid": "ABC"}})
    assert len(found) == 1 and found[0].severity == "high"
    assert "sessionid" in found[0].evidence


def test_rotated_session_id_is_not_flagged():
    assert session_fixation_check(URL, {"pre": {"sessionid": "ABC"},
                                        "post": {"sessionid": "XYZ"}}) == []


def test_no_pre_login_session_is_not_flagged():
    # a cookie set only after login can't have been planted beforehand
    assert session_fixation_check(URL, {"pre": {}, "post": {"sessionid": "XYZ"}}) == []


def _login_client(post_cookie: str):
    def handler(request):
        if request.method == "GET":
            return httpx.Response(200, html=FORM, headers={"set-cookie": "sessionid=ABC; Path=/"})
        return httpx.Response(200, text="Welcome Logout",
                              headers={"set-cookie": f"sessionid={post_cookie}; Path=/"})
    return SafeClient(URL, rate_per_second=1000, transport=httpx.MockTransport(handler))


def test_fixation_detected_end_to_end_through_login():
    login = Login(url=URL, username="u", logged_in_text="Logout")
    trace: dict = {}
    client = _login_client("ABC")  # server keeps the same id after login
    log_in(client, login, "pw", trace=trace)
    assert len(session_fixation_check(URL, trace)) == 1


def test_no_finding_when_login_rotates_the_id():
    login = Login(url=URL, username="u", logged_in_text="Logout")
    trace: dict = {}
    client = _login_client("NEW123")  # server issues a fresh id
    log_in(client, login, "pw", trace=trace)
    assert session_fixation_check(URL, trace) == []
