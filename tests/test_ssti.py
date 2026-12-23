import re

import httpx

from webscout import SafeClient
from webscout.ssti import ssti_check

PAGE = "http://127.0.0.1:3000/greet"  # no query: the GET form field is the only input


def _pages(handler):
    client = SafeClient(PAGE, rate_per_second=1000, transport=httpx.MockTransport(handler))
    return client, [(PAGE, httpx.Response(200, text='<form method="get" action="/greet">'
                                                     '<input name="name"></form>'))]


def _evaluating(wrap=("{{", "}}")):
    """A template engine: it computes a*b inside the given wrapper, reflects anything else."""
    pre, suf = wrap
    def handler(request):
        value = dict(httpx.QueryParams(request.url.query)).get("name", "")
        m = re.search(re.escape(pre) + r"(\d+)\*(\d+)" + re.escape(suf), value)
        if m:
            value = value[:m.start()] + str(int(m.group(1)) * int(m.group(2))) + value[m.end():]
        return httpx.Response(200, text=f"<p>Hi {value}</p>", headers={"content-type": "text/html"})
    return handler


def test_evaluated_expression_is_flagged():
    client, pages = _pages(_evaluating())
    findings = ssti_check(client, pages)
    assert len(findings) == 1
    assert findings[0].title == "Server-side template injection"
    assert findings[0].severity == "high"


def test_dollar_syntax_engine_is_flagged():
    client, pages = _pages(_evaluating(("${", "}")))
    assert len(ssti_check(client, pages)) == 1


def test_reflected_but_not_evaluated_is_not_flagged():
    # the page echoes the payload verbatim (no template engine): must not be a finding
    def handler(request):
        value = dict(httpx.QueryParams(request.url.query)).get("name", "")
        return httpx.Response(200, text=f"<p>Hi {value}</p>", headers={"content-type": "text/html"})
    client = SafeClient(PAGE, rate_per_second=1000, transport=httpx.MockTransport(handler))
    pages = [(PAGE, httpx.Response(200, text='<form method="get" action="/greet">'
                                             '<input name="name"></form>'))]
    assert ssti_check(client, pages) == []


def test_coincidental_number_on_page_is_not_flagged():
    # a page that shows an unrelated number but never evaluates our expression
    def handler(request):
        return httpx.Response(200, text="<p>You have 49 messages</p>",
                              headers={"content-type": "text/html"})
    client = SafeClient(PAGE, rate_per_second=1000, transport=httpx.MockTransport(handler))
    pages = [(PAGE, httpx.Response(200, text='<form method="get" action="/greet">'
                                             '<input name="name"></form>'))]
    assert ssti_check(client, pages) == []
