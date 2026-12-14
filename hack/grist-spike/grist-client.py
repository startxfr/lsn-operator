"""Client of the T1 spike: log in to the community Grist through Keycloak (OIDC, over plain http on localhost), read the profile,
run a formula through the pyodide sandbox, and look at the logout. Keycloak sets its cookies with Secure even over http, so the
cookie policy accepts them here (curl 7.76 drops them). Usage: grist-client.py <spike-dir> login|formula|logout"""
import html, http.cookiejar, json, re, sys, urllib.error, urllib.parse, urllib.request

sp, cmd = sys.argv[1], sys.argv[2]
G = 'http://localhost:8484'
policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=('https', 'http'))
jar = http.cookiejar.LWPCookieJar(sp + '/py-jar.txt', policy=policy)
try:
    jar.load(ignore_discard=True)
except OSError:
    pass
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
opener.addheaders = [('X-Requested-With', 'XMLHttpRequest')]


def api(path, data=None, method=None):
    req = urllib.request.Request(G + path, data=None if data is None else json.dumps(data).encode(), method=method,
                                 headers={'Content-Type': 'application/json'})
    with opener.open(req) as r:
        body = r.read().decode()
    return json.loads(body) if body else None


def login():
    pw = open(sp + '/userpw').read().strip()
    r = opener.open(G + '/login?next=%2F')
    page = r.read().decode()
    m = re.search(r'action="([^"]+)"', page)
    if not m:
        print('no Keycloak login form; final URL:', r.geturl().split('?')[0]); return False
    action = html.unescape(m.group(1))
    print('Keycloak login form found at', urllib.parse.urlsplit(action).path)
    r = opener.open(urllib.request.Request(action, data=urllib.parse.urlencode({'username': 'spike', 'password': pw}).encode()))
    print('after the post: HTTP', r.status, 'final', urllib.parse.urlsplit(r.geturl()).netloc + urllib.parse.urlsplit(r.geturl()).path)
    jar.save(ignore_discard=True)
    return True


if cmd == 'login':
    ok = login()
    p = api('/api/profile/user')
    print('profile:', {k: p.get(k) for k in ('name', 'email', 'loginMethod')})
    print('cookies of the session (name, domain, path, secure):')
    for c in jar:
        if c.domain.startswith('localhost'):
            print('  ', c.name, c.domain, c.path, 'secure' if c.secure else 'not-secure')
elif cmd == 'formula':
    org = api('/api/orgs')[0]['id']
    ws = api('/api/orgs/%s/workspaces' % org)[0]['id']
    doc = api('/api/workspaces/%s/docs' % ws, {'name': 'spike'}, 'POST')
    print('document created:', str(doc)[:6] + '...')
    res = api('/api/docs/%s/apply' % doc, [['AddTable', 'T', [{'id': 'A', 'type': 'Int'},
              {'id': 'B', 'type': 'Any', 'isFormula': True, 'formula': '$A*2 + len("x")'}]], ['AddRecord', 'T', None, {'A': 21}]], 'POST')
    print('apply: ok' if res is not None else 'apply: no answer')
    import time; time.sleep(2)
    recs = api('/api/docs/%s/tables/T/records' % doc)
    print('records:', json.dumps(recs)[:300])
elif cmd == 'logout':
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k): return None
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar), NoRedirect)
    try:
        op.open(G + '/logout')
    except urllib.error.HTTPError as e:
        loc = e.headers.get('Location', '')
        print('logout:', e.code, urllib.parse.urlsplit(loc).netloc + urllib.parse.urlsplit(loc).path,
              sorted(urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query).keys()))
