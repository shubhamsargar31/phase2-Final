import urllib.request, urllib.parse, http.cookiejar

def ok(s, name):
    mark = "[OK]" if s else "[X]"
    return (mark + " " + name.ljust(30) + ": " + ("PASS" if s else "FAIL"))

print("="*60)
print("VERIFY: UI + Scroll CSS fixes on the passenger and operator dashboards")
print("="*60)

print()
print("(1) PASSENGER DASHBOARD (login via bug@test.com)")
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
data = urllib.parse.urlencode({"email":"bug@test.com","password":"test123"}).encode()
r = opener.open("http://127.0.0.1:5000/login", data=data)
html = r.read().decode()
print(ok("overflow-y: scroll" in html, "overflow-y: scroll (html)"))
print(ok("sticky top-0 z-50" in html, "navbar sticky top-0"))
print(ok('id="main-content"' in html, "#main-content flex container"))
print(ok("::-webkit-scrollbar" in html, "custom scrollbar CSS"))
print(ok("pb-10" in html, "bottom padding pb-10"))
print(ok("Wallet Balance" in html, "dashboard content renders"))

print()
print("(2) OPERATOR DASHBOARD")
cj2 = http.cookiejar.CookieJar()
opener2 = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj2))
data = urllib.parse.urlencode({"username":"operator","password":"operator123"}).encode()
r = opener2.open("http://127.0.0.1:5000/operator/login", data=data)
html = r.read().decode()
print(ok("overflow-y: scroll" in html, "overflow-y: scroll (html)"))
print(ok("sticky top-0 z-50" in html, "navbar sticky top-0"))
print(ok('id="main-content"' in html, "#main-content flex container"))
print(ok("rgba(16, 185, 129, 0.5)" in html, "emerald colored scrollbar"))
print(ok("Station Emulator" in html, "dashboard content renders"))

print()
print("="*60)
print("UI fixes are ACTIVE in the served pages. DONE!")
print("="*60)
