# Perceel App – offline-versie voor de APK (24 dec 2026)
#
# De APK laadt de app van de website. Zonder internet toonde hij alleen "Geen verbinding" (offline.html).
# Dit script maakt bij het bouwen van de APK een offline.html die de HELE app is, met alle bibliotheken
# (Leaflet, Geoman, Turf, Supabase) en config.js erin, zodat hij zonder internet start.
# De workflow zet daarnaast server.hostname op het adres van de website, zodat deze pagina hetzelfde
# "adres" heeft als de website: dan ziet hij dezelfde inlog, dezelfde bewaarde gegevens en dezelfde wachtrij.
#
# Gebruik (in de workflow): python3 bouw-offline.py https://dekempbv.github.io/perceel-app/
# Alleen de APK-build gebruikt dit; de website zelf verandert niet.
import base64, pathlib, re, sys, urllib.request

APP = sys.argv[1].rstrip('/') + '/'
WWW = pathlib.Path(__file__).resolve().parent / 'www'


def haal(url, binair=False):
    with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'perceel-app-build'}), timeout=120) as r:
        data = r.read()
    return data if binair else data.decode('utf-8')


bron = (WWW / 'index.html').read_text('utf-8')
s = bron


def script_erin(m):
    src = m.group(1)
    code = haal(src) if src.startswith('http') else (WWW / src).read_text('utf-8')
    print(f'  script: {src} ({len(code) // 1024} kB)')
    # binnen een <script> mag nergens </script of <!-- staan (de browser sluit het script dan te vroeg of te laat af)
    code = re.sub(r'</(script)', r'<\\/\1', code, flags=re.I).replace('<!--', '<\\!--')
    return '<script>' + code + '\n</script>'


def css_erin(m):
    href = m.group(1)
    css = haal(href)
    basis = href.rsplit('/', 1)[0] + '/'

    def plaatje(u):
        pad = u.group(1).strip('\'"')
        if pad.startswith('data:') or pad.startswith('#') or pad.startswith('%23'):
            return u.group(0)
        url = pad if pad.startswith('http') else basis + pad
        try:
            soort = 'image/svg+xml' if url.endswith('.svg') else 'image/png'
            return f'url(data:{soort};base64,{base64.b64encode(haal(url, True)).decode()})'
        except Exception as e:
            print(f'  plaatje overgeslagen: {url} ({e})')
            return u.group(0)
    css = re.sub(r'url\(([^)]+)\)', plaatje, css)
    print(f'  css: {href} ({len(css) // 1024} kB)')
    return '<style>' + css + '\n</style>'


s, n1 = re.subn(r'<script src="((?:https?://[^"]+)|config\.js)"[^>]*>\s*</script>', script_erin, s)
s, n2 = re.subn(r'<link rel="stylesheet" href="(https?://[^"]+\.css)"[^>]*>', css_erin, s)
if n1 < 5 or n2 < 2:
    sys.exit(f'Onverwacht: {n1} scripts en {n2} stylesheets gevonden (verwacht 5 en 2). Kijk of de kop van index.html veranderd is.')

# herladen, versie-controle en QR-adres moeten naar de echte app op de website wijzen, niet naar /offline.html
s = s.replace('location.origin + location.pathname', '(window.APP_ADRES || location.origin + location.pathname)')
s = s.replace("location.pathname + '?", "(window.APP_PAD || location.pathname) + '?")

kop = f'''<script>window.APP_OFFLINE = true; window.APP_ADRES = {APP!r}; window.APP_PAD = {APP!r};</script>'''
s = s.replace('<head>', '<head>\n' + kop, 1) if '<head>' in s else kop + s

# balkje onderin: offline (oranje) of weer verbinding (groen, tik = nieuwste versie van de website)
balk = '''<script>
(function () {
  var APP = window.APP_ADRES, b = document.createElement('div');
  b.id = 'offlineBalk';
  b.style.cssText = 'position:fixed;left:50%;transform:translateX(-50%);bottom:calc(10px + env(safe-area-inset-bottom));z-index:999999;padding:8px 16px;border-radius:20px;font:600 14px system-ui,sans-serif;color:#fff;background:#e65100;box-shadow:0 2px 8px rgba(0,0,0,.3);cursor:pointer;max-width:92vw;text-align:center';
  b.textContent = '📴 Geen internet: je werkt met de versie in de app';
  function zet(online) {
    b.style.background = online ? '#2e7d32' : '#e65100';
    b.textContent = online ? '📶 Weer verbinding: tik voor de nieuwste versie' : '📴 Geen internet: je werkt met de versie in de app';
  }
  b.onclick = function () { kijk(true); };
  function kijk(laden) {
    fetch(APP + 'manifest.json?t=' + Date.now(), {mode: 'no-cors', cache: 'no-store'})
      .then(function () { zet(true); if (laden) location.replace(APP); })
      .catch(function () { zet(false); });
  }
  function erin() { if (document.body && !document.getElementById('offlineBalk')) document.body.appendChild(b); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', erin); else erin();
  window.addEventListener('online', function () { kijk(false); });
  setInterval(function () { kijk(false); }, 20000);
})();
</script>'''
i = s.rfind('</body>')   # de laatste: de app zelf heeft ook '</body>' in teksten (afdrukvensters)
s = s[:i] + balk + '\n' + s[i:] if i >= 0 else s + balk

(WWW / 'offline.html').write_text(s, 'utf-8')
print(f'offline.html gemaakt: {len(s) // 1024} kB (app {len(bron) // 1024} kB)')
