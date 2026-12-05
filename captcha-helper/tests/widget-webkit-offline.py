"""Real WebKit/GTK lifecycle, own loopback document and SDK double only.
Run with /usr/bin/python (PyGObject), never opens Discord or a real challenge.
"""
from pathlib import Path
import json, os, subprocess, threading, http.server, time
import gi
gi.require_version('Gtk', '3.0')
gi.require_version('WebKit2', '4.1')
from gi.repository import Gtk, WebKit2, GLib
ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'captcha-helper/src/widget.js').read_text()
class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == '/sdk?missing':
            time.sleep(1)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/javascript' if self.path.startswith('/sdk') else 'text/html')
        self.end_headers()
        if self.path == '/sdk?ready_missing':
            self.wfile.write(b'window.hcaptcha={};')
        elif self.path.startswith('/sdk'):
            self.wfile.write(b"(()=>{const ready=()=>window.nativeCaptchaReady();window.hcaptcha={render(){return 42},setData(){}};if(['interactive','complete'].includes(document.readyState))setTimeout(ready,1);else document.addEventListener('DOMContentLoaded',ready,{once:true});})();")
        else:
            self.wfile.write(b'<!doctype html><html><head><title>Offline WebKit widget</title></head><body><p>Local fixture</p>')
            self.wfile.flush()
            time.sleep(.15)
            try: self.wfile.write(b'</body></html>')
            except (BrokenPipeError, ConnectionResetError): pass

def main():
    server = Server(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = 'http://127.0.0.1:' + str(server.server_port)
    results = []
    try:
        for mode, expected in [('success', None), ('missing', 'provider_load_timeout'), ('ready_missing', 'provider_ready_timeout')]:
            # Only the in-memory test script uses loopback and short deadlines.
            code = SOURCE.replace("location.origin!=='https://discord.com'", 'location.origin!==' + json.dumps(origin))
            code = code.replace('__CONFIG__', json.dumps(dict(nonce='a'*43, sitekey='synthetic', rqdata='synthetic', serve_invisible=False)))
            code = code.replace('https://js.hcaptcha.com/1/api.js?onload=nativeCaptchaReady&render=explicit&recaptchacompat=off', origin + '/sdk?' + mode)
            code = code.replace('30000', '300').replace('15000', '150')
            # Our SDK double only acknowledges local initialization; no CAPTCHA.
            code = code.replace("status.textContent='Conclua a verificação acima.';", "status.textContent='Conclua a verificação acima.';send('synthetic-offline-proof',null);")
            context = WebKit2.WebContext.new_ephemeral()
            context.set_sandbox_enabled(True)
            view = WebKit2.WebView.new_with_context(context)
            view.get_settings().set_hardware_acceleration_policy(WebKit2.HardwareAccelerationPolicy.NEVER)
            manager = view.get_user_content_manager()
            reply = {}
            def response(manager, result):
                reply.update(json.loads(result.get_js_value().to_string()))
                Gtk.main_quit()
            manager.register_script_message_handler('captcha')
            manager.connect('script-message-received::captcha', response)
            manager.add_script(WebKit2.UserScript.new(code, WebKit2.UserContentInjectedFrames.TOP_FRAME, WebKit2.UserScriptInjectionTime.START, None, None))
            window = Gtk.Window()
            window.add(view)
            window.show_all()
            view.load_uri(origin + '/')
            timer = GLib.timeout_add_seconds(4, lambda: (Gtk.main_quit(), False)[1])
            Gtk.main()
            GLib.source_remove(timer)
            view.terminate_web_process()
            window.destroy()
            assert reply and reply.get('error') == expected, (mode, reply.get('error'))
            if expected is None: assert reply['token'] == 'synthetic-offline-proof'
            results.append({'mode': mode, 'expected_error': expected, 'passed': True})
    finally:
        server.shutdown()
    print(json.dumps({'offline': True, 'real_captcha': False, 'sandbox': True, 'tests': results}))

if __name__ == '__main__':
    # A private test display; never touches the user's desktop/session.
    display = ':96'
    assert not Path('/tmp/.X11-unix/X96').exists(), 'Test display already in use'
    xvfb = subprocess.Popen(['/usr/bin/Xvfb', display, '-screen', '0', '1024x768x24', '-nolisten', 'tcp'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if Path('/tmp/.X11-unix/X96').exists(): break
            time.sleep(.02)
        os.environ['DISPLAY'] = display
        os.environ['GDK_BACKEND'] = 'x11'
        os.environ['WEBKIT_DISABLE_DMABUF_RENDERER'] = '1'
        os.environ.pop('WAYLAND_DISPLAY', None)
        main()
    finally:
        xvfb.terminate()
        xvfb.wait(timeout=5)
