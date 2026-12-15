import http.server
import socketserver

PORT = 5501

class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print("[frontend]", fmt % args)

if __name__ == "__main__":
    with socketserver.TCPServer(("", PORT), Handler) as httpd:
        print(f"Frontend running at http://localhost:{PORT}/register.html")
        httpd.serve_forever()
