from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI(title="ThreatLens Test Application")


@app.get("/", response_class=HTMLResponse)
async def home():
    return """
    <html>
        <head>
            <title>ThreatLens Lab</title>
            <meta name="generator" content="ThreatLens Lab">
        </head>
        <body>
            <h1>ThreatLens Testing Environment</h1>

            <a href="/login">Login</a>
            <a href="/about">About</a>
            <a href="/products">Products</a>
            <a href="/contact">Contact</a>
            <a href="/api/status">API Status</a>
            <a href="https://example.com">External</a>
        </body>
    </html>
    """


@app.get("/login", response_class=HTMLResponse)
async def login():
    return """
    <html>
        <body>
            <form action="/login" method="POST">
                <input name="username" required>
                <input name="password" type="password">
                <button type="submit">Login</button>
            </form>

            <a href="/register">Register</a>
            <a href="/">Home</a>
        </body>
    </html>
    """


@app.get("/register", response_class=HTMLResponse)
async def register():
    return """
    <html>
        <body>
            <form action="/register" method="POST">
                <input name="username">
                <input name="email" type="email">
                <input name="password" type="password">
            </form>
        </body>
    </html>
    """


@app.get("/about", response_class=HTMLResponse)
async def about():
    return """
    <html>
        <body>
            <h1>About Us</h1>
            <a href="/">Home</a>
        </body>
    </html>
    """


@app.get("/products", response_class=HTMLResponse)
async def products():
    return """
    <html>
        <body>
            <a href="/product?id=1">Product 1</a>
            <a href="/product?id=2">Product 2</a>
        </body>
    </html>
    """


@app.get("/product", response_class=HTMLResponse)
async def product(id: int = 1):
    return f"<html><body>Product {id}</body></html>"


@app.get("/contact", response_class=HTMLResponse)
async def contact():
    return """
    <html>
        <body>
            <form action="/contact" method="POST">
                <input name="email" type="email">
                <textarea name="message"></textarea>
            </form>
        </body>
    </html>
    """


@app.get("/api/status")
async def api_status():
    return {"status": "online"}