from app.intelligence import PageSignals


def test_page_signals_extracts_public_page_metadata():
    parser = PageSignals()
    parser.feed("""
      <html><head><title>Example site</title>
      <meta name="description" content="A test page">
      <script src="https://cdn.example.net/app.js"></script>
      </head><body><a href="/about">About</a></body></html>
    """)
    assert "".join(parser.title_text).strip() == "Example site"
    assert any(x.get("name") == "description" for x in parser.meta)
    assert "https://cdn.example.net/app.js" in parser.scripts
    assert "/about" in parser.links
