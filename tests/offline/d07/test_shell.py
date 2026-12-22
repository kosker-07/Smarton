"""W03 source checks. Rendered T22 evidence is separate."""
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest


SHELL = Path(__file__).resolve().parents[3] / 'internal' / 'shell'


class Document(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_data(self, text):
        self.text.append(text.strip())


def luminance(rgb):
    def linear(value):
        c = value / 255
        return c / 12.92 if c <= .04045 else ((c + .055) / 1.055) ** 2.4

    return sum(linear(c) * w for c, w in zip(rgb, (.2126, .7152, .0722)))


class ShellTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = Document()
        cls.doc.feed((SHELL / 'index.html').read_text(encoding='utf-8'))
        cls.doc.close()

    def test_focus_destinations(self):
        links = [a['href'] for t, a in self.doc.tags if t == 'a']
        self.assertEqual(links[0], '#overview')
        self.assertEqual(set(links), {'#overview', '#activity', '#strategy', '#channels', '#report'})
        for target in links:
            matches = [a.get('tabindex') for _, a in self.doc.tags if a.get('id') == target[1:]]
            self.assertEqual(matches, ['-1'], target)

    def test_read_only_offline(self):
        for tag, attrs in self.doc.tags:
            self.assertNotIn(tag, {'form', 'script', 'iframe', 'input', 'button'})
            self.assertNotIn('src', attrs)
            if tag == 'link':
                self.assertEqual(attrs['href'], 'shell.css')
        policies = [a['content'] for _, a in self.doc.tags
                    if a.get('http-equiv') == 'Content-Security-Policy']
        self.assertIn("default-src 'none'", policies[0])

    def test_unknown_not_zero(self):
        self.assertIn('Simulation · Offline', self.doc.text)
        self.assertIn('Simulated report', self.doc.text)
        self.assertIn('reach unknown', ' '.join(self.doc.text))
        self.assertFalse(any('%' in text for text in self.doc.text))

    def test_palette_contrast(self):
        css = (SHELL / 'shell.css').read_text(encoding='utf-8')
        colors = {name: bytes.fromhex(value) for name, value in
                  re.findall(r'--(\w+):\s*#([0-9a-f]{6});', css)}
        # Conservative channel minima before the white glass overlay.
        base = list(map(min, zip(colors['silver'], colors['cool'], colors['warm'])))
        for dark, light in [('ink', base), ('accent', base), ('ink', colors['gold'])]:
            ratio = (luminance(light) + .05) / (luminance(colors[dark]) + .05)
            self.assertGreaterEqual(ratio, 4.5, dark)
