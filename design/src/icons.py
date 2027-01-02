"""Icons on a grid of 16, stroke 1.5, square ends. F marks a filled part.
A page carries the symbols it uses once and points to them with <use>."""
import os
F = 'fill="currentColor" stroke="none"'
ICONS = {
 # verdicts: one round dial, told apart by what is in it
 "v-exposed": f'<circle {F} cx="8" cy="8" r="6.75"/>', "v-byver": f'<circle cx="8" cy="8" r="6"/><path {F} d="M2 8a6 6 0 0 0 12 0z"/>',
 "v-unknown": f'<circle cx="8" cy="8" r="6"/><path d="M6.3 6.5c.1-1.100.9-1.6 1.7-1.6s1.700.5 1.7 1.5c0 1.3-1.7 1.4-1.7 2.6M8 11v.1"/>', "v-noversion": '<circle cx="8" cy="8" r="6" stroke-dasharray="2.1 2.6" stroke-linecap="butt"/>',
 "v-banner": f'<circle cx="8" cy="8" r="6"/><circle {F} cx="8" cy="8" r="2.25"/>', "v-stopped": '<circle cx="8" cy="8" r="6"/><path d="M4.5 8h7"/>',
 "v-resolved": '<circle cx="8" cy="8" r="6"/><path d="M5.4 8.2l1.8 1.8 3.4-3.8"/>', "v-accepted": '<circle cx="8" cy="8" r="6"/><path d="M6.4 5.8v4.4M9.6 5.8v4.4"/>',
 "v-alarm": '<circle cx="8" cy="8" r="6"/><path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4"/>',
 # attacks
 "flag": '<path d="M3.5 14V2.5h8.5l-2 3 2 3H3.5"/>', "flag-on": f'<path {F} d="M3 2h9.7L10.5 5.5 12.7 9H4.5v5.5H3z"/>', "code": '<path d="M5.3 4.7L2 8l3.3 3.3M10.7 4.7L14 8l-3.3 3.3M9 3.3L7 12.7"/>', "eye": '<path d="M1.5 8S4 3.7 8 3.7 14.5 8 14.5 8 12 12.3 8 12.3 1.5 8 1.5 8z"/><circle cx="8" cy="8" r="1.9"/>', "question": '<circle cx="8" cy="8" r="5.9"/><path d="M6.2 6.3c.1-1.2 1-1.8 1.9-1.8s1.800.6 1.8 1.6c0 1.5-1.9 1.5-1.9 2.9M8 11.2v.2"/>', "route": '<circle cx="3.7" cy="12" r="1.7"/><circle cx="12.3" cy="4" r="1.7"/><path d="M5.4 12h4.3a2 2 0 0 0 0-4H6.3a2 2 0 0 1 0-4h4.3"/>',
 # the areas
 "start": '<path d="M2.2 11.6a5.8 5.8 0 1 1 11.6 0M8 11.2l2.8-4M4.6 13.6h6.8"/>', "findings": f'<circle cx="8" cy="8" r="5.8"/><circle {F} cx="8" cy="8" r="2.5"/>', "fixes": '<path d="M13.4 5.2l-2.2 2.2-2.6-2.6 2.2-2.2a3.6 3.6 0 0 0-4.7 4.6L2.6 10.7a1.9 1.9 0 0 0 2.7 2.7l3.5-3.5a3.6 3.6 0 0 0 4.6-4.7z"/>',
 "machines": '<path d="M2.5 2.8h11v4.3h-11zM2.5 8.9h11v4.3h-11zM5 5h.2M5 11h.2M8 5h3M8 11h3"/>', "scans": '<path d="M8 8l4.1-4.1M13.8 8A5.8 5.8 0 1 1 8 2.2M10.8 8A2.8 2.8 0 1 1 8 5.2"/>', "work": '<path d="M2.3 2.8h3.2v10.4H2.3zM6.9 2.8h3.2v6H6.9zM11.5 2.8h2.2v8.2h-2.2z"/>',
 "activity": '<path d="M1.5 8.6h2.7l2-5.3 3 9.4 1.9-4.1h3.4"/>', "reports": '<path d="M3.7 2h5.8l2.8 2.8V14H3.7zM6 7.3h4M6 10.2h4"/>', "detections": '<circle cx="7" cy="7" r="4.7"/><path d="M10.5 10.5l3.4 3.4M4.9 7l1.5 1.5L9.2 5.7"/>', "settings": '<path d="M2 5h6.5M12 5h2M2 11h2M7.5 11H14"/><circle cx="10.2" cy="5" r="1.7"/><circle cx="5.7" cy="11" r="1.7"/>',
 "manage": '<path d="M2.5 13.5V8.5h3v5M6.5 13.5V5.5h3v8M10.5 13.5V2.5h3v11M1.5 13.5h13"/>', "audit": '<path d="M4 2.5h8v11H4zM6.2 5.8l1 1L9.7 4.6M6 9h4M6 11.2h4"/>',
 # things and actions
 "search": '<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5L14 14"/>', "next": '<path d="M6 4l4 4-4 4"/>', "prev": '<path d="M10 4L6 8l4 4"/>', "up": '<path d="M4 10l4-4 4 4"/>', "down": '<path d="M4 6l4 4 4-4"/>', "chevron": '<path d="M4 6l4 4 4-4"/>', "copy": '<path d="M5.5 5.5h8v8h-8zM10.5 5.5v-3h-8v8h3"/>', "check": '<path d="M3 8.5l3.2 3.2L13 4.8"/>', "close": '<path d="M4 4l8 8M12 4l-8 8"/>', "plus": '<path d="M8 3v10M3 8h10"/>',
 "again": '<path d="M13 8a5 5 0 1 1-1.6-3.7M13 2.5v3h-3"/>', "key": '<circle cx="5" cy="11" r="2.75"/><path d="M7 9l6-6M10.5 5.5l2 2"/>', "lock": '<path d="M3.5 7.5h9v6h-9zM5.5 7V5a2.5 2.5 0 0 1 5 0v2"/>', "clock": '<circle cx="8" cy="8" r="6"/><path d="M8 4.5V8l2.5 1.5"/>', "team": '<circle cx="6" cy="5.5" r="2.5"/><path d="M1.75 13.5c0-2.6 1.9-4 4.25-4s4.25 1.4 4.25 4M10.5 3.2a2.5 2.5 0 0 1 0 4.6M12 10c1.400.5 2.25 1.7 2.25 3.5"/>',
 "no-read": '<path d="M2.5 8h3M10.5 8h3M7 4.5L9 11.5"/>', "alert": f'<path d="M8 2.5l6 11H2zM8 6.5v3.2"/><circle {F} cx="8" cy="11.6" r=".9"/>', "file": '<path d="M3.5 2h6l3 3v9h-9zM9.5 2v3h3"/>', "download": '<path d="M8 2.5v8M4.5 7.5L8 11l3.5-3.5M3 13.5h10"/>', "external": '<path d="M9.5 2.5h4v4M13.5 2.5L7.5 8.5M11.5 9v4.5h-9v-9H7"/>', "panel": '<path d="M2.5 3h11v10h-11zM9 3v10"/>', "user": '<circle cx="8" cy="5.3" r="2.8"/><path d="M2.7 13.6c.5-3 2.5-4.3 5.3-4.3s4.8 1.3 5.3 4.3"/>',
 "inbox": '<path d="M2.5 9.5l1.7-6.2h7.6l1.7 6.2v3.7h-11zM2.5 9.5h3.2l.9 1.7h2.8l.9-1.7h3.2"/>', "comment": '<path d="M2.3 3h11.4v7.8H7.6L4.7 13.3v-2.5H2.3z"/>', "calendar": '<path d="M2.5 3.7h11v9.8h-11zM2.5 6.8h11M5.3 2v2.4M10.7 2v2.4"/>', "link": '<path d="M6.7 9.3l2.6-2.6M7 4.7l1.5-1.5a2.9 2.9 0 0 1 4.2 4.2L11.2 9M9 11.3l-1.5 1.5a2.9 2.9 0 0 1-4.2-4.2L4.8 7"/>', "ticket": '<path d="M2 4.3h12v2.3a1.5 1.5 0 0 0 0 2.9v2.2H2V9.5a1.5 1.5 0 0 0 0-2.9zM9.5 4.3v7.4"/>',
 "terminal": '<path d="M2 3h12v10H2zM4.7 6l2 2-2 2M8.3 10h3"/>', "log": '<path d="M2.5 3.5h1M6 3.5h7.5M2.5 6.5h1M6 6.5h5M2.5 9.5h1M6 9.5h7.5M2.5 12.5h1M6 12.5h3.5"/>', "pin": '<path d="M5.5 2.5h5l-.8 4 2 2.3H4.3l2-2.3zM8 8.8v4.9"/>', "filter": '<path d="M2 3.5h12L9.5 8.7v4.5l-3-1.5v-3z"/>', "restart": '<path d="M8 1.9v4.6M4.7 3.6a5.4 5.4 0 1 0 6.6 0"/>', "wait": '<path d="M4 2.3h8M4 13.7h8M4.8 2.3c0 3 6.4 4.3 6.4 8v3.4M11.2 2.3c0 3-6.4 4.3-6.4 8v3.4"/>',
 "stop": f'<path d="M5.5 2h5L14 5.5v5L10.5 14h-5L2 10.5v-5z"/><path {F} d="M6 6h4v4H6z"/>',
 "bright": f'<circle cx="8" cy="8" r="5.8"/><path {F} d="M8 2.2a5.8 5.8 0 0 1 0 11.6z"/>', "box": '<path d="M2.5 5L8 2.2 13.5 5v6L8 13.8 2.5 11zM2.5 5L8 7.8 13.5 5M8 7.8v6"/>', "globe": '<circle cx="8" cy="8" r="5.8"/><path d="M2.2 8h11.6M8 2.2c3.4 3.6 3.4 8 0 11.6M8 2.2c-3.4 3.6-3.4 8 0 11.6"/>', "bolt": '<path d="M9.3 1.8L3.7 9h4l-1 5.2L12.3 7h-4z"/>', "layers": '<path d="M8 2.3l6 3-6 3-6-3zM2 8l6 3 6-3M2 10.8l6 3 6-3"/>', "more": '<path d="M3.5 8h.2M7.9 8h.2M12.3 8h.2" stroke-width="2.2"/>', "list": '<path d="M2.5 4h11M2.5 8h11M2.5 12h11"/>', "unit": '<path d="M3 13.5V2.5h6v11M9 6.5h4v7M1.5 13.5h13M5 5.2h2M5 8h2M5 10.8h2"/>', "move": '<path d="M2.5 8h8M7.5 4.5L11 8l-3.5 3.5M13.5 3v10"/>', "aim": '<circle cx="8" cy="8" r="4.5"/><path d="M8 1.5v4M8 10.5v4M1.5 8h4M10.5 8h4"/>', "book": '<path d="M3 2.5h8.5a1.5 1.5 0 0 1 1.5 1.5v9.5H4.5A1.5 1.5 0 0 1 3 12zM3 12a1.5 1.5 0 0 1 1.5-1.5H13M6 5.5h4"/>',
}
def symbol(n): return f'<symbol id="i-{n}" viewBox="0 0 16 16">{ICONS[n]}</symbol>'
def write(out):
    """One file for each icon, and all as one sprite for the console."""
    os.makedirs(out, exist_ok=True)
    for n, b in ICONS.items():
        open(os.path.join(out, n + ".svg"), "w").write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="square">{b}</svg>\n')
    open(os.path.join(out, "all.svg"), "w").write('<svg xmlns="http://www.w3.org/2000/svg">\n' + "\n".join(symbol(n) for n in ICONS) + "\n</svg>\n")
