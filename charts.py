"""Small SVG charts for the CloudTrace dashboard."""
GREEN = "#176a59"
LIGHT = "#c9dbd1"


def pie_svg(alerts, normal):
    total = alerts + normal
    if not total:
        return '<svg xmlns="http://www.w3.org/2000/svg" width="200" height="160" viewBox="0 0 200 160"><circle cx="100" cy="80" r="65" fill="#e1e9e3"/></svg>'
    if not alerts or not normal:
        body = f'<circle cx="100" cy="80" r="65" fill="{GREEN if alerts else LIGHT}"/>'
    else:
        import math
        angle = 2 * math.pi * alerts / total
        x, y = 100 + 65 * math.sin(angle), 80 - 65 * math.cos(angle)
        body = (f'<circle cx="100" cy="80" r="65" fill="{LIGHT}"/>'
                f'<path d="M100 80 L100 15 A65 65 0 {int(angle > math.pi)} 1 {x:.5f} {y:.5f} Z" fill="{GREEN}"/>')
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="200" height="160" viewBox="0 0 200 160">{body}</svg>'
