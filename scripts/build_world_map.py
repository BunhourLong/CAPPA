"""Build the attack map's basemap, frontend/src/pages/dashboard/world.svg.

Source: Natural Earth v5.1.2, public domain. Download these two files:

  https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_50m_land.geojson
  https://raw.githubusercontent.com/nvkelso/natural-earth-vector/v5.1.2/geojson/ne_50m_admin_0_boundary_lines_land.geojson

then rebuild from the repo root:

  uv run --locked python scripts/build_world_map.py ne_50m_land.geojson ne_50m_admin_0_boundary_lines_land.geojson > frontend/src/pages/dashboard/world.svg
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from itertools import groupby
from pathlib import Path

GRID = 8192
MAX_LAT = 85.0511287798  # where Web Mercator is square
TOLERANCE = 1  # grid units: 2 px at zoom 6
LAND = "#d8d3c8"  # --rule in styles.css; an <img> SVG can't read CSS variables
BORDER = "#fcfbf8"  # --band

Point = tuple[int, int]


def project(lon: float, lat: float) -> Point:
    """Web Mercator, as Leaflet draws it, on a square of GRID whole units."""
    sine = math.sin(math.radians(max(-MAX_LAT, min(MAX_LAT, lat))))
    y = 0.5 - math.log((1 + sine) / (1 - sine)) / (4 * math.pi)
    return round((lon / 360 + 0.5) * GRID), round(y * GRID)


def parts(coordinates: list):
    """The rings or lines in GeoJSON coordinates, however deeply nested."""
    if isinstance(coordinates[0][0], (int, float)):
        yield coordinates
    else:
        for inner in coordinates:
            yield from parts(inner)


def simplify(points: list[Point]) -> list[Point]:
    """Douglas-Peucker: keep only points further than TOLERANCE from the segment that would replace them."""
    keep = {0, len(points) - 1}
    spans = [(0, len(points) - 1)]
    while spans:
        start, end = spans.pop()
        (x1, y1), (x2, y2) = points[start], points[end]
        dx, dy = x2 - x1, y2 - y1
        farthest, distance = start, 0.0
        for index in range(start + 1, end):
            x, y = points[index]
            # Where on the segment the nearest point is, 0 to 1. A ring's ends coincide, which gives 0.
            along = max(0, min(1, ((x - x1) * dx + (y - y1) * dy) / (dx * dx + dy * dy or 1)))
            offset = math.dist((x, y), (x1 + along * dx, y1 + along * dy))
            if offset > distance:
                farthest, distance = index, offset
        if distance > TOLERANCE:
            keep.add(farthest)
            spans += [(start, farthest), (farthest, end)]
    return [points[index] for index in sorted(keep)]


def area(ring: list[Point]) -> float:
    return abs(sum(x1 * y2 - x2 * y1 for (x1, y1), (x2, y2) in zip(ring, ring[1:] + ring[:1], strict=True))) / 2


def path_data(source: str, *, closed: bool) -> str:
    """One SVG path, in relative whole numbers, for every ring or line of a GeoJSON file."""
    commands = []
    pen = (0, 0)
    for feature in json.loads(Path(source).read_text(encoding="utf-8"))["features"]:
        for part in parts(feature["geometry"]["coordinates"]):
            exact = [point for point, _ in groupby(project(lon, lat) for lon, lat in part)]
            points = simplify(exact)
            if closed:
                points = points[:-1]  # "z" draws the last edge
                if not area(points):  # simplification flattened a small island
                    points = exact[:-1]
                if not area(points):
                    continue
            elif len(points) < 2:
                continue
            steps = zip([pen, *points[:-1]], points, strict=True)
            numbers = " ".join(f"{x - from_x} {y - from_y}" for (from_x, from_y), (x, y) in steps)
            commands.append(f"m{numbers}{'z' if closed else ''}")
            pen = points[0] if closed else points[-1]
    return "".join(commands).replace(" -", "-")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("land", help="ne_50m_land.geojson")
    parser.add_argument("borders", help="ne_50m_admin_0_boundary_lines_land.geojson")
    args = parser.parse_args(argv)
    print(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {GRID} {GRID}">'
        f'<path fill="{LAND}" d="{path_data(args.land, closed=True)}"/>'
        f'<path fill="none" stroke="{BORDER}" stroke-linejoin="round" vector-effect="non-scaling-stroke"'
        f' d="{path_data(args.borders, closed=False)}"/>'
        "</svg>"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
