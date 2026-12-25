from __future__ import annotations

import json
import math
import xml.etree.ElementTree as ET
from pathlib import Path

from scripts.build_world_map import main, project

SVG = "{http://www.w3.org/2000/svg}"
WORLD_SVG = Path(__file__).parents[2] / "frontend/src/pages/dashboard/world.svg"


def lon_lat(x, y):
    """The inverse projection, so fixtures are written in grid units."""
    return [x / 8192 * 360 - 180, math.degrees(math.atan(math.sinh(math.pi * (1 - 2 * y / 8192))))]


def line(*points):
    return [lon_lat(*point) for point in points]


def ring(*points):
    return line(*points, points[0])


def build(tmp_path, capsys, land, borders):
    paths = []
    for name, geometry in (("land", land), ("borders", borders)):
        path = tmp_path / f"{name}.geojson"
        path.write_text(json.dumps({"features": [{"geometry": geometry}]}), encoding="utf-8")
        paths.append(str(path))
    assert main(paths) == 0
    return ET.fromstring(capsys.readouterr().out)  # noqa: S314 - parsing our own output


def test_projection_centres_the_origin_and_clamps_the_poles():
    assert project(0, 0) == (4096, 4096)
    assert project(-180, 90) == (0, 0)
    assert project(180, -90) == (8192, 8192)


def test_a_hole_is_a_second_ring_of_the_land_path(tmp_path, capsys):
    outer = ring((1000, 3000), (3000, 3000), (3000, 1000), (1000, 1000))
    hole = ring((1500, 1500), (2500, 1500), (2500, 2500), (1500, 2500))
    border = line((10, 10), (20, 30))

    svg = build(
        tmp_path,
        capsys,
        {"type": "Polygon", "coordinates": [outer, hole]},
        {"type": "LineString", "coordinates": border},
    )

    # Relative whole numbers; after "z" the pen is back at the ring's start.
    assert svg[0].get("d") == "m1000 3000 2000 0 0-2000-2000 0zm500-1500 1000 0 0 1000-1000 0z"
    assert svg[1].get("d") == "m10 10 10 20"


def test_drops_collinear_and_repeated_points_and_collapsed_borders_but_keeps_a_sliver(tmp_path, capsys):
    # (50, 101) is one unit off its edge, and (100, 100) is repeated.
    square = ring((0, 100), (50, 101), (100, 100), (100, 100), (100, 0), (0, 0))
    sliver = ring((200, 200), (202, 201), (201, 202))  # 1.5 square units
    border = line((10, 10), (20, 20), (30, 30), (30, 40))
    collapsed = line((500, 500), (500, 500))

    svg = build(
        tmp_path,
        capsys,
        {"type": "MultiPolygon", "coordinates": [[square], [sliver]]},
        {"type": "MultiLineString", "coordinates": [border, collapsed]},
    )

    assert svg[0].get("d") == "m0 100 100 0 0-100-100 0zm200 100 2 1-1 1z"
    assert svg[1].get("d") == "m10 10 20 20 0 10"


def test_an_island_that_simplification_would_flatten_keeps_its_points(tmp_path, capsys):
    flat = ring((400, 400), (405, 400), (410, 400))  # no area on the grid at all
    thin = ring((200, 200), (210, 201), (220, 200), (210, 199))  # one unit either side of its long axis
    border = line((10, 10), (20, 20))

    svg = build(
        tmp_path,
        capsys,
        {"type": "MultiPolygon", "coordinates": [[flat], [thin]]},
        {"type": "LineString", "coordinates": border},
    )

    # Nothing from the flat ring, and it did not move the pen.
    assert svg[0].get("d") == "m200 200 10 1 10-1-10-1z"


def test_keeps_a_point_past_either_end_of_the_segment_that_would_replace_it(tmp_path, capsys):
    # Both middle points are one unit off the line, but 10 units from the segment.
    past_the_end = line((10, 10), (30, 11), (20, 10))
    before_the_start = line((110, 10), (100, 11), (120, 10))
    shape = {"type": "Polygon", "coordinates": [ring((0, 0), (10, 0), (0, 10))]}

    svg = build(tmp_path, capsys, shape, {"type": "MultiLineString", "coordinates": [past_the_end, before_the_start]})

    assert svg[1].get("d") == "m10 10 20 1-10-1m90 0-10 1 20-1"


def test_output_is_an_svg_with_one_land_and_one_border_path(tmp_path, capsys):
    shape = {"type": "Polygon", "coordinates": [ring((0, 0), (10, 0), (0, 10))]}

    svg = build(tmp_path, capsys, shape, {"type": "LineString", "coordinates": line((0, 0), (10, 10))})

    assert svg.tag == f"{SVG}svg"
    assert svg.get("viewBox") == "0 0 8192 8192"
    land, borders = ({key: value for key, value in path.attrib.items() if key != "d"} for path in svg)
    assert land == {"fill": "#d8d3c8"}
    assert borders == {
        "fill": "none",
        "stroke": "#fcfbf8",
        "stroke-linejoin": "round",
        "vector-effect": "non-scaling-stroke",
    }


def test_the_shipped_file_holds_two_plain_paths_and_nothing_else():
    # The file can be opened directly on the app's origin, so it must hold nothing that runs or loads.
    assert WORLD_SVG.read_text(encoding="utf-8").startswith("<svg ")  # no DOCTYPE or stylesheet instruction

    svg = ET.parse(WORLD_SVG).getroot()  # noqa: S314 - our own committed file

    assert svg.tag == f"{SVG}svg"
    assert [element.tag for element in svg.iter()] == [f"{SVG}svg", f"{SVG}path", f"{SVG}path"]
    assert "".join(svg.itertext()) == ""
    land, borders = svg
    assert set(svg.attrib) == {"viewBox"}
    assert set(land.attrib) == {"fill", "d"}
    assert set(borders.attrib) == {"fill", "stroke", "stroke-linejoin", "vector-effect", "d"}
