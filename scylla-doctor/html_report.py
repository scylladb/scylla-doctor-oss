#!/usr/bin/env python3
# Copyright (C) 2021-present ScyllaDB
#
# This file is part of Scylla Doctor.
#
# Scylla Doctor is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Scylla Doctor is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with Scylla Doctor.  If not, see <http://www.gnu.org/licenses/>.

"""
Single-file HTML report: a top tab per category of checks, no external resources.
"""

import base64
import html
import pkgutil
import re
import string

from collections import Counter
from typing import Any, Dict, List, Tuple

STATUSES = ('FAILED', 'WARNING', 'PASSED', 'SKIPPED')


def _asset(name: str) -> bytes:
    """A static file next to this module: pkgutil also reads it from inside the scylla_doctor.pyz zipapp."""
    data = pkgutil.get_data(__name__, name)
    if data is None:
        raise FileNotFoundError(name)
    return data


# Colours, type and component shapes (topnav, tabs, badge, alert, stats) follow the ScyllaDB design system, product
# register, light and dark themes (v0.6.72). The values are inlined under the design system's token names instead of
# linking its stylesheet and fonts, because the report has to stay one file that opens offline.
CSS = _asset("report.css").decode("utf-8")

# Design system status modifier of each status; SKIPPED is the neutral default
TONES = {'FAILED': "error", 'WARNING': "warning", 'PASSED': "success"}

# Without scripts every tab is shown one after another, so the report stays readable.
# Sections are 'tab-<name>' while links are '#<name>': the browser must not scroll to a section under the sticky bar.
JS = _asset("report.js").decode("utf-8")

# The page around the overview and the tabs; string.Template, so the CSS and JS braces need no escaping
PAGE = string.Template(_asset("report.html").decode("utf-8"))

# Scylla Doctor logo (64px PNG), embedded as a data: URI so the report stays one file
LOGO = "data:image/png;base64," + base64.b64encode(_asset("logo.png")).decode("ascii")


def _e(value: Any) -> str:
    """Everything shown comes from the node (schema, driver and role names, dmesg): escape all of it."""
    return html.escape(str(value))


def _slug(category: str) -> str:
    return "cat-" + re.sub(r'[^a-z0-9]+', '-', category.lower())


def _badge(status: str, text: Any = None) -> str:
    tone = f" badge--{TONES[status]}" if status in TONES else ""
    return f'<span class="badge{tone}">{_e(status if text is None else text)}</span>'


def _value(value: Any) -> str:
    """
    Render collected data: dictionaries and lists of records as tables, the rest as text.
    """
    # Everything is rendered up front: paginate if reports of huge clusters get too slow to open
    if isinstance(value, dict):
        if not value:
            return "{}"
        rows = "".join(f"<tr><th>{_e(k)}</th><td>{_value(v)}</td></tr>" for k, v in value.items())
        return f"<table>{rows}</table>"
    if isinstance(value, (list, tuple)):
        items = list(value)
        if not items:
            return "[]"
        if all(isinstance(item, dict) for item in items):
            columns = list(dict.fromkeys(key for item in items for key in item))
            head = "".join(f"<th>{_e(column)}</th>" for column in columns)
            body = "".join(
                "<tr>" + "".join(f"<td>{_value(item[c]) if c in item else ''}</td>" for c in columns) + "</tr>"
                for item in items)
            return f"<table><tr>{head}</tr>{body}</table>"
        if all(not isinstance(item, (dict, list, tuple)) for item in items):
            return f"<pre>{_e(chr(10).join(str(item) for item in items))}</pre>"
        return "<table>" + "".join(f"<tr><td>{_value(item)}</td></tr>" for item in items) + "</table>"
    if isinstance(value, str) and "\n" in value:
        return f"<pre>{_e(value)}</pre>"
    return _e(value)


def _search(check: Dict[str, Any]) -> str:
    return _e(f"{check['id']} {check['name']} {check['message']} {check['status']}".lower())


def _analyzer_row(check: Dict[str, Any], link: str = "") -> str:
    name = f'<a href="#{link}">{_e(check["id"])}</a>' if link else _e(check['id'])
    return (f'<div class="row check" data-search="{_search(check)}">{_badge(check["status"])}'
            f'<div class="id">{name}<small>{_e(check["name"])}</small></div>'
            f'<div class="msg">{_e(check["message"])}</div></div>')


def _collector_details(check: Dict[str, Any]) -> str:
    body = _value(check['data']) if check['data'] else '<div class="none">No data collected.</div>'
    if check['output']:
        body += f'<h3 class="type-overline">Output</h3><pre>{_e(check["output"])}</pre>'
    # A failed collector with something to show starts expanded
    opened = " open" if check['status'] == 'FAILED' and (check['data'] or check['output']) else ""
    return (f'<details class="check" data-search="{_search(check)}"{opened}><summary>{_badge(check["status"])}'
            f'<div class="id">{_e(check["id"])}<small>{_e(check["name"])}</small></div>'
            f'<div class="msg">{_e(check["message"])}</div></summary><div class="body">{body}</div></details>')


def _stats(counts: Counter, labels: Tuple[Tuple[str, str], ...]) -> str:
    def tone(status: str) -> str:
        # only a count above zero is tinted: '0 failed' is not an alarm
        return f" bg-{TONES[status]}" if status in TONES and counts[status] else ""
    return '<div class="stats">' + "".join(
        f'<div class="stat{tone(status)}"><span class="stat-label">{_e(label)}</span>'
        f'<span class="stat-value">{counts[status]}</span></div>'
        for status, label in labels) + '</div>'


def render(collectors: List[Dict[str, Any]], analyzers: List[Dict[str, Any]], subtitle: str) -> str:
    """
    Build the report page.
    :param collectors: dictionaries with category, id, name, status, message, data and output (text) keys
    :param analyzers: dictionaries with category, id, name, status and message keys
    """
    categories = sorted({check['category'] for check in collectors + analyzers})
    problems = [check for check in analyzers if check['status'] in ('FAILED', 'WARNING')] + \
               [check for check in collectors if check['status'] == 'FAILED']
    problems.sort(key=lambda check: STATUSES.index(check['status']))

    nav = ['<a class="tab-label" href="#overview">Overview</a>']
    sections = []
    summary_rows = []
    for category in categories:
        slug = _slug(category)
        cat_analyzers = [check for check in analyzers if check['category'] == category]
        cat_collectors = [check for check in collectors if check['category'] == category]
        cat_problems = [check for check in problems if check['category'] == category]
        count = _badge(cat_problems[0]['status'], len(cat_problems)) if cat_problems else ""
        nav.append(f'<a class="tab-label" href="#{slug}">{_e(category)}{count}</a>')

        # Status columns count analyzers only; failed and skipped collections have their own columns
        counts = Counter(check['status'] for check in cat_analyzers)
        collected = Counter(check['status'] for check in cat_collectors)
        summary_rows.append(
            f'<tr><td><a href="#{slug}">{_e(category)}</a></td>' +
            "".join(f'<td>{counts[status]}</td>' for status in STATUSES) +
            f'<td>{len(cat_collectors)}</td><td>{collected["FAILED"]}</td><td>{collected["SKIPPED"]}</td></tr>')

        parts = [f'<section id="tab-{slug}"><h2>{_e(category)}</h2>']
        if cat_analyzers:
            parts.append('<h3 class="type-overline">Analysis</h3><div class="list">' +
                         "".join(_analyzer_row(check) for check in cat_analyzers) + '</div>')
        if cat_collectors:
            parts.append('<h3 class="type-overline">Collected data</h3><div class="list">' +
                         "".join(_collector_details(check) for check in cat_collectors) + '</div>')
        sections.append("".join(parts) + '</section>')

    counts = Counter(check['status'] for check in analyzers)
    if problems:
        tone = f" alert--{TONES[problems[0]['status']]}"
        headline = f"{len(problems)} finding{'s need' if len(problems) != 1 else ' needs'} attention"
    elif analyzers:
        tone, headline = " alert--success", "No problems found"
    else:
        # Stripped build or a filter without analyzers: nothing was checked, so no green light either
        tone, headline = "", "Data collected, no analysis run"
    overview = [f'<section id="tab-overview"><div class="alert{tone}">'
                f'<div class="alert-title">{_e(headline)}</div></div>']
    if analyzers:
        overview.append('<h3 class="type-overline">Analysis</h3>' + _stats(counts, (
            ('FAILED', "failed"), ('WARNING', "warnings"), ('PASSED', "passed"), ('SKIPPED', "skipped"))))
    overview.append('<h3 class="type-overline">Data collection</h3>' + _stats(
        Counter(check['status'] for check in collectors), (
            ('FAILED', "failed"), ('PASSED', "collected"), ('SKIPPED', "skipped"))))
    overview.append('<h3 class="type-overline">Findings</h3>')
    if problems:
        overview.append('<div class="list">' + "".join(
            _analyzer_row(check, _slug(check['category'])) for check in problems) + '</div>')
    else:
        overview.append('<div class="none">Nothing failed and there are no warnings.</div>')
    overview.append(
        '<h3 class="type-overline">Categories</h3><table><tr><th>Category</th><th>Failed</th>'
        '<th>Warnings</th><th>Passed</th><th>Skipped</th><th>Collectors</th><th>Collectors failed</th>'
        '<th>Collectors skipped</th></tr>' + "".join(summary_rows) + '</table></section>')

    return PAGE.substitute(css=CSS, js=JS, logo=LOGO, nav="".join(nav), subtitle=_e(subtitle),
                           overview="".join(overview), sections="".join(sections))
