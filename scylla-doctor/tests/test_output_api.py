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

import io
import json
import re

import pytest

from analyzers_base import Analyzer, AnalyzerStatus
from collectors_base import Collector, CollectorStatus
from tests.helpers import DummyBaseCollector, DummyFailedCollector, DummySkippedCollector
import html_report
from scylla_doctor import DoctorEnvironment, DoctorOutputFormat

PAYLOAD = "<script>alert(1)</script>"


class DummyAuthCollector(Collector):
    # The category of a check, a tab of the HTML report, is the module it is defined in
    __module__ = "collectors.security"
    name = "Dummy auth collector"

    def _collect(self, vitals):
        # Collected values come from the node and its clients: they must never reach the page unescaped
        self._data = {'roles': [{'role': PAYLOAD, 'is_superuser': True}], 'note': "two\nlines"}
        self._message = PAYLOAD
        self.status = CollectorStatus.PASSED


class DummyAuthAnalyzer(Analyzer):
    __module__ = "analyzers.security"
    name = "Dummy auth analyzer"

    @property
    def depends_on(self):
        return {"DummyAuthCollector"}

    def _analyze(self, vitals):
        self.status = AnalyzerStatus.WARNING
        self.message = PAYLOAD


class DummyTimeCollector(DummyFailedCollector):
    __module__ = "collectors.time_sync"


class DummySkippedTimeCollector(DummySkippedCollector):
    __module__ = "collectors.time_sync"


class DummyNoMessageCollector(Collector):
    name = "Dummy collector without a message"

    def _collect(self, vitals):
        self._message = None
        self.status = CollectorStatus.PASSED


def html_of(doctor) -> str:
    with io.StringIO() as result:
        doctor.print_results(format=DoctorOutputFormat.HTML, file=result)
        return result.getvalue()


# --output parsing ############################################################################################
@pytest.mark.parametrize("value, expected", [
    ("full", [DoctorOutputFormat.FULL]),
    ("json,full,html", [DoctorOutputFormat.JSON, DoctorOutputFormat.FULL, DoctorOutputFormat.HTML]),
    ("html, full", [DoctorOutputFormat.HTML, DoctorOutputFormat.FULL]),
    ("full,full", [DoctorOutputFormat.FULL]),
])
@pytest.mark.parametrize("flag", ["-o", "--output"])
def test_output_option_is_comma_separated(flag, value, expected):
    assert DoctorEnvironment([flag, value]).args.output == expected


def test_output_option_default():
    assert DoctorEnvironment([]).args.output == [DoctorOutputFormat.FULL]


def test_output_option_rejects_unknown_format(capsys):
    with pytest.raises(SystemExit):
        DoctorEnvironment(["--output", "full,pdf"])
    assert "'pdf' is not a valid DoctorOutputFormat" in capsys.readouterr().err


@pytest.mark.parametrize("args, save_vitals, html_file", [
    # 'json' prints the analyzers JSON: it does not turn on --save-vitals
    (["-o", "json"], None, "vitals.html"),
    (["-o", "html"], None, "vitals.html"),
    (["-o", "json,html", "--save-vitals", "node1.vitals.json"], "node1.vitals.json", "node1.vitals.html"),
    (["-o", "json,html", "--load-vitals", "node1.vitals.json"], None, "node1.vitals.html"),
    # the report never overwrites a vitals file named *.html
    (["-o", "html", "--save-vitals", "node1.html"], "node1.html", "node1.html.html"),
    (["-o", "html", "--load-vitals", "report.HTML"], None, "report.HTML.html"),
])
def test_html_follows_vitals_file(args, save_vitals, html_file):
    doctor_env = DoctorEnvironment(args)
    assert doctor_env.args.save_vitals == save_vitals
    assert doctor_env.html_file == html_file


def test_write_outputs_json_full_html(doctor_factory, tmp_path, capsys):
    vitals = tmp_path / "node.json"
    doctor = doctor_factory(collectors=[DummyBaseCollector, DummyAuthCollector], analyzers=[DummyAuthAnalyzer])
    doctor.environment.args.output = [DoctorOutputFormat.HTML, DoctorOutputFormat.JSON, DoctorOutputFormat.FULL]
    doctor.environment.args.save_vitals = str(vitals)
    doctor.run()
    doctor.write_outputs()

    assert "DummyAuthCollector" in json.loads(vitals.read_text())
    assert (tmp_path / "node.html").read_text().startswith("<!DOCTYPE html>")
    captured = capsys.readouterr()
    stdout = captured.out
    assert '"DummyAuthAnalyzer": {' in stdout
    # the notice goes to stderr, so stdout of '-o json,html' stays valid JSON
    assert f"HTML report saved to {tmp_path / 'node.html'}" in captured.err
    assert "HTML report saved" not in stdout
    assert "Summary: 0 passed, 1 warning, 0 failed, 0 skipped, 0 collectors failed" in stdout
    assert "<html" not in stdout


def test_write_outputs_html_write_error(doctor_factory, tmp_path, capsys):
    doctor = doctor_factory(collectors=[DummyBaseCollector], analyzers=[DummyAuthAnalyzer])
    doctor.environment.args.output = [DoctorOutputFormat.HTML, DoctorOutputFormat.FULL]
    doctor.run()
    # vitals saved to a directory that is gone by now: the report cannot be written
    doctor.environment.args.save_vitals = str(tmp_path / "missing" / "node.json")
    doctor.write_outputs()

    captured = capsys.readouterr()
    assert f"Cannot write HTML report to {tmp_path / 'missing' / 'node.html'}:" in captured.err
    assert "HTML report saved" not in captured.err
    # the outputs after 'html' are still printed
    assert "Summary:" in captured.out


def test_write_outputs_html_render_error_leaves_no_file(doctor_factory, tmp_path, monkeypatch):
    doctor = doctor_factory(collectors=[DummyBaseCollector], analyzers=[DummyAuthAnalyzer])
    doctor.environment.args.output = [DoctorOutputFormat.HTML]
    doctor.environment.args.save_vitals = str(tmp_path / "node.json")
    doctor.run()

    def fail(*args, **kwargs):
        raise RuntimeError("render failed")

    monkeypatch.setattr(html_report, "render", fail)
    with pytest.raises(RuntimeError):
        doctor.write_outputs()
    assert not (tmp_path / "node.html").exists()


def test_full_summarizes_collectors_when_filter_leaves_no_analyzer(doctor_factory, capsys):
    doctor = doctor_factory(collectors=[DummyBaseCollector, DummyAuthCollector], analyzers=[DummyAuthAnalyzer])
    doctor.environment.args.output = [DoctorOutputFormat.FULL]
    doctor.environment.args.print_filter = ".*Collector"
    doctor.run()
    doctor.write_outputs()

    stdout = capsys.readouterr().out
    assert "DummyAuthAnalyzer" not in stdout
    assert "Summary: 2 collected, 0 failed, 0 skipped\n" in stdout


# HTML report #################################################################################################
def test_html_report_escapes_collected_values(doctor_factory):
    doctor = doctor_factory(collectors=[DummyAuthCollector], analyzers=[DummyAuthAnalyzer])
    doctor.run()
    page = html_of(doctor)

    assert PAYLOAD not in page
    # the message of the collector and of the analyzer, the finding on the overview, and the data value
    assert page.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 4
    assert page.count("<script>") == 1  # the report's own


def test_html_report_is_a_single_file(doctor_factory):
    doctor = doctor_factory(collectors=[DummyAuthCollector, DummyFailedCollector], analyzers=[DummyAuthAnalyzer])
    doctor.run()
    page = html_of(doctor)

    # the only source is the embedded logo
    assert not re.search(r'(src|href)="(?!#|data:image/png;base64,)', page)
    assert page.count('<img src="data:image/png;base64,') == 1
    assert "<link" not in page and "@import" not in page and "url(" not in page
    # the search box hides rows with the 'hidden' attribute, which 'display: grid' would otherwise override
    assert "[hidden]{display:none!important}" in page


def test_html_report_has_a_tab_per_category(doctor_factory):
    doctor = doctor_factory(collectors=[DummyAuthCollector, DummyTimeCollector], analyzers=[DummyAuthAnalyzer])
    doctor.run()
    page = html_of(doctor)

    nav = page[page.index("<nav "):page.index("</nav>")]
    # the counts are the findings of the tab
    assert re.findall(r'href="#([\w-]+)"', nav) == ["overview", "cat-security", "cat-time-sync"]
    assert 'Security<span class="badge badge--warning">1</span>' in nav
    assert 'Time sync<span class="badge badge--error">1</span>' in nav
    auth = page[page.index('<section id="tab-cat-security">'):page.index('<section id="tab-cat-time-sync">')]
    assert "DummyAuthAnalyzer" in auth and "DummyAuthCollector" in auth and "DummyTimeCollector" not in auth
    assert "<th>role</th><th>is_superuser</th>" in auth
    assert "<pre>two\nlines</pre>" in auth
    assert "2 findings need attention" in page
    # status columns count analyzers, failed collectors have their own column
    categories = page[page.index("<th>Collectors failed</th>"):]
    assert '<a href="#cat-security">Security</a></td><td>0</td><td>1</td><td>0</td><td>0</td><td>1</td><td>0</td>' \
        '<td>0</td></tr>' in categories
    assert '<a href="#cat-time-sync">Time sync</a></td><td>0</td><td>0</td><td>0</td><td>0</td><td>1</td><td>1</td>' \
        '<td>0</td></tr>' in categories


def test_html_report_counts_skipped_collectors(doctor_factory):
    doctor = doctor_factory(collectors=[DummySkippedTimeCollector], analyzers=())
    doctor.run()
    page = html_of(doctor)

    assert "<th>Collectors skipped</th>" in page
    assert '<a href="#cat-time-sync">Time sync</a></td><td>0</td><td>0</td><td>0</td><td>0</td><td>1</td><td>0</td>' \
        '<td>1</td></tr>' in page


@pytest.mark.parametrize("problems, headline", [(1, "1 finding needs attention"), (2, "2 findings need attention")])
def test_html_report_headline_agrees_with_the_count(problems, headline):
    collectors = [{'category': "Storage", 'id': f"C{i}", 'name': "c", 'status': "FAILED", 'message': "", 'data': {},
                   'output': ""} for i in range(problems)]
    assert headline in html_report.render(collectors, [], "")


def test_none_message_is_not_printed(doctor_factory):
    """A collector message can be None, e.g. "message": null in loaded vitals."""
    doctor = doctor_factory(collectors=[DummyNoMessageCollector], analyzers=())
    doctor.run()

    with io.StringIO() as result:
        doctor.print_results(format=DoctorOutputFormat.FULL, file=result)
        assert "None" not in result.getvalue()
    assert "None" not in html_of(doctor)


def test_html_report_without_analyzers(doctor_factory):
    """Stripped builds have no analyzers."""
    doctor = doctor_factory(collectors=[DummyBaseCollector], analyzers=())
    doctor.run()
    page = html_of(doctor)

    # nothing was analyzed: no green light
    assert "No problems found" not in page and 'class="alert alert--success"' not in page
    assert "Data collected, no analysis run" in page
    assert ">Analysis</h3>" not in page
    assert "DummyBaseCollector" in page


def test_html_report_honours_print_filter(doctor_factory):
    doctor = doctor_factory(collectors=[DummyBaseCollector, DummyAuthCollector], analyzers=[DummyAuthAnalyzer])
    doctor.environment.args.print_filter = "DummyAuth"
    doctor.run()
    page = html_of(doctor)

    assert "DummyAuthCollector" in page and "DummyAuthAnalyzer" in page
    assert "DummyBaseCollector" not in page


def test_html_report_value_rendering():
    assert html_report._value({}) == "{}"
    assert html_report._value([]) == "[]"
    assert html_report._value(["b", "a"]) == "<pre>b\na</pre>"
    assert html_report._value({"k": {"<n>": 1}}) == \
        "<table><tr><th>k</th><td><table><tr><th>&lt;n&gt;</th><td>1</td></tr></table></td></tr></table>"
    # records with different keys still line up under the union of the columns
    assert html_report._value([{"a": 1}, {"b": 2}]) == \
        "<table><tr><th>a</th><th>b</th></tr><tr><td>1</td><td></td></tr><tr><td></td><td>2</td></tr></table>"


# Categories ##################################################################################################
def test_category_is_the_module_of_the_check(doctor_factory):
    doctor = doctor_factory(collectors=None, analyzers=None)

    assert doctor.category(doctor.collectors["ClockSourceCollector"]) == "Operating system"
    assert doctor.category(doctor.analyzers["ClockSourceAnalyzer"]) == "Operating system"
    assert doctor.category(doctor.collectors["RolesCollector"]) == "Security"
