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
import random

from analyzers_base import Analyzer, AnalyzerStatus
from tests.helpers import DummyDependsOnSkippedAndFailedAnalyzer, DummyDependsOnFailedAnalyzer, DummyFailedCollector, \
    DummySkippedCollector, DummyBaseCollector
import scylla_doctor


def test_config_skip(doctor_factory):
    # all analyzers and no collectors
    doctor = doctor_factory(collectors=[], analyzers=None)
    disable_all_config = [(analyzer.id, "run", random.choice(["False", "no", "0", "off"]))
                          for analyzer in doctor.analyzers.values()]
    doctor = doctor_factory(collectors=[], analyzers=None, config_options=disable_all_config)
    doctor.run()
    for analyzer in doctor.analyzers.values():
        assert analyzer.status == AnalyzerStatus.SKIPPED


def test_analyzer_skip_due_to_skipped_collector(doctor_factory):
    """
    An Analyzer depending on a SKIPPED Collector should be SKIPPED too, even if another dependency FAILED
    """
    doctor = doctor_factory(collectors=[DummyFailedCollector, DummySkippedCollector],
                            analyzers=[DummyDependsOnSkippedAndFailedAnalyzer])
    doctor.run()
    for analyzer in doctor.analyzers.values():
        assert analyzer.status == AnalyzerStatus.SKIPPED
        # Verify that a skipped analyzer's message has the information about both failed and skipped dependencies
        assert f"Required {DummyFailedCollector.name} was not successful" in analyzer.message
        assert f"Required {DummySkippedCollector.name} was skipped: Skipped on purpose" in analyzer.message


def test_analyzer_fail_due_to_failed_collector(doctor_factory):
    """
    An Analyzer depending on a FAILED Collector should be FAILED too
    """
    doctor = doctor_factory(collectors=[DummyFailedCollector, DummyBaseCollector],
                            analyzers=[DummyDependsOnFailedAnalyzer])
    doctor.run()
    for analyzer in doctor.analyzers.values():
        assert analyzer.status == AnalyzerStatus.FAILED
        # Verify that a failed analyzer's message has the information about failed dependencies
        assert f"Required {DummyFailedCollector.name} was not successful" in analyzer.message


class DummyPassAnalyzer(Analyzer):
    name = "DummyPassAnalyzer"

    @property
    def depends_on(self):
        return {"DummyBaseCollector"}

    def _analyze(self, vitals):
        self.status = AnalyzerStatus.PASSED
        self.message = "ok"


def test_print_results_omits_empty_data_analysis_section(doctor_factory):
    """Stripped/customer builds have no analyzers; do not print an empty Data analysis header."""
    doctor = doctor_factory(collectors=[DummyBaseCollector], analyzers=())
    doctor.run()

    with io.StringIO() as result:
        doctor.print_results(format=scylla_doctor.DoctorOutputFormat.FULL, file=result)
        output = result.getvalue()

    assert "+ Data collection" in output
    assert "+ Data analysis" not in output


def test_print_results_includes_data_analysis_when_analyzers_ran(doctor_factory):
    doctor = doctor_factory(collectors=[DummyBaseCollector], analyzers=[DummyPassAnalyzer])
    doctor.run()

    with io.StringIO() as result:
        doctor.print_results(format=scylla_doctor.DoctorOutputFormat.FULL, file=result)
        output = result.getvalue()

    assert "+ Data analysis" in output
    assert "DummyPassAnalyzer" in output


class Terminal(io.StringIO):
    def isatty(self):
        return True


def test_print_results_full_summary(doctor_factory, monkeypatch):
    """The summary counts the analyzers, and the failed collectors apart: no analyzer may depend on them."""
    monkeypatch.delenv("NO_COLOR", raising=False)
    doctor = doctor_factory(collectors=[DummyBaseCollector, DummyFailedCollector], analyzers=[DummyPassAnalyzer])
    doctor.run()

    with io.StringIO() as result:
        doctor.print_results(format=scylla_doctor.DoctorOutputFormat.FULL, file=result)
        output = result.getvalue()

    assert output.endswith("\nSummary: 1 passed, 0 warnings, 0 failed, 0 skipped, 1 collector failed\n")
    # Not a terminal: no colours
    assert "\033[" not in output


def test_print_results_full_summary_without_analyzers(doctor_factory):
    """Stripped builds have no analyzers: the summary counts collectors."""
    doctor = doctor_factory(collectors=[DummyBaseCollector, DummyFailedCollector], analyzers=())
    doctor.run()

    with io.StringIO() as result:
        doctor.print_results(format=scylla_doctor.DoctorOutputFormat.FULL, file=result)
        output = result.getvalue()

    assert output.endswith("\nSummary: 1 collected, 1 failed, 0 skipped\n")


def test_print_results_full_colours_statuses_on_a_terminal(doctor_factory, monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    doctor = doctor_factory(collectors=[DummyBaseCollector], analyzers=[DummyPassAnalyzer])
    doctor.run()

    with Terminal() as result:
        doctor.print_results(format=scylla_doctor.DoctorOutputFormat.FULL, file=result)
        output = result.getvalue()

    # the status column is padded before it is coloured, so the message column stays aligned
    assert f"\033[32m{'PASSED':<15}\033[0mok " in output
    assert "Summary: \033[32m1 passed\033[0m" in output
