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

import copy
import json
import pkgutil
import pytest
import random

import scylla_doctor
from models.output_entry import OutputEntryType
from utils import Executor
from unittest.mock import patch
import analyzers
import collectors
from analyzers_base import Analyzer
from collectors_base import UnableToReadScyllaRestApi, UnsupportedRestApiEndpoint, CollectorStatus, CollectorResult, \
    Collector, Output
from collectors.config import SystemConfigCollector
from collectors.schema import ScyllaTablesUsedDiskCollector
from collectors.security import CqlshCollector
from tests.helpers import DummyBaseCollector, DummyCollector, DummyFailedCollector, \
    DummyDependsOnFailedCollector, DummyCycle1Collector, DummyCycle2Collector, DummyRaisesCollector, \
    DummySkippedCollector, DummyDependsOnSkippedCollector, assert_output_gathered, DummyScyllaRestAPIAwareCollector, \
    DummyScyllaCqlAwareCollector, DummyMissingCommandCollector, DummyMissingFileCollector, \
    DummySkippedInContainerCollector


def test_dependencies(doctor_factory):
    doctor = doctor_factory(collectors=[DummyCollector], analyzers={})

    with pytest.raises(Exception) as e:
        doctor.run()
    assert "Dependencies are not available for" in str(e)

    doctor = doctor_factory(collectors=[DummyCollector, DummyBaseCollector], analyzers={})
    doctor.run()

    assert doctor.collectors['DummyBaseCollector'].launched_ts < doctor.collectors['DummyCollector'].launched_ts, \
        "DummyBaseCollector should have bee collected first"

    doctor = doctor_factory(collectors=[DummyCycle1Collector, DummyCycle2Collector], analyzers={})
    with pytest.raises(RecursionError) as e:
        doctor.run()
    assert "Endless dependency cycle detected for DummyCycle1Collector" in str(e)

    doctor = doctor_factory(collectors=[DummyFailedCollector, DummyDependsOnFailedCollector], analyzers={})
    doctor.run()
    assert doctor.vitals['DummyDependsOnFailedCollector'].status == CollectorStatus.FAILED

    # A Collector that depends on a SKIPPED Collector should be SKIPPED too, even if another dependency FAILED
    doctor = doctor_factory(collectors=[DummySkippedCollector, DummyFailedCollector, DummyDependsOnSkippedCollector],
                            analyzers={})
    doctor.run()
    assert doctor.vitals['DummyDependsOnSkippedCollector'].status == CollectorStatus.SKIPPED

    # Verify that DummyDependsOnSkippedCollector has the information about both failed and skipped dependencies
    assert (f"Required {DummyFailedCollector.name} Collector has not run successfully" in
            doctor.vitals['DummyDependsOnSkippedCollector'].message)
    assert (f"Required {DummySkippedCollector.name} Collector was skipped: Skipped on purpose" in
            doctor.vitals['DummyDependsOnSkippedCollector'].message)


def test_depends_on_merges_all_base_classes():
    """
    Test that depends_on returns what a class declares together with what each of its base classes declares, also
    when several base classes declare dependencies, without the class merging them itself
    """
    class DummyCqlAndRestCollector(DummyScyllaCqlAwareCollector, DummyScyllaRestAPIAwareCollector):
        @property
        def depends_on(self):
            return {"DummyBaseCollector"}

    class DummyChildCollector(DummyCqlAndRestCollector):
        @property
        def depends_on(self):
            return {"DummyCollector"}

    class DummyNoOwnDependenciesCollector(DummyCqlAndRestCollector):
        pass

    merged = {'CqlshCollector', 'ScyllaConfigurationFileCollector', 'SystemConfigCollector', 'DummyBaseCollector'}
    assert DummyCqlAndRestCollector({}, {}).depends_on == merged
    assert DummyChildCollector({}, {}).depends_on == merged | {'DummyCollector'}
    assert DummyNoOwnDependenciesCollector({}, {}).depends_on == merged

    # Real collectors: one adding a dependency to each base class, and CqlshCollector, which the CQL base class
    # depends on and which must not depend on itself
    cql_dependencies = {'CqlshCollector', 'ScyllaConfigurationFileCollector'}
    assert SystemConfigCollector({}, {}).depends_on == cql_dependencies | {'SystemPeersLocalCollector'}
    assert CqlshCollector({}, {}).depends_on == {'ScyllaConfigurationFileCollector'}
    assert ScyllaTablesUsedDiskCollector({}, {}).depends_on == {'SystemConfigCollector',
                                                                'ScyllaClusterTablesDescriptionCollector'}


def test_depends_on_self_is_a_cycle():
    """
    Test that a collector listing itself in depends_on is reported as a dependency cycle, not silently accepted
    """
    class DummySelfDependentCollector(DummyBaseCollector):
        @property
        def depends_on(self):
            return {"DummySelfDependentCollector"}

    collector = DummySelfDependentCollector({}, {})
    assert collector.depends_on == {"DummySelfDependentCollector"}
    with pytest.raises(RecursionError, match="Endless dependency cycle detected for DummySelfDependentCollector"):
        collector.collect({}, {collector.id: collector})


def test_depends_on_must_be_a_property():
    """
    Test that declaring depends_on as a plain class attribute fails when the class is defined, not later during the run
    """
    with pytest.raises(TypeError, match="DummyAttributeCollector.depends_on must be a property"):
        type("DummyAttributeCollector", (DummyBaseCollector,), {'depends_on': {"DummyBaseCollector"}})


@pytest.mark.parametrize("message,expected", [
    ("Skipped on purpose", "Skipped on purpose"),
    ("Required ACollector Collector was skipped: Skipped on purpose", "Skipped on purpose"),
    ("Required ACollector Collector was skipped: Required BCollector Collector was skipped: 'mount' not installed",
     "'mount' not installed"),
    ("Required BCollector Collector was skipped: x, Required CCollector Collector was skipped: y", "x, y"),
    (None, ""),
])
def test_skip_reason(message, expected):
    assert CollectorResult(CollectorStatus.SKIPPED, {}, None, message).skip_reason == expected  # type: ignore[arg-type]


def test_config_skip(doctor_factory):
    # all collectors and no analyzers
    doctor = doctor_factory(collectors=[], analyzers=None)
    disable_all_config = [(collector.id, "run", random.choice(["False", "no", "0", "off"]))
                          for collector in doctor.collectors.values()]
    doctor = doctor_factory(collectors=[], analyzers=None, config_options=disable_all_config)
    doctor.run()
    for collector in doctor.collectors.values():
        assert collector.status == CollectorStatus.SKIPPED


def test_discover_classes_is_cached():
    """
    _discover_classes() discovers once and returns the same cached lists on subsequent calls.
    """
    collectors_first, analyzers_first = scylla_doctor._discover_classes()
    collectors_second, analyzers_second = scylla_doctor._discover_classes()

    # Same objects returned -> discovery ran only once
    assert collectors_first is collectors_second
    assert analyzers_first is analyzers_second

    # Discovery actually found real collector classes
    assert len(collectors_first) > 0
    for cls in collectors_first:
        assert issubclass(cls, Collector)


@pytest.mark.parametrize('package, base', [(collectors, Collector), (analyzers, Analyzer)])
def test_classes_in_package_walks_the_package(package, base):
    """
    Discovery walks every module of the package: sorted by name, no duplicates, all defined in the package.
    Every category module (all but analyzers/helpers.py) contributes a class, so none drops out of discovery.
    """
    found = scylla_doctor._classes_in_package(package, base)
    names = [cls.__name__ for cls in found]
    categories = {f'{package.__name__}.{info.name}' for info in pkgutil.iter_modules(package.__path__)
                  if info.name != 'helpers'}
    assert len(categories) > 10
    assert categories == {cls.__module__ for cls in found}
    assert names == sorted(names)
    assert len(set(names)) == len(names)


@pytest.mark.parametrize('missing, raises', [('analyzers', False), ('some_optional_dependency', True)])
def test_discover_classes_tolerates_only_a_missing_analyzers_package(missing, raises):
    """
    A stripped build has no analyzers package; any other missing module must surface instead of dropping analyzers.
    """
    error = ModuleNotFoundError(f"No module named '{missing}'", name=missing)
    # __wrapped__ bypasses the memoize cache so the patched discovery actually runs.
    discover = scylla_doctor._discover_classes.__wrapped__
    with patch('scylla_doctor._classes_in_package', side_effect=[[], error]):
        if raises:
            with pytest.raises(ModuleNotFoundError):
                discover()
        else:
            assert discover()[1] == ()


def test_collector_raises(doctor_factory):
    """
    Check that raising Collector does not break overall launch.
    """
    doctor = doctor_factory(collectors=[DummyRaisesCollector], analyzers={})
    doctor.run()
    assert doctor.vitals['DummyRaisesCollector'].status == CollectorStatus.FAILED
    assert "horrible" in doctor.vitals['DummyRaisesCollector'].message


@pytest.mark.parametrize("collector_class,expected_status,expected_message", [
    (DummyMissingCommandCollector, CollectorStatus.SKIPPED, "'lscpu' not installed"),
    (DummyMissingFileCollector, CollectorStatus.FAILED, "Unexpected exception"),
])
def test_missing_command(doctor_factory, collector_class, expected_status, expected_message):
    """
    A command that is not installed is a skip; any other missing file is still an unexpected failure.
    """
    doctor = doctor_factory(collectors=[collector_class], analyzers={})
    doctor.run()

    result = doctor.vitals[collector_class.__name__]
    assert result.status == expected_status, result.message
    assert expected_message in result.message


@pytest.mark.parametrize("in_container,expected_status,expected_message", [
    (True, CollectorStatus.SKIPPED, "Not available for containers: it reads host state"),
    (False, CollectorStatus.PASSED, "Data collected"),
])
def test_skip_in_container(doctor_factory, in_container, expected_status, expected_message):
    """
    A collector that returns a reason from skip_in_container is skipped in a container with that reason; one that
    returns None (the default) runs there.
    """
    doctor = doctor_factory(collectors=[DummySkippedInContainerCollector, DummyBaseCollector], analyzers={})
    with patch('collectors_base.running_in_container', return_value=in_container):
        doctor.run()

    result = doctor.vitals['DummySkippedInContainerCollector']
    assert result.status == expected_status
    assert result.message == expected_message
    assert doctor.vitals['DummyBaseCollector'].status == CollectorStatus.PASSED


def test_executor_parse_config_file_yaml():
    """
    Test loading a YAML file. Make sure the result dictionary is sorted.
    """
    with open('/tmp/perftune.yaml', 'w') as f:
        f.writelines(["tune:\n", "- system\n", "- net\n"])
        f.writelines(["dirs:\n", "- /dir/2\n", "- /dir/1\n"])
        f.writelines(["tune_clock: True\n"])

    # Test deep sort
    file_content = Executor.parse_config_file_to_dict('/tmp/perftune.yaml', 'yaml')
    assert (file_content and 'tune' in file_content and file_content['tune'] == ['net', 'system'])
    assert ('dirs' in file_content and file_content['dirs'] == ['/dir/1', '/dir/2'])
    assert ('tune_clock' in file_content and file_content['tune_clock'] is True)
    assert (list(file_content) == ['dirs', 'tune', 'tune_clock'])

    # Test raw parsing with deep sort
    file_content = Executor.parse_config_file_to_dict('/tmp/perftune.yaml', 'yaml', no_yaml_values_parsing=True)
    assert (file_content and 'tune' in file_content and file_content['tune'] == ['net', 'system'])
    assert ('dirs' in file_content and file_content['dirs'] == ['/dir/1', '/dir/2'])
    assert ('tune_clock' in file_content and file_content['tune_clock'] == 'True')
    assert (list(file_content) == ['dirs', 'tune', 'tune_clock'])

    # Test shallow sort
    file_content = Executor.parse_config_file_to_dict('/tmp/perftune.yaml', 'yaml', deep_sort=False)
    assert (file_content and 'tune' in file_content and file_content['tune'] == ['system', 'net'])
    assert ('dirs' in file_content and file_content['dirs'] == ['/dir/2', '/dir/1'])
    assert ('tune_clock' in file_content and file_content['tune_clock'] is True)
    assert (list(file_content) == ['dirs', 'tune', 'tune_clock'])

    # Test non-existing file parsing
    file_content = Executor.parse_config_file_to_dict('/tmp/perftune_no_such_file.yaml', 'yaml')
    assert file_content is None

    # Test invalid format file parsing
    with open('/tmp/invalid_format.yaml', 'w') as f:
        f.writelines(["{tune: {system : net}\n"])

    file_content = Executor.parse_config_file_to_dict('/tmp/invalid_format.yaml', 'yaml')
    assert file_content is None


def test_executor_parse_config_file_json():
    """
    Test loading a JSON file. Make sure the result dictionary is sorted.
    """
    with open('/tmp/perftune.json', 'w') as f:
        json.dump({'tune': {'status2': '1', 'status1': '2'}, 'dirs': {'key2': '2', 'key1': '1'}}, f)

    # Test deep sort
    file_content = Executor.parse_config_file_to_dict('/tmp/perftune.json', 'json')
    assert (file_content and 'tune' in file_content and list(file_content['tune']) == ['status1', 'status2'])
    assert ('dirs' in file_content and list(file_content['dirs']) == ['key1', 'key2'])
    assert (list(file_content) == ['dirs', 'tune'])

    # Test shallow sort
    file_content = Executor.parse_config_file_to_dict('/tmp/perftune.json', 'json', deep_sort=False)
    assert (file_content and 'tune' in file_content and list(file_content['tune']) == ['status2', 'status1'])
    assert ('dirs' in file_content and list(file_content['dirs']) == ['key2', 'key1'])
    assert (list(file_content) == ['dirs', 'tune'])

    # Test non-existing file parsing
    file_content = Executor.parse_config_file_to_dict('/tmp/perftune_no_such_file.json', 'json')
    assert file_content is None

    # Test invalid format file parsing
    with open('/tmp/invalid_format.json', 'w') as f:
        f.writelines(["{tune: {system : net}\n"])

    file_content = Executor.parse_config_file_to_dict('/tmp/invalid_format.json', 'json')
    assert file_content is None


def test_executor_parse_config_file_ini():
    """
    Test loading an INI file. Make sure the result dictionary is sorted.
    """
    with open('/tmp/conf.ini', 'w') as f:
        f.writelines(["val2=1\n"])
        f.writelines(["val1=2"])

    # Test deep sort
    file_content = Executor.parse_config_file_to_dict('/tmp/conf.ini')
    assert (file_content and list(file_content) == ['val1', 'val2'])

    # Test shallow sort
    file_content = Executor.parse_config_file_to_dict('/tmp/conf.ini', deep_sort=False)
    assert (file_content and list(file_content) == ['val1', 'val2'])

    # Test non-existing file parsing
    file_content = Executor.parse_config_file_to_dict('/tmp/no_such_file.ini')
    assert file_content is None

    # Test invalid format file parsing
    with open('/tmp/invalid_format.ini', 'w') as f:
        f.writelines(["key ~ val\n"])

    file_content = Executor.parse_config_file_to_dict('/tmp/invalid_format.ini')
    assert file_content is None


def test_do_filter_nested_key():
    d = {
        "k0": {"k2": "6",
               "k3": {"k2": "3",
                      "k3": "4"}
               },
        "k1": {"k2": {"k2": "3",
                      "k4": "4"},
               "k3": {"k2": "3",
                      "k3": "4"}
               },
        "k3": {},
        "k2": "4",
    }

    test_d = copy.deepcopy(d)
    CollectorResult.do_filter_nested_key(test_d, ("*"))
    assert test_d == {}

    test_d = copy.deepcopy(d)
    CollectorResult.do_filter_nested_key(test_d, ("*", "*"))
    assert test_d == {
        'k0': {},
        'k1': {},
        'k3': {},
        'k2': '4'
    }

    test_d = copy.deepcopy(d)
    CollectorResult.do_filter_nested_key(test_d, ("*", "*", "*"))
    assert test_d == {
        'k0': {'k2': '6',
               'k3': {}
               },
        'k1': {'k2': {},
               'k3': {}
               },
        'k3': {},
        'k2': '4'
    }

    test_d = copy.deepcopy(d)
    CollectorResult.do_filter_nested_key(test_d, ("k1", "*", "k3"))
    assert test_d == {
        'k0': {'k2': '6',
               'k3': {'k2': '3',
                      'k3': '4'}
               },
        'k1': {'k2': {'k2': '3',
                      'k4': '4'},
               'k3': {'k2': '3'}
               },
        'k3': {},
        'k2': '4'
    }


class TestScyllaCqlReading:
    scylla_config = {'native_transport_port': 9042}
    vitals = {
        'ScyllaConfigurationFileCollector': CollectorResult(CollectorStatus.PASSED, scylla_config, Output(), ''),
    }

    @pytest.mark.parametrize("method, executor_method, args, executor_args, kwargs, executor_kwargs", [
        ('_cqlsh', 'cqlsh', ("HELP", vitals), ("HELP", scylla_config), {}, {'user': None, 'password': None}),
        ('_cqlsh', 'cqlsh', ("HELP", vitals), ("HELP", scylla_config), {'user': 'u', 'password': 'p'},
         {'user': 'u', 'password': 'p'}),
        ('_read_cql_query', 'read_cql_query', (vitals, "SELECT a FROM b"), (scylla_config, "SELECT a FROM b"), {},
         {}),
        ('_read_cql_table_columns', 'read_cql_table_columns', (vitals, "ks.t"), (scylla_config, "ks.t"), {}, {}),
        ('_read_cql_table', 'read_cql_table', (vitals, "ks.t"), (scylla_config, "ks.t"), {},
         {'columns': None, 'max_rows': -1}),
        ('_read_cql_table', 'read_cql_table', (vitals, "ks.t"), (scylla_config, "ks.t"),
         {'columns': ['a'], 'max_rows': 2}, {'columns': ['a'], 'max_rows': 2}),
    ])
    def test_cql_methods_pass_scylla_config_to_executor(self, method, executor_method, args, executor_args, kwargs,
                                                        executor_kwargs):
        """
        Test that each CQL method calls the Executor one with the Scylla configuration taken from the vitals, the
        other arguments unchanged, and returns its result
        """
        with patch.object(Executor, executor_method, return_value='result') as mock_executor_method:
            assert getattr(DummyScyllaCqlAwareCollector({}, {}), method)(*args, **kwargs) == 'result'
        mock_executor_method.assert_called_once_with(*executor_args, **executor_kwargs)


class TestScyllaRestApiReading:
    swagger_response = """
    {
        "apiVersion": "0.0.1",
        "swaggerVersion": "1.2",
        "apis": [
            {
                "path": "/system"
            },
            {
                "path": "/shmistem"
            },
            {
                "path": "/system/my_endpoint"
            }
        ]
    }
    """

    # The REST API address and port as SystemConfigCollector reports them: the port is a string
    api_address = "127.0.0.1"
    api_port = 10000
    vitals = {
        'SystemConfigCollector': CollectorResult(
            CollectorStatus.PASSED, {'api_address': {'value': api_address}, 'api_port': {'value': str(api_port)}},
            Output(), ''),
    }

    @patch('utils.Executor.get_url_content')
    def test_read_scylla_rest_api_supported(self, mock_get_url_content):
        """
        Test reading a supported Scylla REST API
        """
        mock_get_url_content.return_value = self.swagger_response
        test_collector = DummyScyllaRestAPIAwareCollector({}, {})
        rest_output = test_collector._read_scylla_rest_api("/system/my_endpoint", self.vitals)
        assert rest_output == json.loads(self.swagger_response)
        test_collector.collect(dict(self.vitals), {'SystemConfigCollector': DummyBaseCollector({}, {})})
        # Verify that the API endpoint output is gathered in the collector output
        assert_output_gathered(test_collector.result, OutputEntryType.API,
                               name=f"http://{self.api_address}:{self.api_port}/system/my_endpoint")

    @patch('utils.Executor.get_url_content')
    def test_read_scylla_rest_api_unsupported(self, mock_get_url_content):
        """
        Test reading an unsupported Scylla REST API
        """
        mock_get_url_content.return_value = self.swagger_response
        # Unsupported endpoint base
        test_collector = DummyScyllaRestAPIAwareCollector({}, {})
        with pytest.raises(UnsupportedRestApiEndpoint) as exc_info:
            test_collector._read_scylla_rest_api("/pystem/my_endpoint", self.vitals)
        assert str(exc_info.value) == "Unsupported REST API endpoint base: /pystem"
        assert test_collector.status == CollectorStatus.SKIPPED

        # Base is supported but the whole endpoint is not supported
        test_collector = DummyScyllaRestAPIAwareCollector({}, {})
        with pytest.raises(UnsupportedRestApiEndpoint) as exc_info:
            test_collector._read_scylla_rest_api("/system/not_my_endpoint", self.vitals)
        assert str(exc_info.value) == "Unsupported REST API endpoint: /system/not_my_endpoint"
        assert test_collector.status == CollectorStatus.SKIPPED

    @patch('utils.Executor.get_url_content')
    def test_read_scylla_rest_api_url_unresponsive(self, mock_get_url_content):
        """
        Test reading a Scylla REST API when REST API is unresponsive
        """
        mock_get_url_content.return_value = None
        test_collector = DummyScyllaRestAPIAwareCollector({}, {})
        with pytest.raises(UnableToReadScyllaRestApi) as exc_info:
            test_collector._read_scylla_rest_api("/pystem/my_endpoint", self.vitals)
        assert str(exc_info.value) == (f"Unable to read Scylla REST API: "
                                       f"http://{self.api_address}:{self.api_port}/api-doc/")
        assert test_collector.status == CollectorStatus.FAILED

    @patch('utils.Executor.get_url_content')
    def test_read_scylla_rest_api_bad_formats(self, mock_get_url_content):
        """
        Test reading a supported Scylla REST API
        """
        bad_swagger_response = """
        {
            "apiVersion": "0.0.1",
            "swaggerVersion": "1.2",
            "shmipis": [
                {
                    "path": "/system"
                },
                {
                    "path": "/shmistem"
                },
                {
                    "path": "/system/my_endpoint"
                }
            ]
        }
        """
        mock_get_url_content.return_value = bad_swagger_response
        test_collector = DummyScyllaRestAPIAwareCollector({}, {})

        # Bad swagger response format - 'apis' field is missing
        with pytest.raises(ValueError) as exc_info:
            test_collector._read_scylla_rest_api("/system/my_endpoint", self.vitals)
        assert str(exc_info.value) == (f"Unexpected output format of http://{self.api_address}:{self.api_port}/api-doc/"
                                       f" endpoint: 'apis' field is missing")
        assert test_collector.status == CollectorStatus.FAILED

        # Bad endpoint formats:
        # No leading slash
        test_collector = DummyScyllaRestAPIAwareCollector({}, {})
        with pytest.raises(ValueError) as exc_info:
            test_collector._read_scylla_rest_api("system/my_endpoint", self.vitals)
        assert str(exc_info.value) == ("Invalid endpoint: system/my_endpoint. Endpoint must be an absolute path "
                                       "starting with '/'")
        assert test_collector.status == CollectorStatus.FAILED

        # Empty endpoint
        test_collector = DummyScyllaRestAPIAwareCollector({}, {})
        with pytest.raises(ValueError) as exc_info:
            test_collector._read_scylla_rest_api("/", self.vitals)
        assert str(exc_info.value) == "Invalid endpoint: /"
        assert test_collector.status == CollectorStatus.FAILED
