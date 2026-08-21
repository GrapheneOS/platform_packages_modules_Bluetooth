#  Copyright 2026 The Android Open Source Project
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
"""Main entry point for PTS-bot tests."""

import argparse
import logging
import pathlib
import sys

from mobly import config_parser, suite_runner
from pts_bot import pts_bot_test

logger = logging.getLogger(__name__)

if __name__ == "__main__":
    # Take test args (strip "--" if present)
    if "--" in sys.argv:
        index = sys.argv.index("--")
        sys.argv = sys.argv[:1] + sys.argv[index + 1:]

    parser = argparse.ArgumentParser()
    parser.add_argument("--list_tests", action="store_true")
    parser.add_argument("--config",
                        type=pathlib.Path,
                        required=True,
                        help="Path to the test config file.")
    args, _ = parser.parse_known_args()
    config = config_parser.load_test_config_file(args.config)[0]
    assert isinstance(config, config_parser.TestRunConfig)
    if not (profile := config.user_params.get("profile")):
        logger.error("--list_tests requires profile to be specified in config")
        sys.exit(1)
    assert isinstance(profile, str), "PROFILE must be a string"
    test_classes = pts_bot_test.bootstrap_and_make_test_classes(user_params=config.user_params)

    # List tests and exit
    if args.list_tests:
        for test_cls in test_classes:
            print(f"==========> {test_cls.__name__} <==========")
            for test_name in test_cls._PTS_TEST_NAMES:
                print(test_name)
        sys.exit(0)

    # Run the test suite
    suite_runner.run_suite(test_classes)
