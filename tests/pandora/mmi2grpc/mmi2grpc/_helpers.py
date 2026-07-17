# Copyright (C) 2024 The Android Open Source Project
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Helper functions.

Facilitates the implementation of a new profile proxy or a PTS MMI.
"""

import functools
import re
import textwrap
import threading
import unittest
from collections.abc import Callable
from typing import Any, TypeVar, cast

DOCSTRING_WIDTH = 80 - 8  # 80 cols - 8 indentation spaces
DEFAULT_BACKGROUND_DELAY_SECONDS = 2.0

F = TypeVar('F', bound=Callable[..., Any])


def normalize(desc: str) -> str:
    return re.sub(r'\s+', ' ', desc).strip()


def assert_description(f: F) -> F:
    """Decorator which verifies the description of a PTS MMI implementation.

    Asserts that the docstring of a function implementing a PTS MMI is the same
    as the corresponding official MMI description.

    Args:
        f: function implementing a PTS MMI.

    Raises:
        AssertionError: the docstring of the function does not match the MMI
            description.
    """

    @functools.wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        docstring = normalize(textwrap.dedent(f.__doc__ or ""))
        description_val = kwargs.get('description')
        assert isinstance(description_val, str)
        description = normalize(description_val)

        if docstring != description:
            print(f'Expected description of {f.__name__}:')
            print(description)

            # Generate AssertionError.
            test: unittest.TestCase = unittest.TestCase()
            test.maxDiff = None
            test.assertMultiLineEqual(
                docstring, description, f'description does not match with function docstring of'
                f' {f.__name__}')

        return f(*args, **kwargs)

    return cast(F, wrapper)


def match_description(f: F) -> F:
    """Extracts parameters from PTS MMI descriptions.

    Similar to assert_description, but treats the description as an (indented)
    regex that can be used to extract named capture groups from the PTS command.

    Args:
        f: function implementing a PTS MMI.

    Raises:
        AssertionError: the docstring of the function does not match the MMI
            description.
    """

    docstring = normalize(textwrap.dedent(f.__doc__ or ""))
    regex = re.compile(docstring)

    @functools.wraps(f)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        description_val = kwargs.get('description')
        assert isinstance(description_val, str)
        description = normalize(description_val)
        match = regex.fullmatch(description)

        assert match is not None, f'description does not match with function docstring of {f.__name__}:\n{repr(description)}\n!=\n{repr(docstring)}'

        return f(*args, **kwargs, **match.groupdict())

    return cast(F, wrapper)


def run_in_background(
    f_or_delay: F | float = DEFAULT_BACKGROUND_DELAY_SECONDS,
    *,
    delay: float | None = None,
) -> Any:
    """Decorator that executes the MMI handler in a background timer thread and returns 'OK' immediately.

    Useful for PTS MMIs stating 'Click Ok, then ...' where PTS expects the MMI RPC
    to return 'OK' before the actual action takes place.

    Supports both:
        @run_in_background
        def my_mmi(...): ...

        and:
        @run_in_background(delay=1.0)
        def my_mmi(...): ...
    """
    actual_delay = DEFAULT_BACKGROUND_DELAY_SECONDS
    if isinstance(f_or_delay, (int, float)):
        actual_delay = float(f_or_delay)
    elif delay is not None:
        actual_delay = delay

    def decorator(func: F) -> F:

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> str:

            def target() -> None:
                try:
                    func(*args, **kwargs)
                except Exception as e:
                    print(f"Background MMI {func.__name__} failed: {e}")

            timer = threading.Timer(actual_delay, target)
            timer.daemon = True
            timer.start()
            return "OK"

        return cast(F, wrapper)

    if callable(f_or_delay):
        return decorator(f_or_delay)
    return decorator


def format_function(mmi_name: str, mmi_description: str) -> str:
    """Returns the base format of a function implementing a PTS MMI."""
    wrapped_description = textwrap.fill(mmi_description, DOCSTRING_WIDTH, replace_whitespace=False)
    wrapped_description = '\n'.join(map(lambda line: line.rstrip(),
                                        wrapped_description.split('\n')))
    return (f'@assert_description\n'
            f'def {mmi_name}(self, **kwargs: Any) -> str:\n'
            f'    """\n'
            f'{textwrap.indent(wrapped_description, "    ")}\n'
            f'    """\n'
            f'\n'
            f'    return "OK"\n')


def format_proxy(profile: str, mmi_name: str, mmi_description: str) -> str:
    """Returns the base format of a profile proxy including a given MMI."""
    wrapped_function = textwrap.indent(format_function(mmi_name, mmi_description), '    ')
    return (f'from typing import Any\n'
            f'\n'
            f'import grpc\n'
            f'from mmi2grpc._helpers import assert_description\n'
            f'from mmi2grpc._proxy import ProfileProxy\n'
            f'from pandora.{profile.lower()}_grpc import {profile}\n'
            f'\n'
            f'\n'
            f'class {profile}Proxy(ProfileProxy):\n'
            f'\n'
            f'    def __init__(self, channel: grpc.Channel) -> None:\n'
            f'        super().__init__(channel)\n'
            f'        self.{profile.lower()}: {profile} = {profile}(channel)\n'
            f'\n'
            f'{wrapped_function}')
