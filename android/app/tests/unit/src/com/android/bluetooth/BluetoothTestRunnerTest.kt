/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.bluetooth

import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.collect.ImmutableList
import com.google.common.truth.Truth.assertThat
import com.google.testing.junit.testparameterinjector.TestParameter
import com.google.testing.junit.testparameterinjector.TestParameters
import com.google.testing.junit.testparameterinjector.TestParameters.TestParametersValues
import com.google.testing.junit.testparameterinjector.TestParametersValuesProvider
import com.google.testing.junit.testparameterinjector.TestParametersValuesProvider.Context
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized.Parameters

@RunWith(BluetoothTestRunner::class)
class BluetoothTestRunnerTest(private val globalParam: String) {
    private var beforeThreadId: Long = -1
    private var testThreadId: Long = -1
    private var afterThreadId: Long = -1

    @Before
    fun setUp() {
        beforeThreadId = Thread.currentThread().threadId()
    }

    @Test
    fun testSameThread() {
        testThreadId = Thread.currentThread().threadId()
        assertThat(testThreadId).isEqualTo(beforeThreadId)
        assertThat(globalParam).isNotNull()
    }

    @After
    fun tearDown() {
        afterThreadId = Thread.currentThread().threadId()
        assertThat(afterThreadId).isEqualTo(beforeThreadId)
    }

    @Test
    @TestParameters(valuesProvider = TestParamsProvider::class)
    fun testWithParameters(param: String) {
        assertThat(param).isNotNull()
        assertThat(Thread.currentThread().threadId()).isEqualTo(beforeThreadId)
        assertThat(globalParam).isNotNull()
    }

    class TestParamsProvider : TestParametersValuesProvider() {
        override fun provideValues(context: Context?): List<TestParametersValues> {
            return ImmutableList.of(
                TestParametersValues.builder()
                    .name("param1")
                    .addParameter("param", "value1")
                    .build(),
                TestParametersValues.builder()
                    .name("param2")
                    .addParameter("param", "value2")
                    .build(),
            )
        }
    }

    @Test
    fun testWithTestParameter(@TestParameter param: Boolean) {
        assertThat(param).isNotNull()
        assertThat(Thread.currentThread().threadId()).isEqualTo(beforeThreadId)
        assertThat(globalParam).isNotNull()
    }

    companion object {
        @JvmStatic
        @Parameters(name = "{0}")
        fun getParams(): List<String> {
            return listOf("globalValue1", "globalValue2")
        }
    }
}
