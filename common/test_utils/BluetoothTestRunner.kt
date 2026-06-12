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

package com.android.tests.bluetooth

import com.google.testing.junit.testparameterinjector.TestParameters
import com.google.testing.junit.testparameterinjector.TestParameters.TestParametersValues
import com.google.testing.junit.testparameterinjector.TestParametersValuesProvider
import java.lang.annotation.Annotation
import java.lang.reflect.Method
import java.text.MessageFormat
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import org.junit.runners.BlockJUnit4ClassRunner
import org.junit.runners.model.FrameworkMethod
import org.junit.runners.model.Statement
import org.junit.runners.model.TestTimedOutException

/**
 * A custom JUnit runner for Bluetooth tests that:
 * 1. Runs @Before, @Test, and @After on the same thread.
 * 2. Applies timeout only to the test method, not setup/teardown.
 * 3. Supports global @Parameters (class-level).
 * 4. Supports @TestParameters (method-level via valuesProvider).
 */
class BluetoothTestRunner(klass: Class<*>) : BlockJUnit4ClassRunner(klass) {

    private val classParameters: List<Any?>?
    private val classParameterNamePattern: String?

    init {
        val methods = klass.methods.toList()
        val companionClassName = klass.name + "\$Companion"
        val companionClass =
            try {
                klass.classLoader.loadClass(companionClassName)
            } catch (e: Exception) {
                null
            }
        val companionMethods = companionClass?.methods?.toList() ?: emptyList()

        val allMethods = methods + companionMethods

        val parametersMethods = allMethods.filter { method ->
            method.name == "getParams" || method.name == "data"
        }
        if (parametersMethods.isEmpty()) {
            classParameters = null
            classParameterNamePattern = null
        } else {
            val method = parametersMethods[0]
            val params =
                if (java.lang.reflect.Modifier.isStatic(method.modifiers)) {
                    method.invoke(null)
                } else {
                    val companionField = klass.getField("Companion")
                    val companionInstance = companionField.get(null)
                    method.invoke(companionInstance)
                }

            classParameters =
                when (params) {
                    is Iterable<*> -> params.toList()
                    is Array<*> -> params.toList()
                    else -> throw IllegalStateException("Unsupported @Parameters return type")
                }

            val annotation =
                method.annotations.firstOrNull { annot ->
                    val javaAnno = annot as? Annotation
                    javaAnno?.annotationType()?.name ==
                        "org.junit.runners.Parameterized\$Parameters"
                }
            classParameterNamePattern =
                if (annotation != null) {
                    val javaAnno = annotation as Annotation
                    val namePatternMethod = javaAnno.annotationType().getMethod("name")
                    namePatternMethod.invoke(javaAnno) as String
                } else {
                    "{0}" // Default pattern
                }
        }
    }

    override fun computeTestMethods(): List<FrameworkMethod> {
        val baseMethods = super.computeTestMethods()
        val result = mutableListOf<FrameworkMethod>()

        for (method in baseMethods) {
            val testParametersAnnotation = method.getAnnotation(TestParameters::class.java)
            val methodParameters =
                if (testParametersAnnotation != null) {
                    getMethodParameters(testParametersAnnotation)
                } else {
                    getTestParameterValues(method.method)
                }

            if (classParameters == null && methodParameters == null) {
                result.add(method)
                continue
            }
            val classParamsList = classParameters ?: listOf(null)
            val methodParamsList = methodParameters ?: listOf(null)

            for ((classIndex, classParam) in classParamsList.withIndex()) {
                for ((methodIndex, methodParam) in methodParamsList.withIndex()) {
                    result.add(
                        BluetoothFrameworkMethod(
                            method.method,
                            classParam,
                            methodParam,
                            classIndex,
                            methodIndex,
                            classParameterNamePattern,
                        )
                    )
                }
            }
        }
        return result
    }

    private fun getMethodParameters(annotation: TestParameters): List<TestParametersValues> {
        val providerClass = annotation.valuesProvider.java
        if (providerClass != TestParameters.DefaultTestParametersValuesProvider::class.java) {
            val constructor = providerClass.getDeclaredConstructor()
            constructor.isAccessible = true
            val instance = constructor.newInstance()
            if (instance is TestParametersValuesProvider) {
                val method =
                    TestParametersValuesProvider::class
                        .java
                        .getDeclaredMethod(
                            "provideValues",
                            TestParametersValuesProvider.Context::class.java,
                        )
                method.isAccessible = true
                @Suppress("UNCHECKED_CAST")
                return method.invoke(instance, null) as List<TestParametersValues>
            }
            throw IllegalArgumentException(
                "valuesProvider must implement TestParametersValuesProvider"
            )
        }
        return emptyList()
    }

    private fun getTestParameterValues(method: Method): List<TestParametersValues>? {
        val parameters = method.parameters
        val annotations = method.parameterAnnotations

        val paramLists = mutableListOf<List<Any>>()
        val paramNames = mutableListOf<String>()
        for (i in parameters.indices) {
            val p = parameters[i]
            val a = annotations[i]
            val hasTestParam = a.any { annot ->
                val javaAnno = annot as? java.lang.annotation.Annotation
                javaAnno?.annotationType()?.name ==
                    "com.google.testing.junit.testparameterinjector.TestParameter"
            }

            if (hasTestParam) {
                paramNames.add(p.name)
                if (p.type == Boolean::class.java || p.type == java.lang.Boolean::class.java) {
                    paramLists.add(listOf(true, false))
                } else {
                    return null
                }
            }
        }
        if (paramLists.isEmpty()) return null
        val combinations = cartesianProduct(paramLists)
        return combinations.map { combination ->
            val builder = TestParametersValues.builder()
            val nameBuilder = StringBuilder()
            for (i in combination.indices) {
                builder.addParameter(paramNames[i], combination[i])
                if (i > 0) nameBuilder.append(",")
                nameBuilder.append(paramNames[i]).append("=").append(combination[i])
            }
            builder.name(nameBuilder.toString())
            builder.build()
        }
    }

    private fun <T> cartesianProduct(lists: List<List<T>>): List<List<T>> {
        if (lists.isEmpty()) return listOf(emptyList())
        val result = mutableListOf<List<T>>()
        val first = lists[0]
        val rest = cartesianProduct(lists.drop(1))
        for (item in first) {
            for (r in rest) {
                result.add(listOf(item) + r)
            }
        }
        return result
    }

    override fun validateTestMethods(errors: MutableList<Throwable>) {
        val methods = testClass.getAnnotatedMethods(org.junit.Test::class.java)
        for (method in methods) {
            val hasTestParameters = method.getAnnotation(TestParameters::class.java) != null
            val hasTestParameter =
                method.method.parameterAnnotations.any { annotations ->
                    annotations.any { annot ->
                        val javaAnno = annot as? java.lang.annotation.Annotation
                        javaAnno?.annotationType()?.name ==
                            "com.google.testing.junit.testparameterinjector.TestParameter"
                    }
                }

            if (hasTestParameters || hasTestParameter) {
                if (hasTestParameters) {
                    try {
                        val annotation = method.getAnnotation(TestParameters::class.java)
                        getMethodParameters(annotation)
                    } catch (t: Throwable) {
                        errors.add(t)
                    }
                }
            } else {
                method.validatePublicVoidNoArg(false, errors)
            }
        }
    }

    override fun validateZeroArgConstructor(errors: MutableList<Throwable>) {
        // Use reflection to check for Parameters method because classParameters is not initialized
        // yet when super constructor calls this!
        val methods = testClass.getJavaClass().methods
        val parametersMethods = methods.filter { it.name == "getParams" || it.name == "data" }
        if (parametersMethods.isNotEmpty()) {
            return
        }
        super.validateZeroArgConstructor(errors)
    }

    override fun createTest(): Any {
        val method = currentFrameworkMethod.get() as? BluetoothFrameworkMethod
        if (method != null && method.classParam != null) {
            val constructor = testClass.onlyConstructor
            val params =
                if (method.classParam is Array<*>) method.classParam else arrayOf(method.classParam)
            return constructor.newInstance(*params)
        }
        return super.createTest()
    }

    override fun methodBlock(method: FrameworkMethod): Statement {
        currentFrameworkMethod.set(method)
        val test =
            try {
                createTest()
            } finally {
                currentFrameworkMethod.set(null)
            }

        var statement = methodInvoker(method, test)
        statement = possiblyExpectingExceptions(method, test, statement)
        statement = withBefores(method, test, statement)
        statement = withAfters(method, test, statement)
        // Apply our custom threading and timeout here
        val finalStatement = statement
        val timeout = getTimeout(method)

        statement =
            if (timeout <= 0) {
                finalStatement
            } else {
                object : Statement() {
                    override fun evaluate() {
                        val failure = AtomicReference<Throwable>()
                        val testStartedLatch = CountDownLatch(1)
                        val testFinishedLatch = CountDownLatch(1)
                        val doneLatch = CountDownLatch(1)

                        val thread =
                            Thread(
                                {
                                    currentTestStartedLatch.set(testStartedLatch)
                                    currentTestFinishedLatch.set(testFinishedLatch)
                                    try {
                                        finalStatement.evaluate()
                                    } catch (t: Throwable) {
                                        failure.set(t)
                                    } finally {
                                        testStartedLatch.countDown()
                                        testFinishedLatch.countDown()
                                        doneLatch.countDown()
                                        currentTestStartedLatch.remove()
                                        currentTestFinishedLatch.remove()
                                    }
                                },
                                "BluetoothTestRunner-Thread",
                            )

                        thread.isDaemon = true
                        thread.start()

                        testStartedLatch.await()
                        val finishedInTime = testFinishedLatch.await(timeout, TimeUnit.MILLISECONDS)

                        if (!finishedInTime) {
                            thread.interrupt()
                            throw TestTimedOutException(timeout, TimeUnit.MILLISECONDS)
                        }

                        doneLatch.await()
                        failure.get()?.let { throw it }
                    }
                }
            }

        // Apply rules via reflection
        try {
            val withRulesMethod =
                BlockJUnit4ClassRunner::class
                    .java
                    .getDeclaredMethod(
                        "withRules",
                        FrameworkMethod::class.java,
                        Any::class.java,
                        Statement::class.java,
                    )
            withRulesMethod.isAccessible = true
            statement = withRulesMethod.invoke(this, method, test, statement) as Statement
        } catch (e: Exception) {
            throw RuntimeException(e)
        }

        return statement
    }

    override fun methodInvoker(method: FrameworkMethod, test: Any): Statement {
        val baseInvoker = super.methodInvoker(method, test)
        val bluetoothMethod = method as? BluetoothFrameworkMethod

        val invoker =
            if (bluetoothMethod != null && bluetoothMethod.methodParam != null) {
                object : Statement() {
                    override fun evaluate() {
                        // Match by position assuming the provider returns them in correct order
                        val params =
                            bluetoothMethod.methodParam.parametersMap().values.toTypedArray()
                        method.invokeExplosively(test, *params)
                    }
                }
            } else {
                baseInvoker
            }

        return object : Statement() {
            override fun evaluate() {
                val startLatch = currentTestStartedLatch.get()
                startLatch?.countDown()
                try {
                    invoker.evaluate()
                } finally {
                    val finishLatch = currentTestFinishedLatch.get()
                    finishLatch?.countDown()
                }
            }
        }
    }

    // Disable default timeout to apply it ourselves in methodBlock
    override fun withPotentialTimeout(method: FrameworkMethod, test: Any, next: Statement) = next

    private fun getTimeout(method: FrameworkMethod): Long {
        val annotation = method.getAnnotation(org.junit.Test::class.java)
        return annotation?.timeout ?: 0L
    }

    companion object {
        private val currentFrameworkMethod = ThreadLocal<FrameworkMethod>()
        private val currentTestStartedLatch = ThreadLocal<CountDownLatch>()
        private val currentTestFinishedLatch = ThreadLocal<CountDownLatch>()
    }

    private class BluetoothFrameworkMethod(
        method: Method,
        val classParam: Any?,
        val methodParam: TestParametersValues?,
        val classIndex: Int,
        val methodIndex: Int,
        val namePattern: String?,
    ) : FrameworkMethod(method) {

        override fun getName(): String {
            val baseName = super.getName()
            val className =
                if (classParam != null) {
                    val pattern =
                        namePattern?.replace("{index}", classIndex.toString()) ?: "[$classIndex]"
                    val params = if (classParam is Array<*>) classParam else arrayOf(classParam)
                    "[" + MessageFormat.format(pattern, *params) + "]"
                } else ""

            val methodName =
                if (methodParam != null) {
                    "[${methodParam.name()}]"
                } else ""

            return "$baseName$className$methodName"
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is BluetoothFrameworkMethod) return false
            if (!super.equals(other)) return false

            if (classIndex != other.classIndex) return false
            if (methodIndex != other.methodIndex) return false

            return true
        }

        override fun hashCode(): Int {
            var result = super.hashCode()
            result = 31 * result + classIndex
            result = 31 * result + methodIndex
            return result
        }
    }
}
