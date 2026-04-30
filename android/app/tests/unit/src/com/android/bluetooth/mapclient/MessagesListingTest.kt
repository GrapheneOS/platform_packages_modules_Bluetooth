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

package com.android.bluetooth.mapclient

import androidx.test.filters.SmallTest
import com.android.tests.bluetooth.BluetoothTestRunner
import com.google.common.truth.Truth.assertThat
import java.io.ByteArrayInputStream
import org.junit.Test
import org.junit.runner.RunWith

/** Test cases for [MessagesListing]. */
@SmallTest
@RunWith(BluetoothTestRunner::class)
class MessagesListingTest {

    @Test
    fun constructor() {
        val handle = "FFAB"
        val subject = "test_subject"
        val xml =
            """
            <msg
                handle="$handle"
                subject="$subject"
            />
            """
                .trimIndent()
        val stream = ByteArrayInputStream(xml.toByteArray())
        val listing = MessagesListing(stream)
        assertThat(listing.list).hasSize(1)

        val msg = listing.list[0]
        assertThat(msg.handle).isEqualTo(handle)
        assertThat(msg.subject).isEqualTo(subject)
    }
}
